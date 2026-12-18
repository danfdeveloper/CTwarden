"""Run the monitor in several processes, to use more than one CPU core.

Python runs one thread at a time per process (the GIL), so one Monitor
uses at most about one core: roughly 2,000 entries a second when measured
against the live logs, while all usable logs together grow by about 4,000.
ShardedMonitor splits the logs over child processes, each running an
ordinary Monitor, and gathers their results and stats in this process.

Log positions are saved here, not in the children: a child sends each new
position after the results it covers, and this process saves it once its
sink has stored those results. So a crash of either process never leaves a
saved position past results that were lost on the way. A child also exits
by itself if this process dies, rather than reading logs for nobody.
"""

from __future__ import annotations

import functools
import logging
import multiprocessing
import os
import queue
import signal
import threading
import time
from collections import Counter
from dataclasses import dataclass, field

from .caa import CaaChecker, CaaIdentifierDb
from .dname import DnameChecker
from .dns import DnsResolver
from .loglist import LogInfo
from .monitor import Monitor, Result, ResultSink, StateStore
from .watch import Watch, Watchlist

log = logging.getLogger("ctwarden")

STATS_INTERVAL = 2.0     # how often children report stats, seconds
CHECK_INTERVAL = 5.0     # how often the parent checks that children are alive
CHILD_STOP_TIMEOUT = 10.0  # how long a child waits for its log threads when stopping


@dataclass
class ShardConfig:
    """What a child process needs to build its Monitor (all picklable)."""

    state_dir: str | None = None
    dns_checks: bool = False                 # run CAA and DNAME checks
    caa_ids: CaaIdentifierDb | None = None   # CCADB CAA identifiers, for the CAA check
    resolver_options: dict = field(default_factory=dict)
    poll_interval: float = 15.0
    start_at: str = "latest"
    snapshot_interval: float = 3600.0
    reader_options: dict = field(default_factory=dict)
    dns_names: list[str] = field(default_factory=list)     # extra names for the DNS snapshot loop


class _QueueSink(ResultSink):
    """A child's sink: sends each batch of results to the parent."""

    # Remember the queue to send to.
    def __init__(self, results: multiprocessing.Queue):
        self.results = results

    # Send one batch (results are pickled by the queue's feeder thread).
    def on_batch(self, log_info: LogInfo, results: list[Result]) -> None:
        if results:
            self.results.put(("batch", log_info, results))


class _ForwardingStateStore(StateStore):
    """A child's state store: reads saved positions from the state
    directory, but sends new ones to the parent, after the results they
    cover, for the parent to save once those results are stored."""

    # Read from `directory`; send new positions over `results`.
    def __init__(self, directory: str | None, results: multiprocessing.Queue):
        super().__init__(directory)
        self.results = results

    # Send the position to the parent instead of writing it.
    def write_doc(self, log_id: bytes, doc: dict) -> None:
        self.results.put(("position", log_id, doc))


# The main function of a child process: build a Monitor for `logs` from
# `config`, start it, and until told to stop, apply watch changes and add
# logs sent by the parent, reporting stats every STATS_INTERVAL seconds.
# Ctrl-C is ignored here; the parent decides when children stop. On stop,
# log threads get CHILD_STOP_TIMEOUT seconds to finish what they are doing
# (one may be waiting on a slow log); any still busy are abandoned, which is
# safe because a position is only saved after the results before it are
# stored. If the parent dies (killed, out of memory), the child exits at
# once: nothing would store its results or save its positions any more.
def _child_main(index: int, logs: list[LogInfo], watches: list[Watch], config: ShardConfig,
                results: multiprocessing.Queue, commands: multiprocessing.Queue) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    parent = multiprocessing.parent_process()
    watchlist = Watchlist()
    watchlist.replace(watches)
    caa = dname = None
    if config.dns_checks:
        resolver = DnsResolver(**config.resolver_options)
        caa = CaaChecker(resolver, config.caa_ids or CaaIdentifierDb())
        dname = DnameChecker(resolver, caa)
    monitor = Monitor(watchlist, _QueueSink(results), _ForwardingStateStore(config.state_dir, results),
                      caa=caa, dname=dname,
                      poll_interval=config.poll_interval, start_at=config.start_at,
                      snapshot_interval=config.snapshot_interval, reader_options=config.reader_options,
                      dns_names=config.dns_names)
    for info in logs:
        monitor.add_log(info)
    monitor.start()
    try:
        while True:
            try:
                command, arg = commands.get(timeout=STATS_INTERVAL)
            except queue.Empty:
                command, arg = None, None
            if parent is not None and not parent.is_alive():
                os._exit(1)
            if command == "stop":
                break
            if command == "watches":
                watchlist.replace(arg)
            elif command == "add_log":
                monitor.add_log(arg)
            results.put(("stats", index, monitor.stats()))
    finally:
        monitor.stop(timeout=CHILD_STOP_TIMEOUT)
        results.put(("stats", index, monitor.stats()))
        results.put(("stopped", index, None))


@dataclass
class _Child:
    logs: list[LogInfo]
    process: multiprocessing.Process | None = None
    commands: multiprocessing.Queue | None = None


class ShardedMonitor:
    """Follows a set of logs with `processes` child processes.

    Each child runs an ordinary Monitor (with its own DNS checkers, when
    config.dns_checks is set) over its share of the logs. Results come back
    over a queue and are handed to `sink` here, in one thread, so the sink
    has a single writer; so are the children's log positions, which are
    saved in config.state_dir once the sink has stored the results before
    them. Every change to `watchlist` is sent to all children. A child that
    dies is started again and resumes from the last saved positions (so
    give config.state_dir, or it starts over at the current tree heads).
    stats() has the same shape as Monitor.stats().
    """

    # Set the watchlist, the sink, the number of processes and the
    # children's configuration.
    def __init__(self, watchlist: Watchlist, sink: ResultSink | None = None, *, processes: int = 2,
                 config: ShardConfig | None = None):
        self.watchlist = watchlist
        self.sink = sink or ResultSink()
        self.processes = max(1, processes)
        self.config = config or ShardConfig()
        self.state = StateStore(self.config.state_dir)
        self._logs: list[LogInfo] = []
        self._children: list[_Child] = []
        self._stats: dict[int, dict] = {}
        self._stopped: set[int] = set()
        self._ctx = multiprocessing.get_context("spawn")   # fork is unsafe with threads running
        self._results: multiprocessing.Queue | None = None
        self._collector: threading.Thread | None = None
        self._stopping = threading.Event()
        self._lock = threading.Lock()

    # Add a log to follow. If running, it goes to the child with the fewest logs.
    def add_log(self, log_info: LogInfo) -> None:
        with self._lock:
            if any(info.log_id == log_info.log_id for info in self._logs):
                return
            self._logs.append(log_info)
            if self._children:
                child = min(self._children, key=lambda c: len(c.logs))
                child.logs.append(log_info)
                child.commands.put(("add_log", log_info))

    # Split the logs over the children and start them.
    def start(self) -> None:
        if self._children:
            return
        self._stopping.clear()
        self._results = self._ctx.Queue()
        n = min(self.processes, max(1, len(self._logs)))
        # Logs with the same temporal interval get similar traffic, so
        # dealing them out in interval order spreads the busy ones evenly.
        ordered = sorted(self._logs, key=lambda info: (info.interval_start is None, info.interval_start
                                                       or 0, info.description))
        self._children = [_Child([info for k, info in enumerate(ordered) if k % n == i]) for i in range(n)]
        for i in range(n):
            self._start_child(i)
        self.watchlist.subscribe(self._watches_changed)
        self._collector = threading.Thread(target=self._collect, name="ctwarden-shards", daemon=True)
        self._collector.start()

    # Stop every child (each stops its Monitor and reports final stats),
    # waiting up to `timeout` seconds (keep it above CHILD_STOP_TIMEOUT)
    # before killing what is left.
    def stop(self, timeout: float | None = 30.0) -> None:
        if not self._children:
            return
        self.watchlist.unsubscribe(self._watches_changed)
        self._stopping.set()
        for child in self._children:
            try:
                child.commands.put(("stop", None))
            except (ValueError, OSError):
                pass
        deadline = None if timeout is None else time.monotonic() + timeout
        if self._collector is not None:
            self._collector.join(None if deadline is None else max(0.0, deadline - time.monotonic()))
        for child in self._children:
            child.process.join(None if deadline is None else max(0.1, deadline - time.monotonic()))
            if child.process.is_alive():
                log.warning("shard %s did not stop in time; killing it", child.process.name)
                child.process.kill()
                child.process.join()
            child.commands.close()
        self._results.close()
        self._children, self._results = [], None

    # Per-log stats from every child, and their totals added up.
    def stats(self) -> dict:
        logs: dict[str, dict] = {}
        totals: Counter = Counter()
        with self._lock:
            reports = list(self._stats.values())
        for report in reports:
            logs.update(report["logs"])
            totals.update(report["totals"])
        return {"logs": logs, "totals": dict(totals)}

    # Start (or restart) child i with its logs and the current watches.
    def _start_child(self, i: int) -> None:
        child = self._children[i]
        child.commands = self._ctx.Queue()
        child.process = self._ctx.Process(
            target=_child_main, name=f"ctwarden-shard-{i}", daemon=True,
            args=(i, list(child.logs), self.watchlist.watches(), self.config, self._results, child.commands))
        child.process.start()

    # Send the new watch list to every child (called by the watchlist).
    def _watches_changed(self, watches: list[Watch]) -> None:
        for child in self._children:
            child.commands.put(("watches", watches))

    # The parent's collector thread: pass result batches to the sink, save
    # log positions once the sink has stored the results sent before them,
    # keep the latest stats from each child, and restart children that
    # died. Ends when every child has reported that it stopped.
    def _collect(self) -> None:
        last_check = time.monotonic()
        while True:
            try:
                kind, a, b = self._results.get(timeout=1.0)
            except queue.Empty:
                kind = None
            try:
                if kind == "batch":
                    self.sink.on_batch(a, b)
                elif kind == "position":
                    self.sink.after_stored(functools.partial(self.state.write_doc, a, b), key=a)
                elif kind == "stats":
                    with self._lock:
                        self._stats[a] = b
                elif kind == "stopped":
                    self._stopped.add(a)
            except Exception:
                log.exception("handling results from a shard failed")
            if self._stopping.is_set():
                if all(i in self._stopped or not c.process.is_alive() for i, c in enumerate(self._children)):
                    return
            elif time.monotonic() - last_check > CHECK_INTERVAL:
                last_check = time.monotonic()
                for i, child in enumerate(self._children):
                    if not child.process.is_alive():
                        log.error("shard %s exited with code %s; restarting it", child.process.name,
                                  child.process.exitcode)
                        self._start_child(i)
