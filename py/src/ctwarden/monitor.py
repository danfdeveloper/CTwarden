"""Running the log workers, saving their state, and passing results on."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import tempfile
import threading
import time
from collections import Counter, OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

from .caa import CaaChecker, CaaResult
from .dname import DnameChecker, DnameResult
from .log_reader import LogReader, TreeHead, make_reader
from .loglist import LogInfo
from .merkle import CompactRange
from .watch import LOOKALIKE, Match, Watchlist
from .x509 import CertInfo, DecodeError, LogEntry, compute_dedup_key, parse_certificate, quick_names

log = logging.getLogger("ctwarden")

# Flag kinds.
FLAG_WILDCARD = "wildcard"
FLAG_CA = "ca"
FLAG_CAA = "caa"
FLAG_DNAME = "dname"


class VerificationError(Exception):
    """Entries read from a log do not add up to its signed root."""


@dataclass
class Flag:
    """Something notable about a certificate."""

    kind: str                   # wildcard, ca, caa or dname
    name: str | None = None     # the certificate name it concerns, if any
    detail: dict = field(default_factory=dict)


@dataclass
class Result:
    """A certificate worth reporting: it matched a watch or is a CA certificate."""

    log: LogInfo
    entry: LogEntry
    cert: CertInfo
    dedup_key: bytes
    matches: list[Match]
    flags: list[Flag]
    caa: list[CaaResult] = field(default_factory=list)
    dname: list[DnameResult] = field(default_factory=list)
    seen_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))  # when ctwarden processed it


class ResultSink:
    """Receives results. Subclass it and override on_batch().

    on_batch() is called from the log worker threads, once per batch of
    entries (results may be empty), so it must be thread-safe.

    The monitor saves a log's position through after_stored(), so that a
    crash can never leave the saved position past results that were not
    stored yet. A sink that stores results later, in another thread, must
    override it and run the callback only once every batch passed to
    on_batch() before it is stored.
    """

    # Handle the results from one batch of one log.
    def on_batch(self, log: LogInfo, results: list[Result]) -> None:
        pass

    # Run `callback` once every batch given to on_batch() so far is stored.
    # Callbacks with the same key may be merged (only the latest one runs).
    # This sink has stored everything by the time on_batch() returns, so it
    # runs the callback now.
    def after_stored(self, callback: Callable[[], None], key: object = None) -> None:
        callback()


class ListSink(ResultSink):
    """Keeps every result in a list (for tests and scripts)."""

    # Start with no results.
    def __init__(self):
        self.results: list[Result] = []
        self._lock = threading.Lock()

    # Append the batch's results.
    def on_batch(self, log: LogInfo, results: list[Result]) -> None:
        with self._lock:
            self.results.extend(results)


class CallbackSink(ResultSink):
    """Calls a function with each result."""

    # Remember the function to call.
    def __init__(self, callback: Callable[[Result], None]):
        self.callback = callback

    # Call the function once per result.
    def on_batch(self, log: LogInfo, results: list[Result]) -> None:
        for r in results:
            self.callback(r)


class StateStore:
    """Saves each log's position (its compact range) so a restart resumes.

    With a directory, each log is a JSON file named by its log ID in hex,
    written atomically. Without one, state is kept in memory.
    """

    # Use `directory` for files, or memory if None.
    def __init__(self, directory: str | Path | None = None):
        self.directory = Path(directory) if directory else None
        self._memory: dict[bytes, dict] = {}
        self._lock = threading.Lock()
        if self.directory:
            self.directory.mkdir(parents=True, exist_ok=True)

    # The file for one log.
    def _path(self, log_id: bytes) -> Path:
        return self.directory / f"{log_id.hex()}.json"

    # The saved compact range for a log, or None if there is none.
    def load(self, log_id: bytes) -> CompactRange | None:
        if self.directory is None:
            with self._lock:
                doc = self._memory.get(log_id)
        else:
            path = self._path(log_id)
            doc = json.loads(path.read_text()) if path.exists() else None
        return CompactRange.from_dict(doc["compact_range"]) if doc else None

    # Save a log's compact range, and the last tree head it was checked
    # against, if any.
    def save(self, log_id: bytes, compact_range: CompactRange, tree_head: TreeHead | None = None) -> None:
        doc = {"compact_range": compact_range.to_dict(),
               "saved_at": datetime.now(timezone.utc).isoformat()}
        if tree_head is not None:
            doc["verified_tree_size"] = tree_head.tree_size
            doc["verified_root"] = tree_head.root_hash.hex()
        self.write_doc(log_id, doc)

    # Write one log's saved state. A file is replaced atomically and
    # durably: written to a temporary file, flushed to disk, renamed over
    # the old one, and the rename flushed too, so a crash or power cut
    # leaves either the old state or the new one. Saves for one log never
    # overlap (they come from its worker, or in order from the sink's
    # writer), so files need no lock.
    def write_doc(self, log_id: bytes, doc: dict) -> None:
        if self.directory is None:
            with self._lock:
                self._memory[log_id] = doc
            return
        fd, tmp = tempfile.mkstemp(dir=self.directory, suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(doc, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self._path(log_id))
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
        dir_fd = os.open(self.directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)


@dataclass
class _Prepared:
    entry: LogEntry
    cert: CertInfo
    key: bytes
    matches: list[Match]
    direct: list[str]        # matched names that are not lookalikes (these get CAA/DNAME checks)


class EntryProcessor:
    """Turns log entries into results: parse, dedup, match, flag.

    Used by the monitor, and on its own to replay recorded entries (the
    library agreement test). CAA and DNAME checks run only for names that
    match a watch (not lookalikes), once per dedup key (the same
    certificate appears in several logs and as a precertificate too), and
    in parallel across a batch, since they wait on DNS.
    """

    # Set the watchlist, optional CAA and DNAME checkers, how many check
    # results to cache, and how many DNS checks may run at once.
    def __init__(self, watchlist: Watchlist, caa: CaaChecker | None = None, dname: DnameChecker | None = None,
                 cache_size: int = 100_000, check_threads: int = 64):
        self.watchlist = watchlist
        self.caa = caa
        self.dname = dname
        self.cache_size = cache_size
        self._cache: OrderedDict[bytes, tuple[list, list]] = OrderedDict()
        self._lock = threading.Lock()
        self._pool = ThreadPoolExecutor(max_workers=check_threads, thread_name_prefix="ctwarden-check") \
            if (caa or dname) else None
        self.counts: Counter = Counter()

    # Process a batch of entries from one log; returns the results to report
    # (certificates that matched a watch, and CA certificates). Counts are
    # kept per batch and added to self.counts once, to keep threads from
    # queueing on the lock.
    def process(self, log: LogInfo, entries: Iterable[LogEntry]) -> list[Result]:
        counts: Counter = Counter()
        prepared = [p for p in (self._prepare(e, counts) for e in entries) if p is not None]
        checks = self._run_checks([p for p in prepared if p.direct])
        results = []
        for p in prepared:
            r = self._finish(log, p, checks.get(p.key, ([], [])), counts)
            if r is not None:
                results.append(r)
        with self._lock:
            self.counts.update(counts)
        return results

    # Process one entry (see process()).
    def process_entry(self, log: LogInfo, entry: LogEntry) -> Result | None:
        results = self.process(log, [entry])
        return results[0] if results else None

    # Parse, dedup and match one entry. Returns None if it cannot be parsed,
    # or if it matches no watch and is not a CA certificate (nothing to
    # report). Those are nearly all entries, so they are recognized from
    # quick_names() alone; only the rest get the full parse and dedup key.
    def _prepare(self, entry: LogEntry, counts: Counter) -> _Prepared | None:
        counts["entries"] += 1
        if entry.error:
            counts["decode_errors"] += 1
            return None
        try:
            names, is_ca = quick_names(entry.cert_der)
            matches = self.watchlist.match_names(names)
        except DecodeError:
            names, matches = None, None      # let parse_certificate decide
        if names is not None and not matches and not is_ca:
            counts["certs"] += 1
            counts["precerts"] += entry.is_precert
            counts["wildcard"] += any(n.startswith("*.") for n in names)
            return None
        try:
            cert = parse_certificate(entry.cert_der)
            key = compute_dedup_key(entry)
        except DecodeError:
            counts["parse_errors"] += 1
            return None
        counts["certs"] += 1
        counts["precerts"] += entry.is_precert
        counts["wildcard"] += cert.is_wildcard
        counts["ca"] += cert.is_ca
        if matches is None or names != cert.dns_names:
            matches = self.watchlist.match(cert)
        if not matches and not cert.is_ca:
            return None
        direct = sorted({m.name for m in matches if m.kind != LOOKALIKE})
        return _Prepared(entry, cert, key, matches, direct)

    # Run the CAA and DNAME checks for these certificates, in parallel,
    # reusing cached results. Returns {dedup key: (caa results, dname results)}.
    def _run_checks(self, items: list[_Prepared]) -> dict[bytes, tuple[list, list]]:
        if not items or self._pool is None:
            return {}
        out: dict[bytes, tuple[list, list]] = {}
        todo: dict[bytes, _Prepared] = {}
        with self._lock:
            for p in items:
                cached = self._cache.get(p.key)
                if cached is not None:
                    self._cache.move_to_end(p.key)
                    out[p.key] = cached
                elif p.key not in out:
                    todo.setdefault(p.key, p)
        futures = {key: self._pool.submit(self._check_one, p) for key, p in todo.items()}
        for key, fut in futures.items():
            try:
                out[key] = fut.result()
            except Exception as exc:     # a DNS failure must not lose the batch
                log.warning("checks failed for %s: %s", todo[key].direct, exc)
                continue
            with self._lock:
                self._cache[key] = out[key]
                while len(self._cache) > self.cache_size:
                    self._cache.popitem(last=False)
        return out

    # The CAA and DNAME checks for one certificate's matched names.
    def _check_one(self, p: _Prepared) -> tuple[list, list]:
        issued_at = p.entry.issued_at
        caa = self.caa.check(p.cert, issued_at, p.direct) if self.caa else []
        dname = self.dname.check(p.cert, issued_at, p.direct) if self.dname else []
        return caa, dname

    # Build the Result (flags included) for one prepared entry, or None if
    # it is neither a match nor a CA certificate.
    def _finish(self, log_info: LogInfo, p: _Prepared, checks: tuple[list, list], counts: Counter) -> Result | None:
        cert = p.cert
        if not p.matches and not cert.is_ca:
            return None
        flags: list[Flag] = []
        if cert.is_ca:
            flags.append(Flag(FLAG_CA, None, {"path_length": cert.path_length}))
        for name in p.direct:
            if name.startswith("*."):
                flags.append(Flag(FLAG_WILDCARD, name))
        caa_results, dname_results = checks
        for c in caa_results:
            if c.flagged:
                flags.append(Flag(FLAG_CAA, c.name, {"issuer_domains": list(c.issuer_domains),
                                                     "policy_owner": c.policy_owner,
                                                     "records": list(c.records), "live": c.live}))
        for d in dname_results:
            if d.flagged:
                flags.append(Flag(FLAG_DNAME, d.name, {"owner": d.owner, "target": d.target,
                                                       "conditions": list(d.conditions), **d.details}))
        counts["matched"] += bool(p.matches)
        counts["flagged"] += bool(flags)
        if any(m.kind != LOOKALIKE for m in p.matches):
            counts["matched_direct"] += 1
        techniques = {m.technique for m in p.matches if m.kind == LOOKALIKE}
        counts["lookalike"] += bool(techniques)
        for t in techniques:
            counts["lookalike_" + t] += 1
        return Result(log_info, p.entry, cert, p.key, p.matches, flags, caa_results, dname_results)


@dataclass
class LogStats:
    """Progress and timing for one log."""

    log: str
    tree_size: int = 0             # latest signed tree size seen
    next_index: int | None = None  # next entry to read (None until the worker has a starting point)
    verified_size: int = 0         # last size whose root was checked
    entries: int = 0               # entries processed since start
    results: int = 0
    errors: int = 0
    last_error: str | None = None
    failed: bool = False           # stopped after a verification failure
    last_entry_time: datetime | None = None
    started: float = field(default_factory=time.monotonic)
    delay_sum: float = 0.0         # detection delay: processing time minus SCT time, for results
    delay_max: float = 0.0
    delay_count: int = 0
    seconds_reading: float = 0.0   # where the worker's time goes: waiting for the log,
    seconds_processing: float = 0.0  # parsing/matching/DNS checks,
    seconds_sink: float = 0.0      # handing results to the sink,
    seconds_saving: float = 0.0    # and saving state (or queueing the save, with a background sink)

    # The stats as a plain dict, with rates and lag worked out.
    def to_dict(self) -> dict:
        elapsed = max(time.monotonic() - self.started, 1e-9)
        lag_seconds = None
        if self.last_entry_time is not None:
            lag_seconds = (datetime.now(timezone.utc) - self.last_entry_time).total_seconds()
        return {
            "log": self.log, "tree_size": self.tree_size, "next_index": self.next_index,
            "verified_size": self.verified_size,
            "lag_entries": None if self.next_index is None else max(self.tree_size - self.next_index, 0),
            "lag_seconds": lag_seconds, "entries": self.entries,
            "entries_per_second": self.entries / elapsed, "results": self.results,
            "errors": self.errors, "last_error": self.last_error, "failed": self.failed,
            "detection_delay_avg": self.delay_sum / self.delay_count if self.delay_count else None,
            "detection_delay_max": self.delay_max if self.delay_count else None,
            "seconds_reading": round(self.seconds_reading, 3),
            "seconds_processing": round(self.seconds_processing, 3),
            "seconds_sink": round(self.seconds_sink, 3),
            "seconds_saving": round(self.seconds_saving, 3),
        }


@dataclass
class _Worker:
    log: LogInfo
    stats: LogStats
    reader: LogReader | None = None
    compact_range: CompactRange | None = None
    thread: threading.Thread | None = None


class Monitor:
    """Follows a set of logs, one worker thread per log.

    Each worker polls its log's tree head, verifies the signature, reads
    the new entries in batches, adds their leaf hashes to the compact range,
    hands results to the sink, and saves the compact range once the sink
    has stored the batch's results (so after a crash, entries whose results
    may be lost are read again). When it reaches the tree head's size it checks the compact
    range's root against the signed root. If the CAA or DNAME checker is
    set, another thread takes DNS snapshots of the watched domains.
    """

    # Set up the monitor. start_at is "latest" (begin at each log's current
    # tree head; the default) or "beginning" (read the whole log).
    # reader_options are passed to make_reader (e.g. contact, force_ipv4).
    # dns_names are extra names to snapshot (CAA) and look up (DNAME) with
    # the watched domains, such as the DNAME owners of a test domain, so a
    # DNAME target change is on record before a certificate needs it.
    def __init__(self, watchlist: Watchlist, sink: ResultSink | None = None, state: StateStore | None = None, *,
                 caa: CaaChecker | None = None, dname: DnameChecker | None = None,
                 poll_interval: float = 15.0, start_at: str = "latest", snapshot_interval: float = 3600.0,
                 reader_options: dict | None = None, reader_factory: Callable[..., LogReader] = make_reader,
                 dns_names: Iterable[str] = ()):
        if start_at not in ("latest", "beginning"):
            raise ValueError("start_at must be 'latest' or 'beginning'")
        self.watchlist = watchlist
        self.sink = sink or ResultSink()
        self.state = state or StateStore()
        self.caa = caa
        self.dname = dname
        self.processor = EntryProcessor(watchlist, caa, dname)
        self.poll_interval = poll_interval
        self.start_at = start_at
        self.snapshot_interval = snapshot_interval
        self.dns_names = list(dns_names)
        self.reader_options = reader_options or {}
        self.reader_factory = reader_factory
        self._workers: dict[bytes, _Worker] = {}
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._running = False

    # Add a log to follow. If the monitor is running, its worker starts now.
    def add_log(self, log_info: LogInfo) -> None:
        if log_info.log_id in self._workers:
            return
        worker = _Worker(log_info, LogStats(log_info.description))
        self._workers[log_info.log_id] = worker
        if self._running:
            self._start_worker(worker)

    # Start one worker thread per log, and the DNS snapshot thread.
    def start(self) -> None:
        if self._running:
            return
        self._stop.clear()
        self._running = True
        for worker in self._workers.values():
            self._start_worker(worker)
        if self.caa or self.dname:
            t = threading.Thread(target=self._snapshot_loop, name="ctwarden-dns", daemon=True)
            t.start()
            self._threads.append(t)

    # Ask every thread to stop and wait up to `timeout` seconds for them.
    def stop(self, timeout: float | None = 30.0) -> None:
        self._stop.set()
        deadline = None if timeout is None else time.monotonic() + timeout
        for t in self._threads:
            t.join(None if deadline is None else max(0.0, deadline - time.monotonic()))
        for worker in self._workers.values():
            if worker.reader is not None:
                worker.reader.close()
                worker.reader = None
        self._threads.clear()
        self._running = False

    # Per-log stats plus totals (entries, certificates, wildcard and CA
    # counts for the prevalence measure, matches, flags).
    def stats(self) -> dict:
        return {"logs": {w.log.log_id_b64: w.stats.to_dict() for w in self._workers.values()},
                "totals": dict(self.processor.counts)}

    # Poll every log once, in this thread (for tests and one-off runs).
    def run_once(self) -> None:
        for worker in self._workers.values():
            if not worker.stats.failed:
                self._poll_safely(worker)

    # Start a worker's thread.
    def _start_worker(self, worker: _Worker) -> None:
        t = threading.Thread(target=self._run_worker, args=(worker,), name=f"ctwarden-{worker.log.description}",
                             daemon=True)
        worker.thread = t
        t.start()
        self._threads.append(t)

    # A worker's loop: poll, then wait poll_interval, until stopped or failed.
    def _run_worker(self, worker: _Worker) -> None:
        while not self._stop.is_set() and not worker.stats.failed:
            self._poll_safely(worker)
            self._stop.wait(self.poll_interval)

    # Poll once, recording errors instead of raising.
    def _poll_safely(self, worker: _Worker) -> None:
        try:
            self._poll(worker)
        except VerificationError as exc:
            worker.stats.failed = True
            worker.stats.errors += 1
            worker.stats.last_error = str(exc)
            log.error("%s: %s; stopping this log", worker.log.description, exc)
        except Exception as exc:  # network trouble, bad responses: try again next poll
            worker.stats.errors += 1
            worker.stats.last_error = f"{type(exc).__name__}: {exc}"
            log.warning("%s: %s", worker.log.description, worker.stats.last_error)

    # The reader for a worker, made on first use.
    def _reader(self, worker: _Worker) -> LogReader:
        if worker.reader is None:
            worker.reader = self.reader_factory(worker.log, sleep=self._stop.wait, **self.reader_options)
        return worker.reader

    # One poll of one log: get the tree head, read up to it, verify the root.
    def _poll(self, worker: _Worker) -> None:
        reader = self._reader(worker)
        stats = worker.stats
        th = reader.latest_tree_head()
        stats.tree_size = max(stats.tree_size, th.tree_size)

        cr = worker.compact_range
        if cr is None:
            cr = self.state.load(worker.log.log_id)
            if cr is None:
                if self.start_at == "latest":
                    cr = reader.compact_range(th)
                    self.state.save(worker.log.log_id, cr, th)
                    stats.verified_size = th.tree_size
                else:
                    cr = CompactRange()
            worker.compact_range = cr
            stats.next_index = cr.size

        if th.tree_size < cr.size:
            return  # an older tree head from a lagging server; try again later
        t = time.monotonic()
        for batch in reader.read(cr.size, th.tree_size):
            t1 = time.monotonic()
            for e in batch:
                cr.append(e.leaf_hash)
            results = self.processor.process(worker.log, batch)
            t2 = time.monotonic()
            self.sink.on_batch(worker.log, results)
            t3 = time.monotonic()
            self._save_when_stored(worker.log, cr)
            t4 = time.monotonic()
            stats.seconds_reading += t1 - t
            stats.seconds_processing += t2 - t1
            stats.seconds_sink += t3 - t2
            stats.seconds_saving += t4 - t3
            t = t4
            now = datetime.now(timezone.utc)
            stats.entries += len(batch)
            stats.next_index = cr.size
            stats.results += len(results)
            if batch and not batch[-1].error:
                stats.last_entry_time = batch[-1].issued_at
            for r in results:
                delay = (now - r.entry.issued_at).total_seconds()
                stats.delay_sum += delay
                stats.delay_count += 1
                stats.delay_max = max(stats.delay_max, delay)
            if self._stop.is_set():
                return
        if cr.size == th.tree_size:
            if cr.root() != th.root_hash:
                raise VerificationError(f"entries up to {th.tree_size} do not match the signed root")
            stats.verified_size = th.tree_size
            self._save_when_stored(worker.log, cr, th)

    # Save a log's position once the sink has stored every result handed to
    # it before now. Reading entries again after a restart is harmless (the
    # sink skips what it already has); skipping entries whose results were
    # lost is not.
    def _save_when_stored(self, info: LogInfo, cr: CompactRange, th: TreeHead | None = None) -> None:
        position = cr.copy()      # cr keeps growing in this thread
        self.sink.after_stored(lambda: self.state.save(info.log_id, position, th), key=info.log_id)

    # Every snapshot_interval: snapshot CAA for the watched domains, the
    # extra dns_names and every CAA owner seen below them, and refresh
    # DNAME observations.
    def _snapshot_loop(self) -> None:
        while not self._stop.is_set():
            try:
                domains = [w.domain for w in self.watchlist.watches()] + self.dns_names
                if self.caa:
                    for name in set(domains) | set(self.caa.tracked):
                        if self._stop.is_set():
                            return
                        self.caa.snapshot(name)
                if self.dname:
                    self.dname.refresh(domains)
            except Exception as exc:
                log.warning("DNS snapshot failed: %s", exc)
            self._stop.wait(self.snapshot_interval)
