"""Records the experiment's time series in the database while the service runs.

Two things can only be measured live, so they are saved as they happen:

- the monitor's stats (throughput, lag, detection delay, the prevalence
  counters) every stats_interval seconds, one row per log plus one for the
  totals, tagged with the run, since the counters restart with each run;
- the CAA and DNAME records of the watched domains (and any extra names)
  every dns_interval seconds, since DNS keeps no history.
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone
from typing import Iterable

from sqlalchemy import update
from sqlalchemy.orm import sessionmaker

from ctwarden.caa import CaaChecker, CaaIdentifierDb
from ctwarden.dname import DnameChecker
from ctwarden.dns import DnsResolver
from ctwarden.watch import Watchlist

from .models import DnsObservation, RunRow, StatsSnapshot

log = logging.getLogger("ctwarden_service")

NEW_NAME_CHECK = 60.0    # seconds between checks for names not observed yet


class Recorder:
    """Saves stats snapshots and DNS observations on two timers."""

    # Set what to record from, where to, and how often (0 turns a timer off).
    def __init__(self, sessions: sessionmaker, monitor, watchlist: Watchlist, run_id: str,
                 stats_interval: float = 60.0, dns_interval: float = 3600.0, dns_names: Iterable[str] = (),
                 resolver: DnsResolver | None = None):
        self.sessions = sessions
        self.monitor = monitor
        self.watchlist = watchlist
        self.run_id = run_id
        self.stats_interval = stats_interval
        self.dns_interval = dns_interval
        self.dns_names = list(dns_names)
        self.resolver = resolver or DnsResolver()
        self._caa = CaaChecker(self.resolver, CaaIdentifierDb())
        self._dname = DnameChecker(self.resolver)
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._observed: set[str] = set()
        self._last_stats: float | None = None     # time.monotonic() of the last snapshot saved (or start)

    # Start the two timer threads (the first DNS observation happens at once).
    def start(self) -> None:
        self._last_stats = time.monotonic()
        for interval, job, name in ((self.stats_interval, self.record_stats, "ctwarden-stats"),
                                    (self.dns_interval, self.observe_dns, "ctwarden-dns-observe")):
            if interval > 0:
                t = threading.Thread(target=self._loop, args=(interval, job), name=name, daemon=True)
                t.start()
                self._threads.append(t)

    # Stop the timers, save a last stats snapshot and mark the run stopped.
    # Call after the monitor has stopped, so the last snapshot has its final counts.
    def stop(self) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=30)
        if self.stats_interval > 0:
            self._safely(self.record_stats)
        with self.sessions.begin() as s:
            s.execute(update(RunRow).where(RunRow.id == self.run_id).values(stopped_at=datetime.now(timezone.utc)))

    # Run `job` every `interval` seconds until stopped. The DNS job runs at
    # once, and also every NEW_NAME_CHECK seconds for names not observed
    # yet (watches added while running), so they don't wait a whole interval.
    def _loop(self, interval: float, job) -> None:
        if job != self.observe_dns:
            while not self._stop.wait(interval):
                self._safely(job)
            return
        next_full = 0.0
        while True:
            now = time.monotonic()
            if now >= next_full:
                self._safely(self.observe_dns)
                next_full = now + interval
            else:
                self._safely(lambda: self.observe_dns(only_new=True))
            if self._stop.wait(min(NEW_NAME_CHECK, max(0.0, next_full - time.monotonic()))):
                return

    # Run a job, logging instead of raising (a failed snapshot must not stop the timer).
    @staticmethod
    def _safely(job) -> None:
        try:
            job()
        except Exception:
            log.exception("recording failed")

    # Save the monitor's current stats: a row per log and one for the totals.
    def record_stats(self, now: datetime | None = None) -> None:
        now = now or datetime.now(timezone.utc)
        stats = self.monitor.stats()
        rows = [StatsSnapshot(run_id=self.run_id, taken_at=now, log_id=log_id, log_name=data.get("log", ""),
                              data=data) for log_id, data in stats["logs"].items()]
        rows.append(StatsSnapshot(run_id=self.run_id, taken_at=now, log_id=None, log_name="", data=stats["totals"]))
        with self.sessions.begin() as s:
            s.add_all(rows)
        self._last_stats = time.monotonic()

    # Seconds since the last stats snapshot was saved (or since start), or
    # None if stats are not being recorded.
    def stats_age(self) -> float | None:
        if self.stats_interval <= 0 or self._last_stats is None:
            return None
        return time.monotonic() - self._last_stats

    # Look up and save CAA and DNAME for every watched domain and extra name
    # (only those never observed by this recorder, if only_new).
    def observe_dns(self, now: datetime | None = None, only_new: bool = False) -> None:
        names = sorted({w.domain for w in self.watchlist.watches()} | set(self.dns_names))
        if only_new:
            names = [n for n in names if n not in self._observed]
        self._observed.update(names)
        rows = []
        for name in names:
            if self._stop.is_set():
                break
            rows.append(self.observe(name, now))
        with self.sessions.begin() as s:
            s.add_all(rows)

    # One observation: the relevant CAA RRset (climbing to parents as RFC
    # 8659 says) and the DNAME at the name or the one above it, if any.
    def observe(self, name: str, now: datetime | None = None) -> DnsObservation:
        now = now or datetime.now(timezone.utc)
        policy = self._caa.relevant_policy(name, use_cache=False)
        dname_owner = dname_target = None
        answer = self.resolver.query(name, "DNAME")
        if answer.records:
            dname_owner, dname_target = name, answer.records[0]
        else:
            info = self._dname.find_dname(name, now)
            if info is not None:
                dname_owner, dname_target = info.owner, info.target
        return DnsObservation(
            taken_at=now, name=name, caa_ok=policy is not None,
            caa_owner=policy.owner if policy else None,
            caa_records=[str(r) for r in policy.records] if policy else [],
            caa_ttl=policy.ttl if policy and policy.owner else None,
            dname_owner=dname_owner, dname_target=dname_target)
