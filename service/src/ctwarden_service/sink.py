"""A ResultSink that writes monitor results into the database."""

from __future__ import annotations

import logging
import queue
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from sqlalchemy import insert, select, update
from sqlalchemy.orm import sessionmaker

from ctwarden.loglist import LogInfo
from ctwarden.monitor import Result, ResultSink

from .models import Certificate, CertVariant, FlagRow, LogEntryRow, MatchRow, Watch

logger = logging.getLogger("ctwarden_service")

RETRY_PAUSES = (1.0, 5.0, 30.0)   # seconds between attempts at a failed database write


@dataclass
class _AfterStored:
    """A callback queued behind the batches it waits for."""

    callback: Callable[[], None]
    key: object = None


class DbSink(ResultSink):
    """Stores results: certificates (merged by dedup key), variants, log
    entries, matches and flags.

    on_batch() only puts the batch on a queue; one writer thread takes
    everything queued and writes it in a single transaction, with a fixed
    number of bulk queries (look up what exists, insert what is missing).
    So log workers never wait for the database, unless the queue is full
    (max_queue batches), which slows them down instead of using unbounded
    memory. Rows that already exist are skipped, so re-processing entries
    after a restart is harmless.

    The monitor saves log positions through after_stored(): the callback
    goes on the same queue and runs right after the transaction holding the
    batches before it commits. So batches lost when the process is killed
    are read again after a restart (close() writes them on a normal
    shutdown). A failed write is tried again (RETRY_PAUSES); if it still
    fails, `failed` is set and no more positions are saved, so a restart
    reads everything since then again. background=False writes in the
    caller's thread instead (for tests).
    """

    # Remember the session factory and start the writer thread.
    # lookalike_sample is the share (0-1) of lookalike-only results to keep
    # (see keep()).
    def __init__(self, sessions: sessionmaker, max_queue: int = 1000, background: bool = True,
                 lookalike_sample: float = 1.0):
        self.sessions = sessions
        self.lookalike_sample = lookalike_sample
        self._queue: queue.Queue = queue.Queue(maxsize=max_queue)
        self._lock = threading.Lock()
        self._thread = None
        self.failed = False          # a write failed for good: positions are no longer saved
        if background:
            self._thread = threading.Thread(target=self._run, name="ctwarden-db", daemon=True)
            self._thread.start()

    # Should this result be stored? Everything is, except results that are
    # only lookalike hits (no direct match, not a CA, no flag): watching
    # popular domains for lookalikes matches tens of thousands of
    # certificates an hour, so only a fixed share of those is kept. The
    # choice depends on the dedup key alone, so a precertificate and its
    # final certificate, in any log, are kept or dropped together, and the
    # sample is unbiased. Every hit is still counted in the monitor's stats.
    def keep(self, r: Result) -> bool:
        if r.flags or r.cert.is_ca or any(m.kind != "lookalike" for m in r.matches):
            return True
        return int.from_bytes(r.dedup_key[:8], "big") < self.lookalike_sample * 2 ** 64

    # Queue one batch of results (or write it now if not in background mode).
    def on_batch(self, log: LogInfo, results: list[Result]) -> None:
        if self.lookalike_sample < 1.0:
            results = [r for r in results if self.keep(r)]
        if not results:
            return
        if self._thread is None:
            self.write([(log, results)])
        else:
            self._queue.put((log, results))

    # Run `callback` once every batch queued before it is written: at once
    # when writing in the caller's thread, otherwise from the writer thread,
    # after the commit. Of several callbacks with the same key written
    # together, only the last runs (a log's latest position replaces the
    # earlier ones).
    def after_stored(self, callback: Callable[[], None], key: object = None) -> None:
        if self._thread is None:
            callback()
        else:
            self._queue.put(_AfterStored(callback, key))

    # How many batches and callbacks are waiting for the writer.
    def queued(self) -> int:
        return self._queue.qsize()

    # Wait until everything queued so far has been written.
    def flush(self) -> None:
        if self._thread is not None:
            self._queue.join()

    # Write what is queued and stop the writer thread.
    def close(self) -> None:
        if self._thread is not None:
            self._queue.put(None)
            self._thread.join()
            self._thread = None

    # The writer thread: take a batch, plus whatever else is waiting, write
    # the batches together, then run the callbacks that were waiting for them.
    def _run(self) -> None:
        while True:
            items = [self._queue.get()]
            while items[-1] is not None and len(items) < 1000:
                try:
                    items.append(self._queue.get_nowait())
                except queue.Empty:
                    break
            batches = [i for i in items if isinstance(i, tuple)]
            if self._write_with_retries(batches):
                self._run_callbacks([i for i in items if isinstance(i, _AfterStored)])
            for _ in items:
                self._queue.task_done()
            if items[-1] is None:
                return

    # Write batches, trying again after each pause in RETRY_PAUSES. True if
    # they were written (and no earlier write failed for good).
    def _write_with_retries(self, batches: list) -> bool:
        if not batches:
            return not self.failed
        for attempt, pause in enumerate((*RETRY_PAUSES, None)):
            try:
                self.write(batches)
                return not self.failed
            except Exception:
                if pause is None:
                    logger.exception("writing %d batches to the database failed %d times; log positions are no "
                                     "longer saved, so restart the service to read these entries again",
                                     len(batches), attempt + 1)
                else:
                    logger.warning("writing %d batches to the database failed; trying again in %.0f s",
                                   len(batches), pause, exc_info=True)
                    time.sleep(pause)
        self.failed = True
        return False

    # Run callbacks in order, only the last of those sharing a key.
    @staticmethod
    def _run_callbacks(pending: list[_AfterStored]) -> None:
        last = {p.key: i for i, p in enumerate(pending) if p.key is not None}
        for i, p in enumerate(pending):
            if p.key is not None and last[p.key] != i:
                continue
            try:
                p.callback()
            except Exception:
                logger.exception("saving a log position failed")

    # Write batches of results in one transaction.
    def write(self, items: list[tuple[LogInfo, list[Result]]]) -> None:
        results = [r for _, rs in items for r in rs]
        with self._lock, self.sessions.begin() as s:
            watch_ids = set(s.scalars(select(Watch.id)))
            cert_ids = self._certificates(s, results)
            self._variants(s, results, cert_ids)
            for log, rs in items:
                self._entries(s, log, rs)
            self._matches(s, results, cert_ids, watch_ids)
            self._flags(s, results, cert_ids)

    # Insert new certificates and move first_seen earlier where needed.
    # Returns {dedup key hex: certificate id}.
    @staticmethod
    def _certificates(s, results: list[Result]) -> dict[str, int]:
        earliest: dict[str, tuple[datetime, Result]] = {}
        for r in results:
            k, t = r.dedup_key.hex(), r.entry.issued_at
            if k not in earliest or t < earliest[k][0]:
                earliest[k] = (t, r)
        rows = s.execute(select(Certificate.dedup_key, Certificate.id, Certificate.first_seen)
                         .where(Certificate.dedup_key.in_(list(earliest)))).all()
        existing = {k: (cid, _aware(fs)) for k, cid, fs in rows}
        new = []
        for k, (t, r) in earliest.items():
            if k in existing:
                cid, fs = existing[k]
                if t < fs:
                    s.execute(update(Certificate).where(Certificate.id == cid).values(first_seen=t))
                continue
            c = r.cert
            new.append(dict(dedup_key=k, names=c.dns_names, subject=c.subject, issuer=c.issuer,
                            issuer_cn=c.issuer_cn, authority_key_id=c.authority_key_id, serial=c.serial,
                            not_before=c.not_before, not_after=c.not_after, is_ca=c.is_ca,
                            is_wildcard=c.is_wildcard, first_seen=t))
        if new:
            s.execute(insert(Certificate), new)
        ids = s.execute(select(Certificate.dedup_key, Certificate.id)
                        .where(Certificate.dedup_key.in_(list(earliest)))).all()
        return dict(ids)

    # Insert DER encodings not stored yet.
    @staticmethod
    def _variants(s, results: list[Result], cert_ids: dict[str, int]) -> None:
        wanted = {r.cert.sha256: r for r in results}
        have = set(s.scalars(select(CertVariant.sha256).where(CertVariant.sha256.in_(list(wanted)))))
        new = [dict(sha256=sha, certificate_id=cert_ids[r.dedup_key.hex()], is_precert=r.entry.is_precert,
                    der=r.cert.der) for sha, r in wanted.items() if sha not in have]
        if new:
            s.execute(insert(CertVariant), new)

    # Insert log entries not stored yet.
    @staticmethod
    def _entries(s, log: LogInfo, results: list[Result]) -> None:
        wanted = {r.entry.index: r for r in results}
        have = set(s.scalars(select(LogEntryRow.entry_index).where(
            LogEntryRow.log_id == log.log_id_b64, LogEntryRow.entry_index.in_(list(wanted)))))
        new = [dict(log_id=log.log_id_b64, entry_index=i, log_name=log.description, sha256=r.cert.sha256,
                    timestamp=r.entry.issued_at, seen_at=r.seen_at) for i, r in wanted.items() if i not in have]
        if new:
            s.execute(insert(LogEntryRow), new)

    # Insert matches not stored yet (skipping watches deleted meanwhile).
    @staticmethod
    def _matches(s, results: list[Result], cert_ids: dict[str, int], watch_ids: set[int]) -> None:
        wanted = {}
        for r in results:
            cid = cert_ids[r.dedup_key.hex()]
            for m in r.matches:
                if m.watch_id in watch_ids:
                    wanted[(cid, m.watch_id, m.name, m.kind, m.technique or "")] = None
        if not wanted:
            return
        have = set(s.execute(select(MatchRow.certificate_id, MatchRow.watch_id, MatchRow.name, MatchRow.kind,
                                    MatchRow.technique)
                             .where(MatchRow.certificate_id.in_({k[0] for k in wanted}))).all())
        new = [dict(certificate_id=c, watch_id=w, name=n, kind=k, technique=t)
               for (c, w, n, k, t) in wanted if (c, w, n, k, t) not in have]
        if new:
            s.execute(insert(MatchRow), new)

    # Insert flags not stored yet.
    @staticmethod
    def _flags(s, results: list[Result], cert_ids: dict[str, int]) -> None:
        wanted = {}
        for r in results:
            cid = cert_ids[r.dedup_key.hex()]
            for f in r.flags:
                wanted.setdefault((cid, f.kind, f.name or ""), (f.detail, r.entry.issued_at))
        if not wanted:
            return
        have = set(s.execute(select(FlagRow.certificate_id, FlagRow.kind, FlagRow.name)
                             .where(FlagRow.certificate_id.in_({k[0] for k in wanted}))).all())
        new = [dict(certificate_id=c, kind=k, name=n, detail=d, created_at=t)
               for (c, k, n), (d, t) in wanted.items() if (c, k, n) not in have]
        if new:
            s.execute(insert(FlagRow), new)


# SQLite returns naive datetimes; treat them as UTC.
def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
