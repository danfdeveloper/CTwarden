from datetime import datetime, timezone

from sqlalchemy import select

from ctwarden.dns import FakeResolver
from ctwarden.monitor import EntryProcessor
from ctwarden.watch import Watchlist
from ctwarden_service.db import make_engine, make_sessionmaker
from ctwarden_service.models import DnsObservation, LogEntryRow, RunRow, StatsSnapshot
from ctwarden_service.recorder import Recorder
from ctwarden_service.sink import DbSink

from test_api import LOG, entries_for, make_pair

T = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)


class FakeMonitor:
    def __init__(self):
        self.entries = 0

    def stats(self):
        return {"logs": {"bG9n": {"log": "Test Log", "entries": self.entries, "lag_entries": 5}},
                "totals": {"entries": self.entries, "wildcard": 1}}


def setup():
    sessions = make_sessionmaker(make_engine("sqlite+pysqlite:///:memory:"))
    with sessions.begin() as s:
        s.add(RunRow(id="run-1", settings={}))
    return sessions


def test_stats_snapshots_and_stop():
    sessions = setup()
    mon = FakeMonitor()
    rec = Recorder(sessions, mon, Watchlist(), "run-1", stats_interval=60, dns_interval=0, resolver=FakeResolver())
    mon.entries = 10
    rec.record_stats(T)
    mon.entries = 25
    rec.stop()                                  # writes a last snapshot and the stop time
    with sessions() as s:
        rows = s.scalars(select(StatsSnapshot).order_by(StatsSnapshot.id)).all()
        assert [(r.log_id, r.data["entries"]) for r in rows] == [("bG9n", 10), (None, 10), ("bG9n", 25), (None, 25)]
        assert rows[0].log_name == "Test Log" and rows[0].run_id == "run-1"
        assert s.get(RunRow, "run-1").stopped_at is not None


def test_dns_observations():
    sessions = setup()
    resolver = FakeResolver()
    resolver.set("example.com", "CAA", [(0, "issue", "letsencrypt.org")], ttl=600)
    resolver.set("old.example.com", "DNAME", ["target.example.net"])
    wl = Watchlist()
    wl.add("example.com")
    rec = Recorder(sessions, FakeMonitor(), wl, "run-1", stats_interval=0, dns_interval=3600,
                   dns_names=["old.example.com", "a.old.example.com"], resolver=resolver)
    rec.observe_dns(T)
    with sessions() as s:
        obs = {o.name: o for o in s.scalars(select(DnsObservation))}
    assert set(obs) == {"example.com", "old.example.com", "a.old.example.com"}
    assert obs["example.com"].caa_owner == "example.com" and obs["example.com"].caa_ttl == 600
    assert obs["example.com"].caa_records == ['0 issue "letsencrypt.org"'] and obs["example.com"].dname_owner is None
    assert (obs["old.example.com"].dname_owner, obs["old.example.com"].dname_target) == (
        "old.example.com", "target.example.net")
    assert (obs["a.old.example.com"].dname_owner, obs["a.old.example.com"].dname_target) == (
        "old.example.com", "target.example.net")


def test_seen_at_stored():
    sessions = setup()
    wl = Watchlist()
    wl.add("example.com")
    pre, final = make_pair(["www.example.com"])
    results = EntryProcessor(wl).process(LOG, entries_for(pre, final, 0))
    DbSink(sessions, background=False).on_batch(LOG, results)
    with sessions() as s:
        rows = s.scalars(select(LogEntryRow)).all()
    assert len(rows) == 2 and all(r.seen_at is not None and r.seen_at.replace(tzinfo=timezone.utc) >= r.timestamp
                                  .replace(tzinfo=timezone.utc) for r in rows)


def test_only_new_names_observed():
    sessions = setup()
    wl = Watchlist()
    wl.add("example.com")
    rec = Recorder(sessions, FakeMonitor(), wl, "run-1", stats_interval=0, dns_interval=3600, resolver=FakeResolver())
    rec.observe_dns(T)
    wl.add("example.org")
    rec.observe_dns(T, only_new=True)            # only the watch added since
    rec.observe_dns(T, only_new=True)            # nothing new
    with sessions() as s:
        names = sorted(o.name for o in s.scalars(select(DnsObservation)))
    assert names == ["example.com", "example.org"]


def test_lookalike_only_results_sampled():
    wl = Watchlist()
    wl.add("example.com", lookalikes=True, subdomains=False)
    pre, final = make_pair(["examp1e.com"])
    results = EntryProcessor(wl).process(LOG, entries_for(pre, final, 0))
    assert results and all(m.kind == "lookalike" for r in results for m in r.matches)
    keep_all, keep_none = DbSink(None, background=False, lookalike_sample=1.0), DbSink(None, background=False,
                                                                                     lookalike_sample=0.0)
    assert all(keep_all.keep(r) for r in results) and not any(keep_none.keep(r) for r in results)
    # A direct match is always kept.
    pre, final = make_pair(["www.example.com"])
    wl.add("example.com", subdomains=True)
    direct = EntryProcessor(wl).process(LOG, entries_for(pre, final, 0))
    assert direct and all(keep_none.keep(r) for r in direct)
