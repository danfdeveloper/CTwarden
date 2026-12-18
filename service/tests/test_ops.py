"""Running unattended: positions saved only after results are stored, the
health check, the code version kept with each run, and the reports that
account for restarts."""

import threading
import time
from datetime import timedelta

from sqlalchemy import select

from ctwarden.monitor import EntryProcessor
from ctwarden.watch import Watchlist
from ctwarden_service import experiment, sink as sink_module
from ctwarden_service.db import make_engine, make_sessionmaker
from ctwarden_service.models import LogEntryRow, RunRow, StatsSnapshot
from ctwarden_service.sink import DbSink

from test_api import LOG, NOW, client, entries_for, make_pair  # noqa: F401  (client is a fixture)


def results_for(*names_list):
    wl = Watchlist()
    wl.add("example.com")
    batch = []
    for i, names in enumerate(names_list):
        batch += entries_for(*make_pair(names), 10 * i)
    return EntryProcessor(wl).process(LOG, batch)


def memory_sessions():
    return make_sessionmaker(make_engine("sqlite+pysqlite:///:memory:"))


# Make sink.write wait for `release` the first time it is called.
def block_first_write(sink, release: threading.Event):
    real, calls = sink.write, []

    def write(items):
        calls.append(len(items))
        if len(calls) == 1:
            release.wait(10)
        real(items)
    sink.write = write
    return calls


def test_callback_runs_only_after_the_commit():
    sessions = memory_sessions()
    sink = DbSink(sessions)
    release, called = threading.Event(), []
    block_first_write(sink, release)
    sink.on_batch(LOG, results_for(["www.example.com"]))
    sink.after_stored(lambda: called.append(1))
    time.sleep(0.3)
    assert called == []                                   # the batch is not written yet
    release.set()
    sink.flush()
    assert called == [1]
    with sessions() as s:
        assert len(s.scalars(select(LogEntryRow)).all()) == 2
    sink.close()


def test_callbacks_with_one_key_merge():
    sink = DbSink(memory_sessions())
    release, called = threading.Event(), []
    block_first_write(sink, release)
    sink.on_batch(LOG, results_for(["a.example.com"]))
    time.sleep(0.2)                                       # the writer now waits inside the first write
    sink.on_batch(LOG, results_for(["b.example.com"]))
    for name, key in (("a1", "a"), ("b1", "b"), ("a2", "a"), ("a3", "a"), ("none", None)):
        sink.after_stored(lambda name=name: called.append(name), key=key)
    release.set()
    sink.close()
    assert called == ["b1", "a3", "none"]


def test_failed_writes_stop_saving_positions(monkeypatch):
    monkeypatch.setattr(sink_module, "RETRY_PAUSES", (0.0, 0.0))
    sink = DbSink(memory_sessions())
    attempts, called = [], []
    real = sink.write

    def failing(items):
        attempts.append(1)
        raise RuntimeError("disk full")
    sink.write = failing
    sink.on_batch(LOG, results_for(["www.example.com"]))
    sink.after_stored(lambda: called.append("first"))
    sink.flush()
    assert len(attempts) == 3 and sink.failed and called == []

    sink.write = real                                     # the database works again, but positions stay
    sink.on_batch(LOG, results_for(["mail.example.com"]))  # frozen until a restart reads the lost entries
    sink.after_stored(lambda: called.append("second"))
    sink.close()
    assert called == []


def test_a_retried_write_still_saves(monkeypatch):
    monkeypatch.setattr(sink_module, "RETRY_PAUSES", (0.0, 0.0))
    sink = DbSink(memory_sessions())
    real, called, attempts = sink.write, [], []

    def flaky(items):
        attempts.append(1)
        if len(attempts) == 1:
            raise RuntimeError("database is locked")
        real(items)
    sink.write = flaky
    sink.on_batch(LOG, results_for(["www.example.com"]))
    sink.after_stored(lambda: called.append(1))
    sink.close()
    assert len(attempts) == 2 and called == [1] and not sink.failed


class FakeMonitor:
    def stats(self):
        return {"logs": {
            "a": {"log": "Quiet Log", "lag_entries": 0, "lag_seconds": 90000, "failed": False},
            "b": {"log": "Slow Log", "lag_entries": 5000, "lag_seconds": 7200, "failed": False},
            "c": {"log": "Bad Log", "lag_entries": 0, "lag_seconds": 10, "failed": True}}, "totals": {}}


def test_health(client):  # noqa: F811
    assert client.get("/health").json()["problems"] == []
    state = client.app.state
    state.monitor, state.sink = FakeMonitor(), DbSink(None, background=False)
    state.sink.failed = True
    body = client.get("/health").json()
    assert body["logs"] == 3 and body["logs_behind"] == ["Slow Log"] and body["db_queue"] == 0
    assert len(body["problems"]) == 2
    assert "database writes failed" in body["problems"][0] and "Bad Log" in body["problems"][1]
    state.monitor = state.sink = None


def test_run_keeps_its_code_version(client):  # noqa: F811
    with client.app.state.sessions() as s:
        run = s.get(RunRow, client.app.state.run_id)
    code = run.settings["code"]
    assert {"git_commit", "git_changes", "python", "packages"} <= set(code)
    assert "ctwarden" in code["packages"] and "ctwarden-service" in code["packages"]


def test_after_restart():
    t = NOW
    starts = [t, t + timedelta(hours=10)]
    assert not experiment.after_restart(t + timedelta(hours=1), t + timedelta(hours=1, seconds=5), starts)
    assert not experiment.after_restart(t - timedelta(minutes=1), t + timedelta(seconds=5), starts)  # first run
    assert experiment.after_restart(t + timedelta(hours=5), t + timedelta(hours=10, minutes=3), starts)
    assert not experiment.after_restart(t + timedelta(hours=11), t + timedelta(hours=11, seconds=5), starts)


def test_runs_and_performance_reports(tmp_path, capsys):
    url = f"sqlite+pysqlite:///{tmp_path / 'r.db'}"
    sessions = make_sessionmaker(make_engine(url))
    t = NOW
    with sessions.begin() as s:
        s.add(RunRow(id="run-one-x", started_at=t - timedelta(hours=1), stopped_at=None,
                     settings={"code": {"git_commit": "a" * 40, "git_changes": False}}))
        s.add(RunRow(id="run-two-x", started_at=t + timedelta(hours=3),
                     settings={"code": {"git_commit": "b" * 40, "git_changes": True}}))
        for run, at, entries in (("run-one-x", t - timedelta(hours=1), 0), ("run-one-x", t + timedelta(hours=1), 100),
                                 ("run-two-x", t + timedelta(hours=3), 0), ("run-two-x", t + timedelta(hours=5), 300)):
            s.add(StatsSnapshot(run_id=run, taken_at=at, log_id="bG9n", log_name="Test Log",
                                data={"entries": entries, "lag_entries": 0, "lag_seconds": 1.0}))
    sink = DbSink(sessions, background=False)
    live = results_for(["www.example.com"])
    for r in live:                                        # issued at NOW, seen 30 s later by run one
        r.seen_at = r.entry.issued_at + timedelta(seconds=30)
    sink.on_batch(LOG, live)
    late = results_for(["mail.example.com"])
    for r in late:                                        # issued while down, found by run two
        r.entry.index += 100
        r.entry.timestamp = int((t + timedelta(hours=2)).timestamp() * 1000)
        r.seen_at = t + timedelta(hours=3, minutes=1)
    sink.on_batch(LOG, late)

    experiment.main(["runs", "--database", url])
    out = capsys.readouterr().out
    assert "crashed or killed" in out and "running?" in out
    assert "aaaaaaaaaa" in out and "bbbbbbbbbb+changes" in out and "2.0" in out   # 2 h down between runs
    assert "recorded 4.0 h of 6.0 h" in out and "different code" in out

    experiment.main(["performance", "--database", url])
    out = capsys.readouterr().out
    assert "detection delay over 2 stored entries" in out
    assert "not counted above: 2 entries found while catching up" in out


def test_dns_servers_setting(monkeypatch):
    from ctwarden_service.config import Settings
    monkeypatch.setenv("CTWARDEN_DNS_SERVERS", "1.1.1.1, 8.8.8.8")
    assert Settings.from_env().dns_servers == ("1.1.1.1", "8.8.8.8")
    monkeypatch.delenv("CTWARDEN_DNS_SERVERS")
    assert Settings.from_env().dns_servers == ()
