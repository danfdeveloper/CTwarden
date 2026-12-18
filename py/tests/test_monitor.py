import shutil
import time

import pytest

from ctwarden.caa import CaaChecker, CaaIdentifierDb
from ctwarden.dname import DnameChecker
from ctwarden.dns import FakeResolver
from ctwarden.log_reader import make_reader
from ctwarden.loglist import RFC6962, STATIC
from ctwarden.monitor import (FLAG_CA, FLAG_CAA, FLAG_DNAME, FLAG_WILDCARD, EntryProcessor, ListSink, Monitor,
                              StateStore)
from ctwarden.watch import Watchlist

from helpers import NOW, Entry, FakeLog, dummy_entry, make_ca, make_cert

TS = int(NOW.timestamp() * 1000)


def cert_entries(ca, start_index):
    certs = [
        (make_cert(["example.com", "www.example.com"], ca, kind="precert", serial=1), True),
        (make_cert(["*.example.com"], ca, serial=2), False),
        (make_cert(["examp1e.com"], ca, serial=3), False),
        (make_cert(["unrelated.org"], ca, serial=4), False),
        (make_cert(["Intermediate"], ca, ca_flag=True, serial=5, cn="Some Intermediate CA"), False),
        (b"garbage", False),
    ]
    return [Entry(der, TS + i, precert=pre, index=start_index + i) for i, (der, pre) in enumerate(certs)]


class DeferredSink(ListSink):
    """Like a background writer: results count as stored only when store() runs."""

    def __init__(self):
        super().__init__()
        self.pending = []

    def after_stored(self, callback, key=None):
        with self._lock:
            self.pending.append(callback)

    def store(self):
        with self._lock:
            pending, self.pending = self.pending, []
        for callback in pending:
            callback()


def make_monitor(log, state=None, sink=None, **kw):
    wl = Watchlist()
    wl.add("example.com")
    sink = sink or ListSink()
    mon = Monitor(wl, sink, state or StateStore(), poll_interval=0.01,
                  reader_factory=lambda info, **o: make_reader(info, log.client(), **o), **kw)
    mon.add_log(log.info)
    return mon, sink


@pytest.mark.parametrize("kind", [RFC6962, STATIC])
def test_end_to_end(kind, tmp_path):
    ca = make_ca()
    log = FakeLog([dummy_entry(i) for i in range(5)], kind)
    state = StateStore(tmp_path)
    mon, sink = make_monitor(log, state)
    mon.run_once()                                    # starts at the current tree head
    assert sink.results == [] and state.load(log.info.log_id).size == 5

    log.grow(cert_entries(ca, 5))
    mon.run_once()
    by_name = {r.cert.dns_names[0]: r for r in sink.results}
    assert set(by_name) == {"example.com", "*.example.com", "examp1e.com", "intermediate"}
    assert {m.kind for m in by_name["example.com"].matches} == {"exact", "subdomain"}
    assert [f.kind for f in by_name["*.example.com"].flags] == [FLAG_WILDCARD]
    assert {m.technique for m in by_name["examp1e.com"].matches} == {"typo", "homoglyph"}
    assert [f.kind for f in by_name["intermediate"].flags] == [FLAG_CA]
    assert by_name["example.com"].entry.is_precert

    stats = mon.stats()
    log_stats = stats["logs"][log.info.log_id_b64]
    assert log_stats["verified_size"] == 11 and log_stats["lag_entries"] == 0 and log_stats["failed"] is False
    assert stats["totals"]["entries"] == 6 and stats["totals"]["parse_errors"] == 1
    assert stats["totals"]["ca"] == 1 and stats["totals"]["wildcard"] == 1

    # a new monitor with the same state resumes where the first stopped
    mon2, sink2 = make_monitor(log, StateStore(tmp_path))
    log.grow([dummy_entry(i) for i in range(11, 20)])
    mon2.run_once()
    assert sink2.results == []
    assert mon2.stats()["totals"]["entries"] == 9
    assert StateStore(tmp_path).load(log.info.log_id).size == 20


def test_position_saved_only_after_results_stored(tmp_path):
    ca = make_ca()
    log = FakeLog([dummy_entry(i) for i in range(5)], RFC6962)
    state = StateStore(tmp_path / "state")
    mon, sink = make_monitor(log, state, DeferredSink())
    mon.run_once()
    assert state.load(log.info.log_id).size == 5      # the starting position needs no results stored

    log.grow(cert_entries(ca, 5))
    mon.run_once()
    assert len(sink.results) == 4
    assert state.load(log.info.log_id).size == 5      # results not stored yet: position not moved
    assert mon.stats()["logs"][log.info.log_id_b64]["next_index"] == 11

    # a crash now: a new monitor on the saved state finds the results again
    shutil.copytree(tmp_path / "state", tmp_path / "crashed")
    mon2, sink2 = make_monitor(log, StateStore(tmp_path / "crashed"))
    mon2.run_once()
    assert len(sink2.results) == 4

    sink.store()                                      # once stored, the position moves on
    assert state.load(log.info.log_id).size == 11
    assert not list((tmp_path / "state").glob("*.tmp"))


def test_verification_failure_stops_log():
    log = FakeLog([dummy_entry(i) for i in range(5)], RFC6962)
    mon, sink = make_monitor(log)
    mon.run_once()
    log.grow([dummy_entry(i) for i in range(5, 9)])
    # the log signs a root that does not match its entries
    log.tamper_root = True
    mon.run_once()
    s = mon.stats()["logs"][log.info.log_id_b64]
    assert s["failed"] and "signed root" in s["last_error"]


def test_start_at_beginning():
    log = FakeLog([dummy_entry(i) for i in range(300)], STATIC)
    mon, _ = make_monitor(log, start_at="beginning")
    mon.run_once()
    assert mon.stats()["logs"][log.info.log_id_b64]["verified_size"] == 300


def test_threads_start_and_stop():
    ca = make_ca()
    log = FakeLog([dummy_entry(i) for i in range(3)], RFC6962)
    mon, sink = make_monitor(log)
    mon.start()
    time.sleep(0.2)
    log.grow(cert_entries(ca, 3))
    deadline = time.time() + 5
    while len(sink.results) < 4 and time.time() < deadline:
        time.sleep(0.05)
    mon.stop()
    assert len(sink.results) == 4


def test_caa_and_dname_flags():
    ca = make_ca()
    ski = ca[1].extensions.get_extension_for_oid(
        __import__("cryptography").x509.oid.ExtensionOID.SUBJECT_KEY_IDENTIFIER).value.digest.hex()
    db = CaaIdentifierDb()
    db.load_ccadb_csv(f'"Subject","Subject Key Identifier (Hex)","Intermediate Certificate","Recognized CAA Domains"\n'
                      f'"CN=Test CA","{ski}","Test CA","goodca.example"\n')
    r = FakeResolver()
    r.set("example.com", "CAA", [(0, "issue", "otherca.example")])
    r.set("legacy.example.com", "DNAME", ["example.net"])
    r.set_nxdomain("example.net")
    caa = CaaChecker(r, db)
    wl = Watchlist()
    wl.add("example.com")
    proc = EntryProcessor(wl, caa, DnameChecker(r, caa))
    log = FakeLog([], RFC6962)
    entries = [Entry(make_cert(["www.example.com", "*.legacy.example.com"], ca, kind="precert", serial=1), TS,
                     precert=True),
               Entry(make_cert(["www.example.com", "*.legacy.example.com"], ca, kind="precert", serial=1), TS,
                     precert=True)]
    from ctwarden.x509 import decode_entry
    decoded = [decode_entry(e.leaf_input, e.extra_data, i) for i, e in enumerate(entries)]
    results = proc.process(log.info, decoded)
    flags = {(f.kind, f.name) for f in results[0].flags}
    assert (FLAG_CAA, "www.example.com") in flags
    assert (FLAG_WILDCARD, "*.legacy.example.com") in flags
    dname = [f for f in results[0].flags if f.kind == FLAG_DNAME][0]
    assert dname.detail["owner"] == "legacy.example.com" and set(dname.detail["conditions"]) == {1, 2, 4}
    # the second entry (a different certificate, same names) is checked too; the cache is per dedup key
    assert len(results) == 2
