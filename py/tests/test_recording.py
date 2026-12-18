import json

import pytest

from ctwarden.log_reader import make_reader
from ctwarden.loglist import RFC6962, STATIC
from ctwarden.recording import (RecordingWriter, compare, load_zone, lookalike_recall, plan_batches, read_recording,
                                record_log, replay)
from ctwarden.watch import Watchlist
from ctwarden.x509 import parse_certificate

from helpers import NOW, Entry, FakeLog, dummy_entry, make_ca, make_cert

TS = int(NOW.timestamp() * 1000)


def fake_log(kind):
    ca = make_ca("Rec CA")
    entries = [dummy_entry(i) for i in range(300)]
    entries.append(Entry(make_cert(["www.example.com"], ca, kind="precert", serial=1), TS, precert=True, index=300))
    entries.append(Entry(make_cert(["*.example.com"], ca, serial=2), TS, index=301))
    entries.append(Entry(make_cert(["examp1e.com"], ca, serial=3), TS, index=302))
    return FakeLog(entries, kind, max_batch=100)


def test_plan_batches():
    assert plan_batches(0, 1000, 300) == [(512, 256), (768, 232)]
    assert plan_batches(0, 600, 1000) == [(0, 256), (256, 256), (512, 88)]
    sample = plan_batches(0, 100_000, 1000, sample=True)
    assert len(sample) == 4 and all(first % 256 == 0 for first, _ in sample)
    assert sample == plan_batches(0, 100_000, 1000, sample=True)          # same seed, same sample


@pytest.mark.parametrize("kind", [RFC6962, STATIC])
def test_record_and_replay(kind, tmp_path):
    log = fake_log(kind)
    reader = make_reader(log.info, log.client())
    reader.latest_tree_head()
    path = str(tmp_path / "rec.ctwrec")
    with RecordingWriter(path) as w:
        assert record_log(reader, w, plan_batches(0, log.size, 40)) == 47      # whole batches: 256..302
    entries = [e for _, batch in read_recording(path) for e in batch]
    assert [e.index for e in entries] == list(range(256, 303))
    assert [e.leaf_input for e in entries] == [e.leaf_input for e in log.entries[256:303]]

    wl = Watchlist()
    wl.add("example.com", watch_id=7)
    out = list(replay(path, wl))
    summary = out[-1]["summary"]
    results = out[:-1]
    assert summary["entries"] == 47 and summary["results"] == 3
    by_name = {r["names"][0]: r for r in results}
    assert by_name["*.example.com"]["flags"] == [["wildcard", "*.example.com"]]
    assert {m[3] for m in by_name["examp1e.com"]["matches"]} == {"typo", "homoglyph"}
    assert by_name["www.example.com"]["matches"] == [["example.com", "www.example.com", "subdomain", ""]]


def test_replay_with_zone_flags_caa_and_compare(tmp_path):
    log = fake_log(RFC6962)
    reader = make_reader(log.info, log.client())
    reader.latest_tree_head()
    path = str(tmp_path / "rec.ctwrec")
    with RecordingWriter(path) as w:
        record_log(reader, w, [(300, 3)])
    zone = {"records": {"example.com": {"CAA": [[0, "issue", "other-ca.example"]]}}, "nxdomain": []}
    (tmp_path / "zone.json").write_text(json.dumps(zone))
    aki = parse_certificate(log.entries[300].cert_der).authority_key_id
    ccadb = tmp_path / "ccadb.csv"
    ccadb.write_text('"Subject","Subject Key Identifier (Hex)","Intermediate Certificate","Recognized CAA Domains"\n'
                     f'"CN=Rec CA","{aki.upper()}","Rec CA","rec-ca.example"\n')
    wl = Watchlist()
    wl.add("example.com")
    lines = []
    for name in ("a.jsonl", "b.jsonl"):
        with open(tmp_path / name, "w") as f:
            for rec in replay(path, wl, load_zone(str(tmp_path / "zone.json")), str(ccadb)):
                f.write(json.dumps(rec) + "\n")
                lines.append(rec)
    www = next(r for r in lines if r.get("names") == ["www.example.com"])
    assert www["caa"] == [["www.example.com", "violation"]] and ["caa", "www.example.com"] in www["flags"]
    summary, diffs = compare(str(tmp_path / "a.jsonl"), str(tmp_path / "b.jsonl"))
    assert diffs == [] and summary["results_a"] == summary["results_b"] == 3

    # A changed result shows up as a difference in that field.
    rows = [json.loads(x) for x in (tmp_path / "b.jsonl").read_text().splitlines()]
    rows[0]["flags"] = []
    (tmp_path / "b.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    summary, diffs = compare(str(tmp_path / "a.jsonl"), str(tmp_path / "b.jsonl"))
    assert summary["by_field"] == {"flags": 1}


def test_lookalike_recall():
    variants = {"paypal.com": [("homoglyph", "paypa1.com"), ("addition", "paypall.com"),
                               ("tld-swap", "paypal.net"), ("various", "unrelated-thing.org")]}
    per = lookalike_recall(["paypal.com"], variants)
    assert per["homoglyph"][:2] == [1, 1] and per["addition"][:2] == [1, 1]
    assert per["tld-swap"][2] == {"tld_swap": 1}
    assert per["various"][:2] == [1, 0]
