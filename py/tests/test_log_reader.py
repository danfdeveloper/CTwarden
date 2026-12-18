from pathlib import Path

import httpx
import pytest

from ctwarden import log_reader
from ctwarden.log_reader import (LogError, Rfc6962Reader, StaticCtReader, make_reader, parse_checkpoint,
                                 tile_index_path, tile_path)
from ctwarden.loglist import RFC6962, STATIC, LogList
from ctwarden.merkle import SignatureError

from helpers import FakeLog, dummy_entry

DATA = Path(__file__).parent / "data"


def test_tile_paths():
    assert tile_index_path(0) == "000"
    assert tile_index_path(5) == "005"
    assert tile_index_path(1000) == "x001/000"
    assert tile_index_path(1234067) == "x001/x234/067"
    assert tile_path(0, 1234067) == "tile/0/x001/x234/067"
    assert tile_path("data", 3, 17) == "tile/data/003.p/17"


def test_real_checkpoint():
    logs = {l.description: l for l in LogList().parse((DATA / "log_list.json").read_bytes())}
    syc = logs["Let's Encrypt Sycamore2026h2"]
    text = (DATA / "sycamore2026h2_checkpoint.txt").read_text()
    th = parse_checkpoint(text, syc.origin, syc.log_id)
    assert th.tree_size == 1138622016
    reader = StaticCtReader(syc, httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, text=text))))
    assert reader.latest_tree_head() == th
    with pytest.raises(LogError):
        parse_checkpoint(text, "other.example/log", syc.log_id)
    with pytest.raises(LogError):
        parse_checkpoint(text, syc.origin, b"\x00" * 32)


@pytest.mark.parametrize("kind", [RFC6962, STATIC])
@pytest.mark.parametrize("size", [1, 255, 256, 257, 700, 70000])
def test_compact_range_from_log(kind, size):
    log = FakeLog([dummy_entry(i) for i in range(size)], kind)
    reader = make_reader(log.info, log.client())
    th = reader.latest_tree_head()
    assert th.tree_size == size
    cr = reader.compact_range(th)
    assert cr.size == size and cr.root() == th.root_hash


@pytest.mark.parametrize("kind", [RFC6962, STATIC])
def test_read_and_grow(kind):
    log = FakeLog([dummy_entry(i) for i in range(300)], kind, max_batch=100)
    reader = make_reader(log.info, log.client())
    th = reader.latest_tree_head()
    cr = reader.compact_range(th)
    log.grow([dummy_entry(i) for i in range(300, 900)])
    th2 = reader.latest_tree_head()
    got = []
    for batch in reader.read(cr.size, th2.tree_size):
        for e in batch:
            cr.append(e.leaf_hash)
        got.extend(e.index for e in batch)
    assert got == list(range(300, 900))
    assert cr.root() == th2.root_hash


def test_partial_tile_fallback_to_full():
    log = FakeLog([dummy_entry(i) for i in range(600)], STATIC, drop_partial=True)
    reader = StaticCtReader(log.info, log.client())
    reader.latest_tree_head()
    # the partial tile 2 (88 entries) is gone, and so is its full tile: error
    with pytest.raises(LogError):
        list(reader.read(512, 600))
    # a partial tile asked for after the tile filled up falls back to the full tile
    log.grow([dummy_entry(i) for i in range(600, 800)])
    reader.tree_size = 600
    batches = list(reader.read(512, 600))
    assert [e.index for e in batches[0]] == list(range(512, 600))


def test_bad_signature_rejected():
    log = FakeLog([dummy_entry(i) for i in range(10)], RFC6962)
    other = FakeLog([dummy_entry(i) for i in range(10)], RFC6962)
    reader = Rfc6962Reader(other.info, log.client())   # wrong key for this log
    with pytest.raises(SignatureError):
        reader.latest_tree_head()


def test_wrong_root_rejected():
    log = FakeLog([dummy_entry(i) for i in range(10)], RFC6962)
    reader = Rfc6962Reader(log.info, log.client())
    log.tamper_root = True
    th = reader.latest_tree_head()          # signed, but over a wrong root
    with pytest.raises(LogError):
        reader.compact_range(th)


def test_retries_then_fails():
    calls = []

    def handler(req):
        calls.append(1)
        return httpx.Response(503)

    log = FakeLog([dummy_entry(0)], RFC6962)
    reader = Rfc6962Reader(log.info, httpx.Client(transport=httpx.MockTransport(handler)), retries=2,
                           sleep=lambda s: None)
    with pytest.raises(LogError):
        reader.get_sth()
    assert len(calls) == 3


# Cloudflare's logs answer get-entries only up to the next multiple of 256,
# so chunks end on those: one request each, wherever reading starts.
def test_chunks_end_on_boundaries():
    log = FakeLog([dummy_entry(i) for i in range(1000)], RFC6962, boundary=256)
    reader = Rfc6962Reader(log.info, log.client(), sleep=lambda s: None)
    assert [e.index for b in reader.read(53, 1000) for e in b] == list(range(53, 1000))
    assert len([r for r in log.requests if r.startswith("ct/v1/get-entries")]) == 4   # was 7
    assert list(reader.read(5, 5)) == []


# Requests to a paced host (Cloudflare's) wait their turn: here the sleep
# doesn't advance the clock, so each request waits one interval longer.
def test_paced_host(monkeypatch):
    monkeypatch.setattr(log_reader, "_pacer", log_reader._HostPacer())
    monkeypatch.setitem(log_reader.HOST_INTERVALS, "fake.example", 0.25)
    log = FakeLog([dummy_entry(i) for i in range(1024)], RFC6962)
    sleeps = []
    reader = Rfc6962Reader(log.info, log.client(), sleep=sleeps.append, parallel=1)
    assert sum(len(b) for b in reader.read(0, 1024)) == 1024
    assert len(sleeps) == 3                                # 4 requests: the first goes at once
    assert all(abs(s - 0.25 * (i + 1)) < 0.05 for i, s in enumerate(sleeps))


# After a 429, the other readers of that host wait out the Retry-After too.
def test_429_holds_back_the_host(monkeypatch):
    monkeypatch.setattr(log_reader, "_pacer", log_reader._HostPacer())
    log = FakeLog([dummy_entry(0)], RFC6962)
    answers = [httpx.Response(429, headers={"retry-after": "41"})]

    def handler(req):
        return answers.pop() if answers else log.handle(req)

    sleeps = []
    Rfc6962Reader(log.info, httpx.Client(transport=httpx.MockTransport(handler)), sleep=sleeps.append).get_sth()
    assert sleeps[0] == 41.0
    n = len(sleeps)
    Rfc6962Reader(log.info, log.client(), sleep=sleeps.append).get_sth()
    assert len(sleeps) == n + 1 and sleeps[-1] > 40


# Sectigo's logs sometimes return no entries just below a new tree head:
# the reader waits and asks again, and only gives up after EMPTY_RETRIES.
def test_empty_get_entries_retried():
    log = FakeLog([dummy_entry(i) for i in range(4)], RFC6962)
    empty = {"left": 2}

    def handler(req):
        if req.url.path.endswith("get-entries") and empty["left"]:
            empty["left"] -= 1
            return httpx.Response(200, json={"entries": []})
        return log.handle(req)

    sleeps = []
    reader = Rfc6962Reader(log.info, httpx.Client(transport=httpx.MockTransport(handler)), sleep=sleeps.append)
    assert [e.index for b in reader.read(0, 4) for e in b] == [0, 1, 2, 3]
    assert sleeps == [2.0, 4.0]

    empty["left"] = 99
    with pytest.raises(LogError, match="returned nothing"):
        list(reader.read(0, 4))
