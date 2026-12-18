from pathlib import Path

import httpx
import pytest

from ctwarden.loglist import RFC6962, STATIC, LogList, LogListError

DATA = Path(__file__).parent / "data"


def test_parse_and_filter():
    ll = LogList()
    logs = ll.parse((DATA / "log_list.json").read_bytes())
    assert len(logs) == 89
    in_scope = ll.logs()
    assert len(in_scope) == 80
    assert {l.state for l in in_scope} == {"usable", "qualified"}
    assert len(ll.logs(["readonly"])) == 6
    assert len(ll.logs(None)) == 89
    by_name = {l.description: l for l in logs}
    argon = next(l for l in logs if "Argon2026h2" in l.description)
    assert argon.kind == RFC6962 and argon.state == "readonly" and argon not in in_scope
    syc = by_name["Let's Encrypt Sycamore2026h2"]
    assert syc.kind == STATIC
    assert syc.url == "https://mon.sycamore.ct.letsencrypt.org/2026h2/"
    assert syc.origin == "log.sycamore.ct.letsencrypt.org/2026h2"
    assert syc.mmd == 60 and syc.interval_end.isoformat() == "2026-12-17T00:00:00+00:00"


def test_signature():
    ll = LogList()
    data = (DATA / "log_list.json").read_bytes()
    sig = (DATA / "log_list.sig").read_bytes()
    assert ll.verify_signature(data, sig)
    assert not ll.verify_signature(data + b" ", sig)


def test_fetch_verifies():
    data = (DATA / "log_list.json").read_bytes()
    sig = (DATA / "log_list.sig").read_bytes()

    def handler(req):
        return httpx.Response(200, content=sig if req.url.path.endswith(".sig") else data)

    ll = LogList(client=httpx.Client(transport=httpx.MockTransport(handler)))
    assert ll.fetch() == data
    assert len(ll.parse()) == 89

    bad = LogList(client=httpx.Client(transport=httpx.MockTransport(
        lambda req: httpx.Response(200, content=sig if req.url.path.endswith(".sig") else data + b"\n"))))
    with pytest.raises(LogListError):
        bad.fetch()


def test_rejects_wrong_log_id():
    doc = {"operators": [{"name": "x", "logs": [{"description": "bad", "log_id": "AAAA", "key": "AAAA",
                                                 "url": "https://x/", "state": {"usable": {}}}]}]}
    with pytest.raises(LogListError):
        LogList().parse(doc)
