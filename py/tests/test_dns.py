import os

import pytest

from ctwarden.dns import NOERROR, NXDOMAIN, CaaRecord, DnsResolver, FakeResolver


def test_fake_resolver_aliases():
    r = FakeResolver()
    r.set("example.com", "CAA", [(0, "issue", "letsencrypt.org")], ttl=3600)
    r.set("old.example", "DNAME", ["example.com"])
    r.set("alias.example.org", "CNAME", ["example.com"])
    r.set_nxdomain("gone.example")

    a = r.query("example.com.", "CAA")
    assert a.rcode == NOERROR and a.records == (CaaRecord(0, "issue", "letsencrypt.org"),) and a.ttl == 3600
    assert r.query("www.old.example", "CAA").records == ()                    # rewritten to www.example.com
    assert r.query("x.old.example", "A").rcode == NOERROR
    r.set("www.example.com", "CAA", [(0, "issue", "pki.goog")])
    assert r.query("www.old.example", "CAA").records[0].value == "pki.goog"
    assert r.query("old.example", "DNAME").records == ("example.com",)        # the owner is not rewritten
    assert r.query("alias.example.org", "CAA").records[0].value == "letsencrypt.org"
    assert r.query("a.gone.example", "A").rcode == NXDOMAIN
    assert str(a.records[0]) == '0 issue "letsencrypt.org"'


@pytest.mark.network
@pytest.mark.skipif(not os.environ.get("CTWARDEN_NETWORK"), reason="set CTWARDEN_NETWORK=1 for live DNS")
def test_real_dns():
    r = DnsResolver()
    a = r.query("google.com", "CAA")
    assert a.rcode == NOERROR and any(rec.tag == "issue" for rec in a.records)
    assert r.query("does-not-exist.invalid", "A").rcode == NXDOMAIN
