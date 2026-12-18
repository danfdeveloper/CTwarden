from datetime import timedelta
from pathlib import Path

import pytest

from ctwarden.caa import (ALLOWED, LOOKUP_FAILED, NO_POLICY, UNKNOWN_ISSUER, VIOLATION, CaaChecker,
                          CaaIdentifierDb, CaaPolicy, parse_issuer_domain)
from ctwarden.dns import CaaRecord, DnsAnswer, FakeResolver
from ctwarden.x509 import parse_certificate

from helpers import NOW, make_ca, make_cert

DATA = Path(__file__).parent / "data"


def policy(*records):
    return CaaPolicy("x", "x", tuple(CaaRecord(*r) for r in records), 300)


def test_issuer_value_grammar():
    assert parse_issuer_domain("letsencrypt.org") == "letsencrypt.org"
    assert parse_issuer_domain(" ca1.example.net ; account=230123") == "ca1.example.net"
    assert parse_issuer_domain(";") is None
    assert parse_issuer_domain("%%%%%") is None          # malformed: same as empty (RFC 8659 4.2)
    assert parse_issuer_domain("Example.NET") == "example.net"


def test_rfc8659_issuewild_examples():
    wild = policy((0, "issue", "ca1.example.net"), (0, "issuewild", "ca2.example.org"))
    assert wild.allows({"ca1.example.net"}, wildcard=False) and not wild.allows({"ca2.example.org"}, False)
    assert wild.allows({"ca2.example.org"}, wildcard=True) and not wild.allows({"ca1.example.net"}, True)
    wild2 = policy((0, "issue", "ca1.example.net"))
    assert wild2.allows({"ca1.example.net"}, True) and not wild2.allows({"other"}, True)
    wild3 = policy((0, "issuewild", "ca2.example.org"), (0, "issue", ";"))
    assert not wild3.allows({"ca2.example.org"}, False) and wild3.allows({"ca2.example.org"}, True)
    wild3b = policy((0, "issuewild", "ca2.example.org"))
    assert wild3b.allows({"anyone"}, False) and not wild3b.restricts(False)


def test_critical_and_iodef():
    assert not policy((128, "futuretag", "x"), (0, "issue", "ca.example")).allows({"ca.example"}, False)
    assert policy((0, "iodef", "mailto:x@example.com")).allows({"anyone"}, False)
    assert not policy((0, "issue", ";")).allows({"anyone"}, False)


def test_ccadb_csv():
    db = CaaIdentifierDb()
    assert db.load_ccadb_csv(DATA / "ccadb_sample.csv") == 3
    assert db.ids_for("40152d2679ed32209edf9a721dd6321f810c810c") == {"letsencrypt.org"}
    assert db.ids_for(bytes.fromhex("40152D2679ED32209EDF9A721DD6321F810C810C")) == {"letsencrypt.org"}
    assert "digicert.com" in db.ids_for("C4A81AD447220E89DA30AC768FF9335C1591B9CC")
    assert db.ids_for("16451C7F35E91B60613AA994F7232EBD9007C4F2") == set()   # row without CAA domains
    assert db.ids_for(None) == set()


@pytest.fixture
def setup():
    ca = make_ca()
    ski = ca[1].extensions.get_extension_for_oid(
        __import__("cryptography").x509.oid.ExtensionOID.SUBJECT_KEY_IDENTIFIER).value.digest.hex()
    db = CaaIdentifierDb()
    db.load_ccadb_csv(f'"Subject","Subject Key Identifier (Hex)","Intermediate Certificate","Recognized CAA Domains"\n'
                      f'"CN=Test CA","{ski}","Test CA","goodca.example"\n')
    resolver = FakeResolver()
    checker = CaaChecker(resolver, db)
    checker.climb_cache_seconds = 0      # these tests change DNS records between lookups
    return ca, db, resolver, checker


def test_relevant_policy_climbs(setup):
    ca, db, r, checker = setup
    r.set("example.com", "CAA", [(0, "issue", "goodca.example")], ttl=600)
    p = checker.relevant_policy("a.b.example.com")
    assert p.owner == "example.com" and p.ttl == 600
    assert checker.relevant_policy("*.example.org").owner is None
    assert [q[0] for q in r.queries[-2:]] == ["example.org", "org"]


def test_check_with_snapshots(setup):
    ca, db, r, checker = setup
    cert = parse_certificate(make_cert(["www.example.com", "*.example.com"], ca))
    r.set("example.com", "CAA", [(0, "issue", "otherca.example")])
    old = checker.snapshot("www.example.com", now=NOW - timedelta(hours=9))     # outside the 8 h window
    assert old.policy.owner == "example.com"
    r.set("example.com", "CAA", [(0, "issue", "goodca.example")])
    checker.snapshot("www.example.com", now=NOW - timedelta(hours=7))           # inside: allows
    res = {c.name: c for c in checker.check(cert, NOW, ["www.example.com"])}
    assert res["www.example.com"].status == ALLOWED and not res["www.example.com"].live

    # a violation: the only snapshot in the window forbids the issuer
    r.set("example.com", "CAA", [(0, "issue", "otherca.example")])
    checker.snapshot("*.example.com", now=NOW - timedelta(hours=1))
    res = checker.check(cert, NOW, ["*.example.com"])[0]
    assert res.status == VIOLATION and res.flagged and res.issuer_domains == ("goodca.example",)


def test_ttl_extends_window(setup):
    ca, db, r, checker = setup
    cert = parse_certificate(make_cert(["a.example.net"], ca))
    r.set("example.net", "CAA", [(0, "issue", "goodca.example")], ttl=86400)
    checker.snapshot("a.example.net", now=NOW - timedelta(hours=20))   # older than 8 h but within the TTL
    r.set("example.net", "CAA", [(0, "issue", "nobody.example")])
    checker.snapshot("a.example.net", now=NOW - timedelta(hours=1))
    assert checker.check(cert, NOW, ["a.example.net"])[0].status == ALLOWED


def test_live_lookup_and_other_statuses(setup):
    ca, db, r, checker = setup
    cert = parse_certificate(make_cert(["a.example.org"], ca))
    res = checker.check(cert, NOW, ["a.example.org"])[0]
    assert res.status == NO_POLICY and res.live
    other_ca = make_ca("Unknown CA")
    unknown = parse_certificate(make_cert(["a.example.edu"], other_ca))
    r.set("example.edu", "CAA", [(0, "issue", "goodca.example")])
    assert checker.check(unknown, NOW, ["a.example.edu"])[0].status == UNKNOWN_ISSUER
    r.set("example.gov", "CAA", [(0, "issue", ";")])
    unknown2 = parse_certificate(make_cert(["a.example.gov"], other_ca))
    assert checker.check(unknown2, NOW, ["a.example.gov"])[0].status == VIOLATION

    class Broken(FakeResolver):
        def query(self, name, type):
            return DnsAnswer(name, type, "SERVFAIL")

    broken = CaaChecker(Broken(), db)
    assert broken.check(cert, NOW, ["a.example.org"])[0].status == LOOKUP_FAILED


def test_subdomain_uses_ancestor_snapshots(setup):
    ca, db, r, checker = setup
    r.set("example.com", "CAA", [(0, "issue", "otherca.example")])
    checker.snapshot("example.com", now=NOW - timedelta(hours=2))      # the monitor's timed snapshot
    r.set("example.com", "CAA", [(0, "issue", "goodca.example")])       # changed long after issuance
    res = checker.check(parse_certificate(make_cert(["new.example.com"], ca)), NOW, ["new.example.com"])[0]
    assert res.status == VIOLATION and not res.live and res.policy_owner == "example.com"
    assert "example.com" in checker.tracked
    # a name with CAA records of its own does not use its parent's snapshots
    r.set("own.example.com", "CAA", [(0, "issue", "goodca.example")])
    res = checker.check(parse_certificate(make_cert(["own.example.com"], ca)), NOW, ["own.example.com"])[0]
    assert res.status == ALLOWED and res.live


def test_lookup_just_after_issuance_counts(setup):
    from datetime import datetime, timezone
    ca, db, r, checker = setup
    issued = datetime.now(timezone.utc) - timedelta(minutes=5)
    r.set("example.com", "CAA", [(0, "issue", "otherca.example")])
    checker.snapshot("example.com", now=issued - timedelta(hours=2))
    r.set("example.com", "CAA", [(0, "issue", "goodca.example")])       # changed just before issuance
    res = checker.check(parse_certificate(make_cert(["new.example.com"], ca)), issued, ["new.example.com"])[0]
    assert res.status == ALLOWED and res.snapshots == 2


def test_climb_cache_stops_at_known_parent(setup):
    ca, db, r, checker = setup
    checker.climb_cache_seconds = 300
    r.set("example.com", "CAA", [(0, "issue", "goodca.example")])
    checker.relevant_policy("a.example.com")
    n = len(r.queries)
    p = checker.relevant_policy("b.c.example.com")
    assert [q[0] for q in r.queries[n:]] == ["b.c.example.com", "c.example.com"]   # example.com came from cache
    assert p.name == "b.c.example.com" and p.owner == "example.com"
    checker.relevant_policy("b.c.example.com", use_cache=False)
    assert len(r.queries) == n + 2 + 3
