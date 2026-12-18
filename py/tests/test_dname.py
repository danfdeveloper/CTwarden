from datetime import timedelta

import pytest

from ctwarden.caa import CaaChecker, CaaIdentifierDb
from ctwarden.dname import (ISSUER_ONLY_ALLOWED_BY_TARGET, TARGET_CHANGED, TARGET_MISSING, WILDCARD_OVER_SUBTREE,
                            DnameChecker, DnameInfo)
from ctwarden.dns import FakeResolver
from ctwarden.x509 import parse_certificate

from helpers import NOW, make_ca, make_cert


@pytest.fixture
def env():
    ca = make_ca()
    ski = ca[1].extensions.get_extension_for_oid(
        __import__("cryptography").x509.oid.ExtensionOID.SUBJECT_KEY_IDENTIFIER).value.digest.hex()
    db = CaaIdentifierDb()
    db.load_ccadb_csv(f'"Subject","Subject Key Identifier (Hex)","Intermediate Certificate","Recognized CAA Domains"\n'
                      f'"CN=Test CA","{ski}","Test CA","goodca.example"\n')
    r = FakeResolver()
    r.set("legacy.example.com", "DNAME", ["example.net"])
    checker = DnameChecker(r, CaaChecker(r, db))
    return ca, r, checker


def test_find_dname(env):
    ca, r, checker = env
    info = checker.find_dname("www.legacy.example.com")
    assert (info.owner, info.target) == ("legacy.example.com", "example.net")
    assert info.rewrite("a.b.legacy.example.com") == "a.b.example.net"
    assert checker.find_dname("legacy.example.com") is None          # the owner itself is not redirected
    assert checker.find_dname("*.legacy.example.com") == DnameInfo("legacy.example.com", "example.net", 300)
    assert checker.find_dname("*.a.legacy.example.com").owner == "legacy.example.com"
    assert checker.find_dname("www.example.com") is None
    r.set("deeper.legacy.example.com", "DNAME", ["unreachable.example"])     # hidden below the first DNAME
    assert checker.find_dname("x.deeper.legacy.example.com").owner == "legacy.example.com"


def test_no_conditions(env):
    ca, r, checker = env
    cert = parse_certificate(make_cert(["www.legacy.example.com"], ca))
    [res] = checker.check(cert, NOW)
    assert res.rewritten == "www.example.net" and res.conditions == () and not res.flagged


def test_condition_1_caa(env):
    ca, r, checker = env
    r.set("legacy.example.com", "CAA", [(0, "issue", "otherca.example")])
    r.set("example.net", "CAA", [(0, "issue", "goodca.example")])
    cert = parse_certificate(make_cert(["www.legacy.example.com"], ca))
    [res] = checker.check(cert, NOW)
    assert ISSUER_ONLY_ALLOWED_BY_TARGET in res.conditions


def test_condition_2_wildcard(env):
    ca, r, checker = env
    cert = parse_certificate(make_cert(["*.legacy.example.com", "*.a.legacy.example.com"], ca))
    results = checker.check(cert, NOW)
    assert len(results) == 2 and all(WILDCARD_OVER_SUBTREE in x.conditions for x in results)


def test_condition_3_target_changed(env):
    ca, r, checker = env
    checker.history.record("legacy.example.com", NOW - timedelta(days=10), "example.org")
    checker.history.record("legacy.example.com", NOW - timedelta(days=2), "example.net")
    cert = parse_certificate(make_cert(["www.legacy.example.com"], ca))
    [res] = checker.check(cert, NOW)
    assert TARGET_CHANGED in res.conditions and res.details["targets"] == ["example.org", "example.net"]


def test_condition_3_old_change_not_flagged(env):
    ca, r, checker = env
    checker.history.record("legacy.example.com", NOW - timedelta(days=20), "example.org")
    checker.history.record("legacy.example.com", NOW - timedelta(days=10), "example.net")
    checker.history.record("legacy.example.com", NOW - timedelta(days=1), "example.net")
    cert = parse_certificate(make_cert(["www.legacy.example.com"], ca))
    assert checker.check(cert, NOW)[0].conditions == ()


def test_condition_4_target_missing(env):
    ca, r, checker = env
    r.set_nxdomain("example.net")
    cert = parse_certificate(make_cert(["www.legacy.example.com"], ca))
    assert TARGET_MISSING in checker.check(cert, NOW)[0].conditions
