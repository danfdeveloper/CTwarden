import hashlib
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from ctwarden.loglist import RFC6962, LogInfo
from ctwarden.monitor import EntryProcessor
from ctwarden.x509 import PRECERT_ENTRY, SCT_LIST_OID, X509_ENTRY, LogEntry, strip_ct_extensions, tbs_of
from ctwarden_service.config import Settings
from ctwarden_service.main import create_app
from ctwarden_service.sink import DbSink

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
LOG = LogInfo("Test Log", "test", hashlib.sha256(b"k").digest(), b"k", RFC6962, "usable", "https://log.example/",
              None, 86400)


def make_pair(names, ca_flag=False):
    """A precertificate and its final certificate (same TBS apart from the CT extension)."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])

    def build(ext, critical):
        b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
             .serial_number(42).not_valid_before(NOW).not_valid_after(NOW + timedelta(days=90))
             .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False))
        if ca_flag:
            b = b.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        return b.add_extension(ext, critical=critical).sign(ca_key, hashes.SHA256()).public_bytes(
            serialization.Encoding.DER)

    pre = build(x509.PrecertPoison(), True)
    final = build(x509.UnrecognizedExtension(x509.ObjectIdentifier(SCT_LIST_OID), b"\x04\x02\x00\x00"), False)
    return pre, final


def entries_for(pre, final, index):
    ts = int(NOW.timestamp() * 1000)
    return [LogEntry(index, ts, PRECERT_ENTRY, b"", pre, strip_ct_extensions(tbs_of(pre)), b"\x00" * 32),
            LogEntry(index + 1, ts + 5000, X509_ENTRY, b"", final)]


@pytest.fixture
def client():
    app = create_app(Settings(database_url="sqlite+pysqlite:///:memory:", monitor=False))
    with TestClient(app) as c:
        yield c


def feed(client, *pairs):
    app = client.app
    proc = EntryProcessor(app.state.watchlist)
    batch = []
    for i, (pre, final) in enumerate(pairs):
        batch += entries_for(pre, final, 10 * i)
    results = proc.process(LOG, batch)
    DbSink(app.state.sessions, background=False).on_batch(LOG, results)
    sink = DbSink(app.state.sessions)                       # background writer
    sink.on_batch(LOG, results)                             # again: must not duplicate anything
    sink.on_batch(LOG, results[:1])
    sink.close()
    return results


def test_watches_crud(client):
    r = client.post("/watches", json={"domain": "Example.COM"})
    assert r.status_code == 201 and r.json()["domain"] == "example.com"
    wid = r.json()["id"]
    assert client.post("/watches", json={"domain": "example.com"}).status_code == 409
    assert client.post("/watches", json={"domain": "not a domain"}).status_code == 422
    assert client.post("/watches", json={"domain": "*.example.com"}).status_code == 422
    assert [w["domain"] for w in client.get("/watches").json()] == ["example.com"]
    assert client.delete(f"/watches/{wid}").status_code == 204
    assert client.delete(f"/watches/{wid}").status_code == 404
    assert client.get("/watches").json() == []


def test_results_flow_to_endpoints(client):
    wid = client.post("/watches", json={"domain": "example.com"}).json()["id"]
    pre, final = make_pair(["www.example.com", "*.example.com"])
    feed(client, (pre, final), make_pair(["paypal.org"]), make_pair(["examp1e.com"]), make_pair(["ca.test"], True))

    certs = client.get(f"/watches/{wid}/certificates").json()
    assert len(certs) == 2                                    # precert + final merged; plus the lookalike
    main = next(c for c in certs if "www.example.com" in c["names"])
    assert {v["is_precert"] for v in main["variants"]} == {True, False}
    assert {(m["name"], m["kind"]) for m in main["matches"]} == {("www.example.com", "subdomain"),
                                                                 ("*.example.com", "wildcard")}
    assert [f["kind"] for f in main["flags"]] == ["wildcard"]
    assert [c["names"] for c in client.get(f"/watches/{wid}/certificates?kind=lookalike").json()] == [["examp1e.com"]]
    assert client.get(f"/watches/{wid}/certificates?kind=bogus").status_code == 422
    assert client.get("/watches/999/certificates").status_code == 404

    sha = hashlib.sha256(final).hexdigest()
    detail = client.get(f"/certificates/{sha}").json()
    assert detail["dedup_key"] == main["dedup_key"]
    assert len(detail["log_entries"]) == 2 and len(detail["pem"]) == 2
    assert detail["pem"][sha].startswith("-----BEGIN CERTIFICATE-----")
    assert client.get("/certificates/" + "0" * 64).status_code == 404

    flags = client.get("/flags").json()
    assert {f["flag"]["kind"] for f in flags} == {"wildcard", "ca"}
    assert [f["flag"]["kind"] for f in client.get("/flags?kind=ca").json()] == ["ca"]
    assert [f["flag"]["kind"] for f in client.get(f"/flags?watch_id={wid}").json()] == ["wildcard"]

    # deleting the watch removes its matches but keeps certificates and flags
    client.delete(f"/watches/{wid}")
    assert client.get("/certificates/" + sha).json()["matches"] == []


def test_logs_and_stats_without_monitor(client):
    assert client.get("/logs").json() == []
    assert client.get("/stats").json() == {}
