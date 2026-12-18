import base64
import hashlib
import json
from pathlib import Path

import pytest

from ctwarden.x509 import (PRECERT_ENTRY, X509_ENTRY, DecodeError, compute_dedup_key, decode_entry, decode_tile,
                           parse_certificate, quick_names, strip_ct_extensions, tbs_of)

from helpers import Entry, make_ca, make_cert

DATA = Path(__file__).parent / "data"


def real_entries():
    doc = json.loads((DATA / "nimbus2026_entries.json").read_text())
    return [decode_entry(base64.b64decode(e["leaf_input"]), base64.b64decode(e["extra_data"]), 100 + i)
            for i, e in enumerate(doc["entries"])]


def test_decode_real_rfc6962_entries():
    entries = real_entries()
    assert [e.entry_type for e in entries] == [X509_ENTRY, X509_ENTRY] + [PRECERT_ENTRY] * 4
    for e in entries:
        assert e.timestamp > 1_700_000_000_000 and e.chain
        cert = parse_certificate(e.cert_der)
        assert cert.is_precert == e.is_precert
        assert cert.authority_key_id
    pre = entries[2]
    assert pre.tbs_der == strip_ct_extensions(tbs_of(pre.cert_der))
    info = parse_certificate(entries[3].cert_der)
    assert "canary.ap-south-1.ops.prod.aura.acm.aws.dev" in info.dns_names
    assert info.issuer_cn == "Amazon ECDSA 384 S28"


def test_decode_real_tile():
    entries = decode_tile((DATA / "sycamore2026h2_data_000_first3.bin").read_bytes(), 0)
    hashes = (DATA / "sycamore2026h2_hash_0_000_first3.bin").read_bytes()
    assert [e.index for e in entries] == [0, 1, 2]
    for i, e in enumerate(entries):
        assert e.leaf_hash == hashes[i * 32:(i + 1) * 32]
        parse_certificate(e.cert_der)


def test_tile_leaf_index_must_match():
    data = (DATA / "sycamore2026h2_data_000_first3.bin").read_bytes()
    with pytest.raises(DecodeError):
        decode_tile(data, 5)


def test_truncated_entry():
    e = real_entries()[0]
    with pytest.raises(DecodeError):
        decode_entry(e.leaf_input[:-3], b"", 0)


def test_parse_fields():
    ca = make_ca()
    der = make_cert(["WWW.Example.com.", "*.example.com", "xn--bcher-kva.example"], ca, ca_flag=True)
    c = parse_certificate(der)
    assert c.san_dns == ["www.example.com", "*.example.com", "xn--bcher-kva.example"]
    assert c.is_ca and c.is_wildcard and c.wildcard_names == ["*.example.com"]
    assert c.sha256 == hashlib.sha256(der).hexdigest()
    ski = ca[1].extensions.get_extension_for_class(__import__("cryptography").x509.SubjectKeyIdentifier).value.digest
    assert c.authority_key_id == ski.hex()
    with pytest.raises(DecodeError):
        parse_certificate(b"not a certificate")


def test_dedup_key_merges_precert_and_final():
    ca = make_ca()
    # the same TBS except for the CT extension: build both from one builder state
    pre = make_cert(["a.example.com"], ca, kind="precert", serial=7)
    final = make_cert(["a.example.com"], ca, kind="final", serial=7)
    pre_entry = Entry(pre, 1, precert=True)
    final_entry = Entry(final, 2)
    pe = decode_entry(pre_entry.leaf_input, pre_entry.extra_data, 0)
    fe = decode_entry(final_entry.leaf_input, final_entry.extra_data, 1)
    # different keys were generated, so only compare structure: stripping is idempotent
    assert strip_ct_extensions(tbs_of(pre)) == pe.tbs_der
    assert compute_dedup_key(pe) == hashlib.sha256(pe.tbs_der).digest()
    assert compute_dedup_key(fe) == hashlib.sha256(strip_ct_extensions(tbs_of(final))).digest()
    assert compute_dedup_key(fe) != compute_dedup_key(pe)  # different subject keys


def test_dedup_key_same_certificate():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from helpers import NOW
    ca_key, ca_cert = make_ca()
    key = ec.generate_private_key(ec.SECP256R1())

    def build(ext):
        b = (x509.CertificateBuilder().subject_name(ca_cert.subject).issuer_name(ca_cert.subject)
             .public_key(key.public_key()).serial_number(9).not_valid_before(NOW).not_valid_after(NOW)
             .add_extension(x509.SubjectAlternativeName([x509.DNSName("a.example")]), critical=False))
        b = b.add_extension(ext[0], critical=ext[1])
        return b.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    from ctwarden.x509 import SCT_LIST_OID
    pre = build((x509.PrecertPoison(), True))
    final = build((x509.UnrecognizedExtension(x509.ObjectIdentifier(SCT_LIST_OID), b"\x04\x02\x00\x00"), False))
    pe = Entry(pre, 1, precert=True)
    fe = Entry(final, 2)
    assert (compute_dedup_key(decode_entry(pe.leaf_input, pe.extra_data, 0))
            == compute_dedup_key(decode_entry(fe.leaf_input, fe.extra_data, 1)))


# quick_names must give the same names and CA bit as parse_certificate: the
# monitor skips entries on its answer alone.
@pytest.mark.parametrize("names, kwargs", [
    (["www.example.com", "example.com"], {}),
    (["*.example.com", "WWW.Example.COM."], {"kind": "precert"}),
    (["xn--bcher-kva.example"], {"kind": "final", "cn": "b\u00fccher.example"}),
    (["a.example"], {"cn": "\u00fcber.example"}),
    ([], {"cn": "cn-only.example.org"}),
    (["a.example"], {"cn": "not a dns name"}),
    (["sub.ca.example"], {"ca_flag": True}),
])
def test_quick_names_agrees_with_parse(names, kwargs):
    der = make_cert(names, make_ca("Quick CA"), **kwargs)
    cert = parse_certificate(der)
    assert quick_names(der) == (cert.dns_names, cert.is_ca)


def test_quick_names_real_entries():
    data = json.loads((DATA / "nimbus2026_entries.json").read_text())
    for i, e in enumerate(data["entries"]):
        entry = decode_entry(base64.b64decode(e["leaf_input"]), base64.b64decode(e["extra_data"]), i)
        cert = parse_certificate(entry.cert_der)
        assert quick_names(entry.cert_der) == (cert.dns_names, cert.is_ca)


def test_quick_names_bad_der():
    with pytest.raises(DecodeError):
        quick_names(b"\x30\x03\x02\x01\x01")


def test_printable_string_with_ampersand_still_parsed():
    # cryptography refuses to load a certificate whose PrintableString holds
    # "&" (as Wells Fargo's CA does); the DER fallback still reads it.
    ca = make_ca()
    der = make_cert(["www.example.com"], ca, org="Fargo X Company")
    i = der.index(b"Fargo X Company")
    assert der[i - 2] == 0x0C                     # UTF8String
    der = der[:i - 2] + b"\x13" + der[i - 1:i] + b"Fargo & Company" + der[i + len(b"Fargo X Company"):]
    info = parse_certificate(der)
    assert info.dns_names == ["www.example.com"] and info.authority_key_id and not info.is_ca
    assert info.subject_cn == ["www.example.com"] and "Fargo & Company" in info.subject
    assert quick_names(der) == (info.dns_names, info.is_ca)
