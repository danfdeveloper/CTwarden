"""Test helpers: synthetic certificates, CT entries and fake logs.

FakeLog serves a Merkle tree over HTTP through httpx.MockTransport, both
as an RFC 6962 log and as a static-ct-api (tiled) log, signed with a test
ECDSA key, so the readers and the monitor can be tested end to end.
"""

from __future__ import annotations

import base64
import hashlib
import struct
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from ctwarden import merkle
from ctwarden.loglist import RFC6962, STATIC, LogInfo
from ctwarden.x509 import SCT_LIST_OID, strip_ct_extensions, tbs_of

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


# A CA key and self-signed CA certificate (with a Subject Key Identifier).
def make_ca(cn: str = "Test CA"):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(NOW - timedelta(days=1)).not_valid_after(NOW + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    return key, cert


# A certificate for `names` issued by `ca` (a (key, cert) pair). kind is
# "final" (with a dummy SCT list extension), "precert" (with the poison)
# or "plain". ca_flag makes it a CA certificate.
def make_cert(names, ca, kind="plain", ca_flag=False, serial=1000, cn=None, org=None):
    ca_key, ca_cert = ca
    key = ec.generate_private_key(ec.SECP256R1())
    attrs = [x509.NameAttribute(NameOID.ORGANIZATION_NAME, org)] if org else []
    subject = x509.Name(attrs + [x509.NameAttribute(NameOID.COMMON_NAME, cn or (names[0] if names else "x"))])
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_cert.subject).public_key(key.public_key())
         .serial_number(serial).not_valid_before(NOW).not_valid_after(NOW + timedelta(days=90))
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))
    if names:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
    if ca_flag:
        b = b.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    if kind == "precert":
        b = b.add_extension(x509.PrecertPoison(), critical=True)
    elif kind == "final":
        b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier(SCT_LIST_OID), b"\x04\x02\x00\x00"),
                            critical=False)
    return b.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def _u24(data: bytes) -> bytes:
    return len(data).to_bytes(3, "big") + data


# The TimestampedEntry for a certificate (x509_entry) or precertificate
# (precert_entry with the issuer key hash and the poison-free TBS).
def timestamped_entry(cert_der: bytes, timestamp: int, precert: bool = False,
                      issuer_key_hash: bytes = b"\x11" * 32, extensions: bytes = b"") -> bytes:
    if precert:
        body = struct.pack(">QH", timestamp, 1) + issuer_key_hash + _u24(strip_ct_extensions(tbs_of(cert_der)))
    else:
        body = struct.pack(">QH", timestamp, 0) + _u24(cert_der)
    return body + struct.pack(">H", len(extensions)) + extensions


class Entry:
    """One synthetic log entry in all the encodings the fake log serves."""

    def __init__(self, cert_der: bytes, timestamp: int, precert: bool = False, chain: tuple[bytes, ...] = (),
                 index: int | None = None):
        self.cert_der = cert_der
        ext = b""
        if index is not None:   # static-ct-api leaf_index extension
            ext = b"\x00" + struct.pack(">H", 5) + index.to_bytes(5, "big")
        te = timestamped_entry(cert_der, timestamp, precert, extensions=ext)
        self.leaf_input = b"\x00\x00" + te
        chain_vec = b"".join(_u24(c) for c in chain)
        fingerprints = b"".join(hashlib.sha256(c).digest() for c in chain)
        if precert:
            self.extra_data = _u24(cert_der) + _u24(chain_vec)
            self.tile_leaf = te + _u24(cert_der) + struct.pack(">H", len(fingerprints)) + fingerprints
        else:
            self.extra_data = _u24(chain_vec)
            self.tile_leaf = te + struct.pack(">H", len(fingerprints)) + fingerprints


# A minimal valid x509 entry whose "certificate" is just some bytes (enough
# for Merkle tests; such entries fail certificate parsing).
def dummy_entry(i: int) -> Entry:
    return Entry(i.to_bytes(4, "big"), 1_700_000_000_000 + i, index=i)


# The RFC 6962 audit path (PATH(m, D[n])) computed straight from the
# definition, smallest subtree first.
def audit_path(m: int, leaves: list[bytes]) -> list[bytes]:
    n = len(leaves)
    if n <= 1:
        return []
    k = 1 << ((n - 1).bit_length() - 1)
    if m < k:
        return audit_path(m, leaves[:k]) + [merkle.merkle_root(leaves[k:])]
    return audit_path(m - k, leaves[k:]) + [merkle.merkle_root(leaves[:k])]


def _tile_index(n: str) -> int:
    parts = n.split("/")
    return int("".join(p.lstrip("x") for p in parts))


class FakeLog:
    """A CT log in memory, served as RFC 6962 or static-ct-api via MockTransport."""

    def __init__(self, entries: list[Entry], kind: str = RFC6962, max_batch: int = 256,
                 drop_partial: bool = False, boundary: int | None = None):
        self.entries = list(entries)
        self.size = len(self.entries)
        self.kind = kind
        self.max_batch = max_batch
        self.boundary = boundary              # get-entries stops at multiples of this, as Cloudflare's does
        self.drop_partial = drop_partial      # 404 partial tiles, as a log may once the full tile exists
        self.key = ec.generate_private_key(ec.SECP256R1())
        spki = self.key.public_key().public_bytes(serialization.Encoding.DER,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo)
        self.info = LogInfo(
            description=f"fake {kind} log", operator="test", log_id=hashlib.sha256(spki).digest(), key=spki,
            kind=kind, state="usable",
            url="https://mon.fake.example/log/" if kind == STATIC else "https://fake.example/log/",
            submission_url="https://fake.example/log/" if kind == STATIC else None, mmd=60)
        self.requests: list[str] = []
        self.tamper_root = False
        self._leaf_cache: list[bytes] = []

    # Leaf hashes of the first `size` entries.
    def leaf_hashes(self) -> list[bytes]:
        while len(self._leaf_cache) < len(self.entries):
            self._leaf_cache.append(merkle.leaf_hash(self.entries[len(self._leaf_cache)].leaf_input))
        return self._leaf_cache[: self.size]

    # Add entries (they become visible when size is raised).
    def grow(self, entries: list[Entry]) -> None:
        self.entries.extend(entries)
        self.size = len(self.entries)

    def root(self) -> bytes:
        r = merkle.merkle_root(self.leaf_hashes())
        return hashlib.sha256(b"bad").digest() if self.tamper_root else r

    def _sign(self, timestamp: int, root: bytes) -> bytes:
        sig = self.key.sign(merkle.tree_head_signed_data(timestamp, self.size, root), ec.ECDSA(hashes.SHA256()))
        return struct.pack(">BBH", 4, 3, len(sig)) + sig

    # An httpx client that talks to this log.
    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handle))

    # Answer one request.
    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/log/")
        self.requests.append(path + ("?" + request.url.query.decode() if request.url.query else ""))
        q = {k: v[0] for k, v in parse_qs(request.url.query.decode()).items()}
        ts = 1_800_000_000_000
        if self.kind == RFC6962:
            if path == "ct/v1/get-sth":
                root = self.root()
                return httpx.Response(200, json={
                    "tree_size": self.size, "timestamp": ts, "sha256_root_hash": base64.b64encode(root).decode(),
                    "tree_head_signature": base64.b64encode(self._sign(ts, root)).decode()})
            if path == "ct/v1/get-entries":
                start, end = int(q["start"]), min(int(q["end"]), self.size - 1, int(q["start"]) + self.max_batch - 1)
                if self.boundary:
                    end = min(end, start - start % self.boundary + self.boundary - 1)
                return httpx.Response(200, json={"entries": [
                    {"leaf_input": base64.b64encode(e.leaf_input).decode(),
                     "extra_data": base64.b64encode(e.extra_data).decode()} for e in self.entries[start:end + 1]]})
            if path == "ct/v1/get-entry-and-proof":
                i, n = int(q["leaf_index"]), int(q["tree_size"])
                e = self.entries[i]
                return httpx.Response(200, json={
                    "leaf_input": base64.b64encode(e.leaf_input).decode(),
                    "extra_data": base64.b64encode(e.extra_data).decode(),
                    "audit_path": [base64.b64encode(h).decode() for h in audit_path(i, self.leaf_hashes()[:n])]})
            return httpx.Response(404)
        if path == "checkpoint":
            origin = self.info.origin
            root = self.root()
            key_id = hashlib.sha256(origin.encode() + b"\n\x05" + self.info.log_id).digest()[:4]
            sig = base64.b64encode(key_id + ts.to_bytes(8, "big") + self._sign(ts, root)).decode()
            text = (f"{origin}\n{self.size}\n{base64.b64encode(root).decode()}\n\n"
                    f"— grease.invalid AAAAAAAA\n— {origin} {sig}\n")
            return httpx.Response(200, text=text)
        if path.startswith("tile/"):
            rest = path.removeprefix("tile/")
            level_s, _, idx = rest.partition("/")
            width = 256
            if ".p/" in idx:
                idx, _, w = idx.partition(".p/")
                width = int(w)
                if self.drop_partial:
                    return httpx.Response(404)
            n = _tile_index(idx)
            if level_s == "data":
                first = n * 256
                if first + width > self.size:
                    return httpx.Response(404)
                return httpx.Response(200, content=b"".join(e.tile_leaf for e in self.entries[first:first + width]))
            level = int(level_s)
            leaves = self.leaf_hashes()
            span = 256 ** level
            if (n * 256 + width) * span > self.size:
                return httpx.Response(404)
            hashes_ = [merkle.merkle_root(leaves[i * span:(i + 1) * span]) for i in range(n * 256, n * 256 + width)]
            return httpx.Response(200, content=b"".join(hashes_))
        return httpx.Response(404)
