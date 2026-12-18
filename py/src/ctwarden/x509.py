"""Decoding log entries and parsing certificates and precertificates."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone

from cryptography import x509 as cx509
from cryptography.x509.oid import ExtensionOID, NameOID

from . import merkle
from .names import normalize_dns_name

# LogEntryType values (RFC 6962 section 3.1).
X509_ENTRY = 0
PRECERT_ENTRY = 1

# The two extensions CT adds to certificates (RFC 6962 section 3.1):
# the SCT list in final certificates and the poison in precertificates.
SCT_LIST_OID = "1.3.6.1.4.1.11129.2.4.2"
POISON_OID = "1.3.6.1.4.1.11129.2.4.3"
_SCT_LIST_DER = bytes.fromhex("060a2b06010401d679020402")
_POISON_DER = bytes.fromhex("060a2b06010401d679020403")
_CN_DER = bytes.fromhex("0603550403")          # OID 2.5.4.3, commonName
_ORG_DER = bytes.fromhex("060355040a")         # OID 2.5.4.10, organizationName
_OID_LABELS = {_CN_DER: "CN", _ORG_DER: "O", bytes.fromhex("0603550406"): "C",
               bytes.fromhex("060355040b"): "OU", bytes.fromhex("0603550407"): "L",
               bytes.fromhex("0603550408"): "ST"}
_SAN_DER = bytes.fromhex("0603551d11")         # OID 2.5.29.17, subjectAltName
_BASIC_CONSTRAINTS_DER = bytes.fromhex("0603551d13")  # OID 2.5.29.19

# How to decode the DER string types a commonName can use.
_STRING_CODECS = {0x0C: "utf-8", 0x13: "ascii", 0x16: "ascii", 0x14: "latin-1",
                  0x1E: "utf-16-be", 0x1C: "utf-32-be"}


class DecodeError(Exception):
    """A log entry or certificate could not be decoded."""


@dataclass
class LogEntry:
    """One entry from a CT log, in the same form for RFC 6962 and tiled logs."""

    index: int
    timestamp: int                     # milliseconds since the epoch: the SCT timestamp
    entry_type: int                    # X509_ENTRY or PRECERT_ENTRY
    leaf_input: bytes                  # the serialized MerkleTreeLeaf (what the tree hashes)
    cert_der: bytes                    # the certificate, or for precert entries the precertificate
    tbs_der: bytes | None = None       # precert entries: the TBSCertificate from the leaf
    issuer_key_hash: bytes | None = None
    chain: list[bytes] = field(default_factory=list)  # RFC 6962: issuer DER; tiled: issuer SHA-256s
    error: str | None = None           # set if the entry could not be decoded (leaf_input is still hashed)

    # True for precertificate entries.
    @property
    def is_precert(self) -> bool:
        return self.entry_type == PRECERT_ENTRY

    # The Merkle leaf hash of this entry, as appended to the compact range.
    @property
    def leaf_hash(self) -> bytes:
        return merkle.leaf_hash(self.leaf_input)

    # The issuance time: the SCT timestamp as a UTC datetime.
    @property
    def issued_at(self) -> datetime:
        return datetime.fromtimestamp(self.timestamp / 1000, tz=timezone.utc)


class _TlsReader:
    """Reads the big-endian integers and length-prefixed vectors of TLS structs."""

    # Start reading at the beginning of data.
    def __init__(self, data: bytes, pos: int = 0):
        self.data = data
        self.pos = pos

    # Read an unsigned big-endian integer of n bytes.
    def uint(self, n: int) -> int:
        if self.pos + n > len(self.data):
            raise DecodeError("truncated entry")
        value = int.from_bytes(self.data[self.pos:self.pos + n], "big")
        self.pos += n
        return value

    # Read n raw bytes.
    def bytes(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise DecodeError("truncated entry")
        value = self.data[self.pos:self.pos + n]
        self.pos += n
        return value

    # Read a vector whose length is given in a prefix of n bytes.
    def vector(self, n: int) -> bytes:
        return self.bytes(self.uint(n))

    # True when every byte has been read.
    def done(self) -> bool:
        return self.pos == len(self.data)


# Read a TimestampedEntry (RFC 6962 section 3.4) and return
# (timestamp, entry_type, cert_or_tbs, issuer_key_hash, extensions).
def _read_timestamped_entry(r: _TlsReader) -> tuple[int, int, bytes, bytes | None, bytes]:
    timestamp = r.uint(8)
    entry_type = r.uint(2)
    if entry_type == X509_ENTRY:
        cert, ikh = r.vector(3), None
    elif entry_type == PRECERT_ENTRY:
        ikh = r.bytes(32)
        cert = r.vector(3)
    else:
        raise DecodeError(f"unknown entry type {entry_type}")
    extensions = r.vector(2)
    return timestamp, entry_type, cert, ikh, extensions


# Split a vector of 3-byte-length certificates (an ASN.1Cert list).
def _read_cert_list(data: bytes) -> list[bytes]:
    r = _TlsReader(data)
    certs = []
    while not r.done():
        certs.append(r.vector(3))
    return certs


# Decode one RFC 6962 entry from get-entries (or get-entry-and-proof):
# leaf_input is the MerkleTreeLeaf and extra_data holds the chain, and for
# precertificates the precertificate itself (RFC 6962 sections 3.4 and 4.6).
def decode_entry(leaf_input: bytes, extra_data: bytes, index: int) -> LogEntry:
    r = _TlsReader(leaf_input)
    version, leaf_type = r.uint(1), r.uint(1)
    if version != 0 or leaf_type != 0:
        raise DecodeError(f"unsupported leaf version {version} or type {leaf_type}")
    timestamp, entry_type, cert, ikh, _ext = _read_timestamped_entry(r)
    if not r.done():
        raise DecodeError("trailing bytes after MerkleTreeLeaf")

    x = _TlsReader(extra_data)
    if entry_type == X509_ENTRY:
        chain = _read_cert_list(x.vector(3))
        return LogEntry(index, timestamp, entry_type, leaf_input, cert, None, None, chain)
    pre_cert = x.vector(3)
    chain = _read_cert_list(x.vector(3))
    return LogEntry(index, timestamp, entry_type, leaf_input, pre_cert, cert, ikh, chain)


# Read the leaf_index extension of a static-ct-api entry (CtExtensions,
# section "SCT Extension"). Returns None if it is missing.
def _leaf_index_extension(extensions: bytes) -> int | None:
    r = _TlsReader(extensions)
    while not r.done():
        ext_type = r.uint(1)
        data = r.vector(2)
        if ext_type == 0 and len(data) == 5:
            return int.from_bytes(data, "big")
    return None


# Decode a static-ct-api data tile: a run of TileLeaf structs, the first one
# at log index first_index. The Merkle leaf for each entry is rebuilt as
# version v1 (0x00) || leaf type timestamped_entry (0x00) || TimestampedEntry.
# Raises DecodeError if an entry's leaf_index extension disagrees with its
# position.
def decode_tile(data: bytes, first_index: int) -> list[LogEntry]:
    r = _TlsReader(data)
    entries = []
    while not r.done():
        index = first_index + len(entries)
        start = r.pos
        timestamp, entry_type, cert, ikh, ext = _read_timestamped_entry(r)
        leaf_input = b"\x00\x00" + data[start:r.pos]
        pre_cert = r.vector(3) if entry_type == PRECERT_ENTRY else None
        fingerprints = r.vector(2)
        if len(fingerprints) % 32:
            raise DecodeError("bad certificate_chain length in tile")
        chain = [fingerprints[i:i + 32] for i in range(0, len(fingerprints), 32)]
        leaf_index = _leaf_index_extension(ext)
        if leaf_index is not None and leaf_index != index:
            raise DecodeError(f"tile entry {index} has leaf_index {leaf_index}")
        if entry_type == X509_ENTRY:
            entries.append(LogEntry(index, timestamp, entry_type, leaf_input, cert, None, None, chain))
        else:
            entries.append(LogEntry(index, timestamp, entry_type, leaf_input, pre_cert, cert, ikh, chain))
    return entries


@dataclass
class CertInfo:
    """The fields ctwarden uses from one certificate or precertificate."""

    sha256: str                        # hex SHA-256 of the DER
    der: bytes
    is_precert: bool
    serial: str                        # hex
    subject: str                       # RFC 4514 string
    subject_cn: list[str]
    issuer: str                        # RFC 4514 string
    issuer_cn: str | None
    issuer_org: str | None
    san_dns: list[str]                 # normalized dNSName SANs
    dns_names: list[str]               # SANs plus any CN that is a DNS name, normalized, no duplicates
    authority_key_id: str | None       # lowercase hex keyIdentifier
    subject_key_id: str | None
    is_ca: bool                        # basicConstraints cA=TRUE
    path_length: int | None
    permitted_dns: list[str]           # nameConstraints permittedSubtrees dNSName
    excluded_dns: list[str]            # nameConstraints excludedSubtrees dNSName
    not_before: datetime
    not_after: datetime

    # True if any DNS name is a wildcard ("*.example.com").
    @property
    def is_wildcard(self) -> bool:
        return any(n.startswith("*.") for n in self.dns_names)

    # The wildcard names only.
    @property
    def wildcard_names(self) -> list[str]:
        return [n for n in self.dns_names if n.startswith("*.")]


# Get one extension's value, or None if it is absent or cannot be parsed
# (some certificates in the logs have malformed or duplicate extensions;
# cryptography raises several exception types for those).
def _ext(cert: cx509.Certificate, oid):
    try:
        return cert.extensions.get_extension_for_oid(oid).value
    except Exception:
        return None


# The values of one attribute in a name, as strings.
def _name_values(name: cx509.Name, oid) -> list[str]:
    out = []
    for attr in name.get_attributes_for_oid(oid):
        value = attr.value
        out.append(value.decode("utf-8", "replace") if isinstance(value, bytes) else value)
    return out


# The (OID TLV, value) pairs of a DER Name, decoded as quick_names() does
# (invalid characters become U+FFFD instead of failing).
def _lenient_name(name_tlv: bytes) -> list[tuple[bytes, str]]:
    out = []
    for rdn in _der_children(_der_content(name_tlv)):
        for atv in _der_children(_der_content(rdn)):
            parts = _der_children(_der_content(atv))
            if len(parts) == 2:
                out.append((parts[0], _der_string(parts[1])))
    return out


# A certificate's issuer or subject: its RFC 4514 string and the values of
# commonName and organizationName. cryptography refuses a whole name if one
# string breaks its ASN.1 type's rules, such as "&" in a PrintableString
# ("Wells Fargo & Company"), which would lose every certificate such a CA
# issues; those names are read leniently from the DER instead.
def _name_parts(cert: cx509.Certificate, der: bytes, which: str) -> tuple[str, list[str], list[str]]:
    try:
        name = cert.subject if which == "subject" else cert.issuer
        return (name.rfc4514_string(), _name_values(name, NameOID.COMMON_NAME),
                _name_values(name, NameOID.ORGANIZATION_NAME))
    except Exception:
        pass
    try:
        fields = _der_children(_der_content(tbs_of(der)))
        i = 1 if fields and fields[0][0] == 0xA0 else 0
        attrs = _lenient_name(fields[i + (4 if which == "subject" else 2)])
    except (IndexError, DecodeError) as exc:
        raise DecodeError(f"cannot parse certificate {which}: {exc}") from None
    text = ",".join(f"{_OID_LABELS.get(o, o.hex())}={v}" for o, v in reversed(attrs))
    return text, [v for o, v in attrs if o == _CN_DER], [v for o, v in attrs if o == _ORG_DER]


# Parse a DER certificate or precertificate into a CertInfo: SAN names, CN,
# issuer, Authority and Subject Key Identifiers, basicConstraints and
# nameConstraints. Raises DecodeError if the certificate cannot be parsed.
def parse_certificate(der: bytes) -> CertInfo:
    try:
        cert = cx509.load_der_x509_certificate(der)
        not_before, not_after = cert.not_valid_before_utc, cert.not_valid_after_utc
        serial = format(cert.serial_number, "x")
    except Exception as exc:  # cryptography raises several types for bad DER
        if "PrintableString" in str(exc):
            return _parse_der_fallback(der)
        raise DecodeError(f"cannot parse certificate: {exc}") from None
    subject_str, subject_cn, _ = _name_parts(cert, der, "subject")
    issuer_str, issuer_cn, issuer_org = _name_parts(cert, der, "issuer")

    poison = _ext(cert, cx509.ObjectIdentifier(POISON_OID)) is not None

    san_dns: list[str] = []
    san = _ext(cert, ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    if san is not None:
        for raw in san.get_values_for_type(cx509.DNSName):
            n = normalize_dns_name(raw)
            if n and n not in san_dns:
                san_dns.append(n)

    dns_names = list(san_dns)
    for cn in subject_cn:
        n = normalize_dns_name(cn)
        if n and "." in n and n not in dns_names:
            dns_names.append(n)

    aki = _ext(cert, ExtensionOID.AUTHORITY_KEY_IDENTIFIER)
    ski = _ext(cert, ExtensionOID.SUBJECT_KEY_IDENTIFIER)
    bc = _ext(cert, ExtensionOID.BASIC_CONSTRAINTS)
    nc = _ext(cert, ExtensionOID.NAME_CONSTRAINTS)

    def nc_dns(subtrees) -> list[str]:
        return [g.value.lower() for g in (subtrees or []) if isinstance(g, cx509.DNSName)]

    return CertInfo(
        sha256=hashlib.sha256(der).hexdigest(),
        der=der,
        is_precert=poison,
        serial=serial,
        subject=subject_str,
        subject_cn=subject_cn,
        issuer=issuer_str,
        issuer_cn=issuer_cn[0] if issuer_cn else None,
        issuer_org=issuer_org[0] if issuer_org else None,
        san_dns=san_dns,
        dns_names=dns_names,
        authority_key_id=aki.key_identifier.hex() if aki is not None and aki.key_identifier else None,
        subject_key_id=ski.digest.hex() if ski is not None else None,
        is_ca=bool(bc is not None and bc.ca),
        path_length=bc.path_length if bc is not None else None,
        permitted_dns=nc_dns(nc.permitted_subtrees) if nc is not None else [],
        excluded_dns=nc_dns(nc.excluded_subtrees) if nc is not None else [],
        not_before=not_before,
        not_after=not_after,
    )


_AKI_DER = bytes.fromhex("0603551d23")         # OID 2.5.29.35, authorityKeyIdentifier
_SKI_DER = bytes.fromhex("0603551d0e")         # OID 2.5.29.14, subjectKeyIdentifier


# A UTCTime or GeneralizedTime TLV as a UTC datetime.
def _der_time(tlv: bytes) -> datetime:
    text = _der_content(tlv).decode("ascii")
    fmt = "%y%m%d%H%M%SZ" if tlv[0] == 0x17 else "%Y%m%d%H%M%SZ"
    return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)


# A CertInfo read straight from the DER, for certificates cryptography
# refuses to load because a PrintableString holds a character X.680 does
# not allow, such as "&" in "Wells Fargo & Company": without this, every
# certificate such a CA issues (its name is in each one's issuer) would be
# lost. Names and the CA flag are read as quick_names() reads them; the
# other fields from the DER. The C++ library reads such names the same way.
def _parse_der_fallback(der: bytes) -> CertInfo:
    try:
        names, is_ca = quick_names(der)
        fields = _der_children(_der_content(tbs_of(der)))
        i = 1 if fields and fields[0][0] == 0xA0 else 0
        serial = int.from_bytes(_der_content(fields[i]), "big", signed=True)
        validity = _der_children(_der_content(fields[i + 3]))
        not_before, not_after = _der_time(validity[0]), _der_time(validity[1])
        issuer, subject = _lenient_name(fields[i + 2]), _lenient_name(fields[i + 4])
        aki = ski = path_length = None
        poison = False
        san: list[str] = []
        for f in fields[i + 6:]:
            if f[0] != 0xA3:
                continue
            for ext in _der_children(_der_content(_der_content(f))):
                parts = _der_children(_der_content(ext))
                oid, value = parts[0], _der_content(parts[-1])
                if oid == _AKI_DER:
                    for part in _der_children(_der_content(value)):
                        if part[0] == 0x80 and _der_content(part):
                            aki = _der_content(part).hex()
                elif oid == _SKI_DER:
                    ski = _der_content(value).hex()
                elif oid == _POISON_DER:
                    poison = True
                elif oid == _SAN_DER:
                    for gn in _der_children(_der_content(value)):
                        n = normalize_dns_name(_der_content(gn).decode("latin-1")) if gn[0] == 0x82 else None
                        if n and n not in san:
                            san.append(n)
                elif oid == _BASIC_CONSTRAINTS_DER:
                    kids = _der_children(_der_content(value))
                    ints = [k for k in kids if k[0] == 0x02]
                    path_length = int.from_bytes(_der_content(ints[0]), "big") if ints else None
    except (IndexError, ValueError, DecodeError) as exc:
        raise DecodeError(f"cannot parse certificate: {exc}") from None
    issuer_cn = [v for o, v in issuer if o == _CN_DER]
    issuer_org = [v for o, v in issuer if o == _ORG_DER]
    return CertInfo(
        sha256=hashlib.sha256(der).hexdigest(), der=der, is_precert=poison, serial=format(serial, "x"),
        subject=",".join(f"{_OID_LABELS.get(o, o.hex())}={v}" for o, v in reversed(subject)),
        subject_cn=[v for o, v in subject if o == _CN_DER],
        issuer=",".join(f"{_OID_LABELS.get(o, o.hex())}={v}" for o, v in reversed(issuer)),
        issuer_cn=issuer_cn[0] if issuer_cn else None, issuer_org=issuer_org[0] if issuer_org else None,
        san_dns=san, dns_names=names, authority_key_id=aki, subject_key_id=ski, is_ca=is_ca,
        path_length=path_length, permitted_dns=[], excluded_dns=[], not_before=not_before, not_after=not_after)


# --- Minimal DER handling for the dedup key ---------------------------------

# Read one DER tag-length-value starting at pos. Returns
# (tag, header_length, content_length).
def _der_tlv(data: bytes, pos: int) -> tuple[int, int, int]:
    if pos + 2 > len(data):
        raise DecodeError("truncated DER")
    tag = data[pos]
    first = data[pos + 1]
    if first < 0x80:
        return tag, 2, first
    n = first & 0x7F
    if n == 0 or n > 4 or pos + 2 + n > len(data):
        raise DecodeError("bad DER length")
    return tag, 2 + n, int.from_bytes(data[pos + 2:pos + 2 + n], "big")


# Encode a DER length.
def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


# Split DER content into its child TLVs (as complete byte strings).
def _der_children(content: bytes) -> list[bytes]:
    out, pos = [], 0
    while pos < len(content):
        _, hl, cl = _der_tlv(content, pos)
        out.append(content[pos:pos + hl + cl])
        pos += hl + cl
    return out


# The content of a TLV (the part after tag and length).
def _der_content(tlv: bytes) -> bytes:
    _, hl, cl = _der_tlv(tlv, 0)
    return tlv[hl:hl + cl]


# The TBSCertificate of a DER certificate (the first element of its SEQUENCE).
def tbs_of(cert_der: bytes) -> bytes:
    return _der_children(_der_content(cert_der))[0]


# Remove the CT poison and SCT list extensions from a DER TBSCertificate
# and re-encode it. The result is the same for a precertificate and its
# final certificate, because RFC 6962 requires them to differ only in
# those two extensions.
def strip_ct_extensions(tbs_der: bytes) -> bytes:
    fields = _der_children(_der_content(tbs_der))
    out = []
    for f in fields:
        if f[0] == 0xA3:  # [3] EXPLICIT Extensions
            exts = _der_children(_der_content(_der_content(f)))
            kept = [e for e in exts if not _der_content(e).startswith((_SCT_LIST_DER, _POISON_DER))]
            if not kept:
                continue
            seq_body = b"".join(kept)
            seq = b"\x30" + _der_len(len(seq_body)) + seq_body
            f = b"\xa3" + _der_len(len(seq)) + seq
        out.append(f)
    body = b"".join(out)
    return b"\x30" + _der_len(len(body)) + body


# The key that merges a precertificate with its final certificate: the
# SHA-256 of the TBSCertificate without the poison and SCT list
# extensions. For precertificate entries the TBSCertificate in the log leaf
# is used, since the log already removed the poison (and, for a
# Precertificate Signing Certificate, already fixed the issuer).
def compute_dedup_key(entry: LogEntry) -> bytes:
    if entry.is_precert and entry.tbs_der is not None:
        tbs = entry.tbs_der
    else:
        tbs = tbs_of(entry.cert_der)
    return hashlib.sha256(strip_ct_extensions(tbs)).digest()


# Decode a DER string value (UTF8String, PrintableString, IA5String,
# TeletexString, BMPString or UniversalString) to text.
def _der_string(tlv: bytes) -> str:
    return _der_content(tlv).decode(_STRING_CODECS.get(tlv[0], "utf-8"), "replace")


# Read just what watch matching needs from a certificate's DER: its DNS
# names (the same list as CertInfo.dns_names: SAN dNSNames, then any
# commonName that is a DNS name, normalized, no duplicates) and whether
# basicConstraints says it is a CA. This walks the DER directly and is
# several times cheaper than parse_certificate, so the monitor uses it to
# skip the great majority of entries, which match no watch, without fully
# parsing them. Raises DecodeError if the DER cannot be walked.
def quick_names(der: bytes) -> tuple[list[str], bool]:
    try:
        fields = _der_children(_der_content(tbs_of(der)))
        i = 1 if fields and fields[0][0] == 0xA0 else 0   # skip [0] version
        subject = fields[i + 4]
        cns = []
        for rdn in _der_children(_der_content(subject)):
            for atv in _der_children(_der_content(rdn)):
                parts = _der_children(_der_content(atv))
                if len(parts) == 2 and parts[0] == _CN_DER:
                    cns.append(_der_string(parts[1]))
        san, is_ca = [], False
        for f in fields[i + 6:]:
            if f[0] != 0xA3:
                continue
            for ext in _der_children(_der_content(_der_content(f))):
                parts = _der_children(_der_content(ext))
                if parts[0] == _SAN_DER:
                    for gn in _der_children(_der_content(_der_content(parts[-1]))):
                        if gn[0] == 0x82:                  # [2] dNSName
                            san.append(_der_content(gn).decode("latin-1"))
                elif parts[0] == _BASIC_CONSTRAINTS_DER:
                    kids = _der_children(_der_content(_der_content(parts[-1])))
                    is_ca = bool(kids) and kids[0][0] == 0x01 and _der_content(kids[0]) not in (b"", b"\x00")
    except (IndexError, DecodeError) as exc:
        raise DecodeError(f"cannot read names from certificate: {exc}") from None
    names: list[str] = []
    for raw in san:
        n = normalize_dns_name(raw)
        if n and n not in names:
            names.append(n)
    for cn in cns:
        n = normalize_dns_name(cn)
        if n and "." in n and n not in names:
            names.append(n)
    return names, is_ca
