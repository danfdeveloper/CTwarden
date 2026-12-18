"""DNS name helpers: normalization, label order, registrable domain, skeleton."""

from __future__ import annotations

import functools
import re
import unicodedata
from importlib import resources

import idna
from publicsuffixlist import PublicSuffixList

_PSL = PublicSuffixList()

# Characters allowed in an ASCII label. Underscores are not valid in host
# names but do appear in certificates, so they are accepted.
_LABEL_RE = re.compile(r"^[a-z0-9_-]{1,63}$")

# Unicode Default_Ignorable_Code_Point ranges (DerivedCoreProperties.txt).
# UTS #39 removes these before mapping a string to its skeleton.
_IGNORABLE_RANGES = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160),
    (0x17B4, 0x17B5), (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E),
    (0x2060, 0x206F), (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)


# Put a DNS name into the one spelling ctwarden compares: lowercase, no
# trailing dot, and Unicode labels converted to their ASCII "xn--" form.
# A leading "*." (wildcard) is kept. Returns None if the name cannot be a
# DNS name (empty labels, bad characters, labels over 63 or names over 253
# characters, or "*" anywhere but the first label). Results are cached,
# since the same names come back in every log a certificate is sent to.
@functools.lru_cache(maxsize=1 << 17)
def normalize_dns_name(name: str) -> str | None:
    name = name.strip().lower()
    if name.endswith("."):
        name = name[:-1]
    if not name:
        return None
    out = []
    for i, label in enumerate(name.split(".")):
        if label == "*" and i == 0:
            out.append(label)
            continue
        if not label.isascii():
            try:
                label = idna.encode(label, uts46=True).decode("ascii")
            except (idna.IDNAError, UnicodeError):
                return None
        if not _LABEL_RE.match(label):
            return None
        out.append(label)
    if out == ["*"]:
        return None
    result = ".".join(out)
    return result if len(result) <= 253 else None


# Split a name into labels, rightmost first: "www.example.com" becomes
# ["com", "example", "www"]. This is the order the label trie walks.
def reverse_labels(name: str) -> list[str]:
    return name.split(".")[::-1]


# The registrable domain (public suffix plus one label, "eTLD+1") of a name,
# using the Public Suffix List: "a.b.example.co.uk" gives "example.co.uk".
# A leading "*." is ignored. Returns None if the name is itself a public
# suffix (such as "co.uk"). Cached like normalize_dns_name.
@functools.lru_cache(maxsize=1 << 17)
def registrable_domain(name: str) -> str | None:
    if name.startswith("*."):
        name = name[2:]
    return _PSL.privatesuffix(name)


# The public suffix of a name: "www.example.co.uk" gives "co.uk".
def public_suffix(name: str) -> str | None:
    if name.startswith("*."):
        name = name[2:]
    return _PSL.publicsuffix(name)


# Convert an "xn--" label or name back to Unicode so it can be compared by
# how it looks. Names that are not valid IDNA are returned unchanged.
def to_unicode(name: str) -> str:
    if "xn--" not in name:
        return name
    try:
        return idna.decode(name)
    except (idna.IDNAError, UnicodeError):
        return name


# Load the UTS #39 confusables table (confusables.txt, shipped in
# ctwarden/data) into a dict from one character to its prototype string.
@functools.cache
def _confusables() -> dict[str, str]:
    table = {}
    text = resources.files("ctwarden").joinpath("data/confusables.txt").read_text("utf-8")
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        fields = [f.strip() for f in line.split(";")]
        if len(fields) < 2:
            continue
        source = chr(int(fields[0], 16))
        table[source] = "".join(chr(int(cp, 16)) for cp in fields[1].split())
    return table


# Matches Default_Ignorable characters (dropped before skeleton mapping).
_IGNORABLE_RE = re.compile("[" + "".join(f"\\U{lo:08x}-\\U{hi:08x}" for lo, hi in _IGNORABLE_RANGES) + "]")


# The UTS #39 confusables skeleton of a string: two strings that look alike
# (such as "paypal" with a Cyrillic "а", or "rn" and "m") have the same
# skeleton. Steps from UTS #39 section 4: NFD, drop default-ignorable
# characters, replace each character with its prototype, NFD again. Domain
# names ignore case, so the result is also lowercased (so "0", whose
# prototype is "O", ends up equal to "o"). Pass Unicode text, not "xn--".
# Cached like normalize_dns_name.
@functools.lru_cache(maxsize=1 << 16)
def skeleton(text: str) -> str:
    table = _confusables()
    text = _IGNORABLE_RE.sub("", unicodedata.normalize("NFD", text))
    mapped = "".join([table.get(ch, ch) for ch in text])
    return unicodedata.normalize("NFD", mapped).lower()
