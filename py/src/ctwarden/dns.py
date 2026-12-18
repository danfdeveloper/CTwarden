"""DNS lookups for the CAA and DNAME checks.

dnspython's package is also named ``dns``. Inside this package,
``import dns.resolver`` still gets dnspython, but running this file
directly as a script would make it import itself.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass

import dns.exception
import dns.rdatatype
import dns.resolver

NOERROR = "NOERROR"
NXDOMAIN = "NXDOMAIN"
SERVFAIL = "SERVFAIL"


@dataclass(frozen=True)
class CaaRecord:
    """One CAA resource record: flags, tag and value (RFC 8659 section 4.1)."""

    flags: int
    tag: str
    value: str

    # The record in presentation format, e.g. '0 issue "letsencrypt.org"'.
    def __str__(self) -> str:
        return f'{self.flags} {self.tag} "{self.value}"'


@dataclass(frozen=True)
class DnsAnswer:
    """The result of one query.

    records holds CaaRecord objects for CAA, target names (str) for DNAME
    and CNAME, and presentation text for other types. rcode is NOERROR,
    NXDOMAIN or SERVFAIL (any failure to get an answer). dnames lists the
    (owner, target) DNAME records the resolver followed to answer, first
    one first: a name below a DNAME shows it in any query's answer.
    """

    name: str
    rdtype: str
    rcode: str
    records: tuple = ()
    ttl: int | None = None
    dnames: tuple[tuple[str, str], ...] = ()

    # True if the lookup worked (the name exists or does not, but we know).
    @property
    def ok(self) -> bool:
        return self.rcode in (NOERROR, NXDOMAIN)


# Strip a trailing dot and lowercase, so names compare equal.
def _clean(name: str) -> str:
    return name.rstrip(".").lower()


class DnsResolver:
    """Queries real DNS with dnspython (following CNAME and DNAME aliases)."""

    # Use the system's resolver, or the given nameserver addresses. Answers
    # (including "no such name") are cached for their TTL, since many
    # certificates share parent names such as the watched domain.
    def __init__(self, nameservers: list[str] | None = None, timeout: float = 5.0, cache_size: int = 100_000):
        self._resolver = dns.resolver.Resolver()
        if nameservers:
            self._resolver.nameservers = nameservers
        self._resolver.lifetime = timeout
        self._resolver.cache = dns.resolver.LRUCache(cache_size)

    # Query one name and type ("CAA", "DNAME", "A", ...). Never raises for
    # DNS errors: they come back as an rcode in the answer.
    def query(self, name: str, type: str) -> DnsAnswer:
        name = _clean(name)
        try:
            answer = self._resolver.resolve(name, type, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN as exc:
            try:
                responses = list(exc.responses().values())
            except Exception:
                responses = []
            return DnsAnswer(name, type, NXDOMAIN, dnames=self._dnames(responses))
        except (dns.exception.DNSException, OSError):
            return DnsAnswer(name, type, SERVFAIL)
        dnames = self._dnames([answer.response])
        rrset = answer.rrset
        if rrset is None:
            return DnsAnswer(name, type, NOERROR, dnames=dnames)
        return DnsAnswer(name, type, NOERROR, tuple(self._convert(r, type) for r in rrset), rrset.ttl, dnames)

    # The DNAME records in the answer sections of DNS responses.
    @staticmethod
    def _dnames(responses) -> tuple[tuple[str, str], ...]:
        out = []
        for resp in responses:
            for rrset in getattr(resp, "answer", ()):
                if rrset.rdtype == dns.rdatatype.DNAME:
                    out.append((_clean(rrset.name.to_text()), _clean(rrset[0].target.to_text())))
        return tuple(out)

    # Convert one dnspython rdata into ctwarden's record form.
    @staticmethod
    def _convert(rdata, type: str):
        if type == "CAA":
            return CaaRecord(rdata.flags, rdata.tag.decode("ascii", "replace").lower(),
                             rdata.value.decode("utf-8", "replace"))
        if type in ("DNAME", "CNAME"):
            return _clean(rdata.target.to_text())
        return rdata.to_text()


@dataclass
class _FakeEntry:
    records: tuple
    ttl: int


class FakeResolver(DnsResolver):
    """Answers from records set by a test or replay, not from the network.

    Like a real resolver it follows CNAME at the queried name and DNAME at
    any ancestor (rewriting the name, RFC 6672), so CAA lookups below a
    DNAME see the target's records. Names that were never set return
    NOERROR with no records, unless set_nxdomain() covers them.
    """

    # Start with no records. `queries` records every query, for tests.
    def __init__(self):
        self._data: dict[tuple[str, str], _FakeEntry] = {}
        self._nxdomain: set[str] = set()
        self._lock = threading.Lock()
        self.queries: list[tuple[str, str]] = []

    # Set the records for (name, type). For CAA pass CaaRecord objects (or
    # (flags, tag, value) tuples); for DNAME and CNAME pass target names.
    def set(self, name: str, type: str, records, ttl: int = 300) -> None:
        recs = tuple(CaaRecord(*r) if type == "CAA" and isinstance(r, tuple) else
                     (_clean(r) if type in ("DNAME", "CNAME") else r) for r in records)
        with self._lock:
            self._data[(_clean(name), type)] = _FakeEntry(recs, ttl)

    # Remove the records for (name, type).
    def clear(self, name: str, type: str) -> None:
        with self._lock:
            self._data.pop((_clean(name), type), None)

    # Make a name and everything below it answer NXDOMAIN.
    def set_nxdomain(self, name: str) -> None:
        with self._lock:
            self._nxdomain.add(_clean(name))

    # Answer a query from the stored records, following aliases.
    def query(self, name: str, type: str) -> DnsAnswer:
        self.queries.append((_clean(name), type))
        return self._query(_clean(name), type, 0)

    def _query(self, name: str, type: str, depth: int) -> DnsAnswer:
        if depth > 8:
            return DnsAnswer(name, type, SERVFAIL)
        with self._lock:
            labels = name.split(".")
            # A DNAME at a proper ancestor rewrites the name (the one closest
            # to the root applies, as in real resolution).
            new, followed = None, ()
            for i in range(len(labels) - 1, 0, -1):
                owner = ".".join(labels[i:])
                if owner in self._nxdomain:
                    return DnsAnswer(name, type, NXDOMAIN)
                dname = self._data.get((owner, "DNAME"))
                if dname and dname.records:
                    new = ".".join(labels[:i] + [dname.records[0]])
                    followed = ((owner, dname.records[0]),)
                    break
            if new is None:
                if name in self._nxdomain:
                    return DnsAnswer(name, type, NXDOMAIN)
                entry = self._data.get((name, type))
                if entry:
                    return DnsAnswer(name, type, NOERROR, entry.records, entry.ttl)
                cname = self._data.get((name, "CNAME"))
                if cname and type != "CNAME" and cname.records:
                    new = cname.records[0]
                else:
                    return DnsAnswer(name, type, NOERROR)
        answer = self._query(new, type, depth + 1)
        return DnsAnswer(name, type, answer.rcode, answer.records, answer.ttl, followed + answer.dnames)
