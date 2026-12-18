"""CAA checks: was the issuing CA allowed by the domain's CAA records?"""

from __future__ import annotations

import csv
import io
import re
import threading
import time
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

import httpx

from .dns import NOERROR, NXDOMAIN, CaaRecord, DnsResolver
from .net import make_client
from .x509 import CertInfo

CCADB_CAA_CSV_URL = "https://ccadb.my.salesforce-sites.com/ccadb/AllCAAIdentifiersReportCSVV2"

# Baseline Requirements 3.2.2.8: the CA must have checked CAA within the
# 8 hours before issuance, or within the record's TTL if that is longer.
BR_CAA_WINDOW = timedelta(hours=8)

# Property tags a CA understands. A critical property with any other tag
# forbids issuance (RFC 8659 section 4.1).
KNOWN_TAGS = {"issue", "issuewild", "iodef", "issuemail", "issuevmc", "contactemail", "contactphone"}

# issue-value grammar (RFC 8659 section 4.2), captured issuer domain name.
_LABEL = r"[A-Za-z0-9](?:-*[A-Za-z0-9])*"
_PARAM = r"[A-Za-z0-9](?:-*[A-Za-z0-9])*[ \t]*=[ \t]*[\x21-\x3A\x3C-\x7E]*"
_ISSUE_VALUE_RE = re.compile(
    rf"[ \t]*(?:(?P<issuer>{_LABEL}(?:\.{_LABEL})*)[ \t]*)?"
    rf"(?:;[ \t]*(?:{_PARAM}(?:[ \t]*;[ \t]*{_PARAM})*[ \t]*)?)?"
)

# CheckResult statuses.
ALLOWED = "allowed"            # some snapshot in the window allowed the issuer
NO_POLICY = "no_policy"        # no CAA records restrict this name
VIOLATION = "violation"        # no snapshot in the window allowed the issuer: flag
UNKNOWN_ISSUER = "unknown_issuer"  # CAA restricts the name, but the issuer is not in CCADB
LOOKUP_FAILED = "lookup_failed"    # no usable DNS answer


# The issuer domain name an issue/issuewild value grants, lowercased, or
# None if it grants no one: an empty name (";") or a value that does not
# match the grammar, which RFC 8659 section 4.2 says to treat as empty.
def parse_issuer_domain(value: str) -> str | None:
    m = _ISSUE_VALUE_RE.fullmatch(value)
    if not m or not m.group("issuer"):
        return None
    return m.group("issuer").lower()


class CaaIdentifierDb:
    """Maps an issuing CA's key identifier to the CAA domains it answers to.

    Built from CCADB's "List of CAA Identifiers" report, which gives each
    intermediate certificate's Subject Key Identifier and its recognized CAA
    domains. A certificate's Authority Key Identifier is its issuer's SKI.
    """

    # Start empty.
    def __init__(self):
        self._by_ski: dict[str, set[str]] = defaultdict(set)

    # Load the CCADB CSV from a path, bytes or text. Returns the number of
    # rows that had both a key identifier and CAA domains.
    def load_ccadb_csv(self, source: str | Path | bytes) -> int:
        if isinstance(source, bytes):
            text = source.decode("utf-8-sig")
        elif isinstance(source, Path) or (isinstance(source, str) and "\n" not in source):
            text = Path(source).read_text("utf-8-sig")
        else:
            text = source
        count = 0
        for row in csv.DictReader(io.StringIO(text)):
            ski = (row.get("Subject Key Identifier (Hex)") or "").strip().replace(":", "").lower()
            domains = {d.strip().lower().rstrip(".") for d in re.split(r"[,\s]+", row.get("Recognized CAA Domains") or "")}
            domains.discard("")
            if ski and domains:
                self._by_ski[ski] |= domains
                count += 1
        return count

    # Download the current report from CCADB and load it.
    def fetch(self, url: str = CCADB_CAA_CSV_URL, client: httpx.Client | None = None,
              force_ipv4: bool = False) -> int:
        c = client or make_client(timeout=60, force_ipv4=force_ipv4)
        try:
            return self.load_ccadb_csv(c.get(url).raise_for_status().content)
        finally:
            if client is None:
                c.close()

    # The CAA domains of the CA whose key identifier (the certificate's
    # Authority Key Identifier, hex or bytes) is given; empty if unknown.
    def ids_for(self, authority_key_id: str | bytes | None) -> set[str]:
        if not authority_key_id:
            return set()
        if isinstance(authority_key_id, bytes):
            authority_key_id = authority_key_id.hex()
        return set(self._by_ski.get(authority_key_id.replace(":", "").lower(), ()))

    # Number of key identifiers loaded.
    def __len__(self) -> int:
        return len(self._by_ski)


@dataclass(frozen=True)
class CaaPolicy:
    """The Relevant RRset for a name (RFC 8659 section 3)."""

    name: str                       # the FQDN that was looked up
    owner: str | None               # where the CAA RRset was found; None if nowhere
    records: tuple[CaaRecord, ...]
    ttl: int                        # TTL of the RRset (0 if there is none)

    # The issue or issuewild properties that apply to a name (a wildcard
    # name if `wildcard`), following RFC 8659 sections 4.2 and 4.3:
    # issuewild for wildcards when present, otherwise issue. Returns None if
    # an unknown critical property forbids issuance by anyone (section 4.1).
    def _properties(self, wildcard: bool) -> list[CaaRecord] | None:
        if any(r.flags & 128 and r.tag.lower() not in KNOWN_TAGS for r in self.records):
            return None
        issue = [r for r in self.records if r.tag.lower() == "issue"]
        issuewild = [r for r in self.records if r.tag.lower() == "issuewild"]
        return (issuewild or issue) if wildcard else issue

    # True if the policy restricts issuance for this kind of name at all.
    def restricts(self, wildcard: bool) -> bool:
        props = self._properties(wildcard)
        return props is None or bool(props)

    # The issuer domains the policy grants for this kind of name.
    def granted(self, wildcard: bool) -> set[str]:
        return {d for d in (parse_issuer_domain(r.value) for r in self._properties(wildcard) or []) if d}

    # Does this policy let a CA with these CAA domains issue for the name?
    # No applicable properties means no restriction.
    def allows(self, issuer_domains: set[str], wildcard: bool) -> bool:
        props = self._properties(wildcard)
        if props is None:
            return False
        if not props:
            return True
        return bool(self.granted(wildcard) & issuer_domains)


@dataclass(frozen=True)
class CaaSnapshot:
    """The relevant CAA policy for a name at one moment (None: lookup failed)."""

    time: datetime
    policy: CaaPolicy | None


class SnapshotStore:
    """Keeps CAA snapshots per FQDN, in time order, for the BR window check."""

    # Start empty; snapshots older than `keep` are dropped as new ones come in.
    def __init__(self, keep: timedelta = timedelta(days=8)):
        self._data: dict[str, list[CaaSnapshot]] = defaultdict(list)
        self._lock = threading.Lock()
        self.keep = keep

    # Save one snapshot for a name.
    def record(self, name: str, snapshot: CaaSnapshot) -> None:
        with self._lock:
            items = self._data[name]
            items.append(snapshot)
            items.sort(key=lambda s: s.time)
            cutoff = snapshot.time - self.keep
            while items and items[0].time < cutoff:
                items.pop(0)

    # The snapshots for a name taken between start and end (inclusive).
    def between(self, name: str, start: datetime, end: datetime) -> list[CaaSnapshot]:
        with self._lock:
            return [s for s in self._data.get(name, ()) if start <= s.time <= end]

    # Every name that has snapshots.
    def names(self) -> list[str]:
        with self._lock:
            return list(self._data)


@dataclass(frozen=True)
class CaaResult:
    """The CAA verdict for one name in one certificate."""

    name: str
    status: str
    issuer_domains: tuple[str, ...]
    policy_owner: str | None
    records: tuple[str, ...]
    snapshots: int          # how many snapshots were considered
    live: bool              # True if no snapshot from before issuance existed and a live lookup was used

    # True if this should be flagged.
    @property
    def flagged(self) -> bool:
        return self.status == VIOLATION


class CaaChecker:
    """Checks certificates against their names' CAA records."""

    # Set the resolver, the CCADB mapping, where snapshots are kept, and how
    # long after issuance a live lookup may stand in for a missing snapshot.
    def __init__(self, resolver: DnsResolver, ids: CaaIdentifierDb, store: SnapshotStore | None = None,
                 window: timedelta = BR_CAA_WINDOW, live_grace: timedelta = timedelta(hours=1)):
        self.resolver = resolver
        self.ids = ids
        self.store = store or SnapshotStore()
        self.window = window
        self.live_grace = live_grace
        self.tracked: set[str] = set()      # owners of CAA RRsets seen, to snapshot on a timer
        self.climb_cache_seconds = 300.0
        self._climbs: dict[str, tuple[float, CaaPolicy]] = {}

    # Find the Relevant RRset for a name now: query CAA at the name, then at
    # each parent, stopping at the first non-empty RRset (RFC 8659 section
    # 3). A leading "*." is stripped. Returns None if a lookup failed, and a
    # policy with owner None if no CAA records exist on the path. The result
    # for each name on the path is kept for climb_cache_seconds: if the
    # climb reaches a name whose answer is known, the rest of the climb
    # would repeat it, so it stops there (most certificate names share a
    # parent such as the watched domain). use_cache=False always asks DNS.
    def relevant_policy(self, name: str, use_cache: bool = True) -> CaaPolicy | None:
        fqdn = name[2:] if name.startswith("*.") else name
        labels = fqdn.split(".")
        now = time.monotonic()
        visited = []
        result: CaaPolicy | None = None
        for i in range(len(labels)):
            domain = ".".join(labels[i:])
            cached = self._climbs.get(domain) if use_cache else None
            if cached and now - cached[0] < self.climb_cache_seconds:
                result = cached[1]
                break
            answer = self.resolver.query(domain, "CAA")
            if answer.rcode not in (NOERROR, NXDOMAIN):
                return None
            visited.append(domain)
            records = tuple(r for r in answer.records if isinstance(r, CaaRecord))
            if records:
                result = CaaPolicy(domain, domain, records, answer.ttl or 0)
                break
        if result is None:
            result = CaaPolicy(fqdn, None, (), 0)
        if len(self._climbs) > 200_000:
            self._climbs.clear()
        for domain in visited:
            self._climbs[domain] = (now, result)
        return CaaPolicy(fqdn, result.owner, result.records, result.ttl)

    # Look up a name's policy now and save it as a snapshot. The monitor
    # calls this on a timer for watched names (always asking DNS), so there
    # are snapshots from before issuance to compare with; checks call it
    # with use_cache=True.
    def snapshot(self, name: str, now: datetime | None = None, use_cache: bool = False) -> CaaSnapshot:
        fqdn = name[2:] if name.startswith("*.") else name
        snap = CaaSnapshot(now or datetime.now(timezone.utc), self.relevant_policy(fqdn, use_cache))
        self.store.record(fqdn, snap)
        return snap

    # The snapshots that count for an issuance at `issued_at`: those taken
    # in the BR window before it (8 hours, or the RRset TTL if longer).
    def _in_window(self, fqdn: str, issued_at: datetime) -> list[CaaSnapshot]:
        out = []
        for snap in self.store.between(fqdn, issued_at - self.store.keep, issued_at):
            ttl = timedelta(seconds=snap.policy.ttl) if snap.policy else timedelta(0)
            if snap.time >= issued_at - max(self.window, ttl):
                out.append(snap)
        return out

    # Check each name of a certificate (by default all of its DNS names; the
    # monitor passes the watched ones) against CAA at issuance time. A name
    # is flagged only if no snapshot allowed the issuer. The snapshots used:
    # - those in the BR window before issuance, of the name itself or, if
    #   it has none, of its nearest ancestor at or below the name that holds
    #   its CAA RRset now (names in between have no CAA records of their own);
    # - if those do not allow the issuer, one taken within live_grace after
    #   issuance (from the store, or a lookup now if still within that
    #   time), since the CA's own check was close to issuance.
    # live=True marks a result with no snapshot from before issuance.
    def check(self, cert: CertInfo, issued_at: datetime, names: Iterable[str] | None = None) -> list[CaaResult]:
        issuer_domains = self.ids.ids_for(cert.authority_key_id)
        results = []
        for name in (names if names is not None else cert.dns_names):
            wildcard = name.startswith("*.")
            fqdn = name[2:] if wildcard else name
            before = self._in_window(fqdn, issued_at)
            ref = None
            if not before:
                ref = self._after(fqdn, issued_at) or self.snapshot(fqdn, use_cache=True)
                owner = ref.policy.owner if ref.policy else None
                if owner:
                    self.tracked.add(owner)
                before = self._ancestor_snapshots(fqdn, owner, issued_at)
            result = self._verdict(name, wildcard, issuer_domains, before, False) if before else None
            if result is None or result.status not in (ALLOWED, NO_POLICY):
                after = ref if ref is not None and ref.time <= issued_at + self.live_grace else self._after(fqdn, issued_at)
                snaps = before + [after] if after is not None else before or ([ref] if ref else [])
                result = self._verdict(name, wildcard, issuer_domains, snaps, not before)
            results.append(result)
        return results

    # A snapshot of fqdn from within live_grace after issuance: a stored one,
    # or a lookup now if now is still within that time; else None.
    def _after(self, fqdn: str, issued_at: datetime) -> CaaSnapshot | None:
        stored = self.store.between(fqdn, issued_at, issued_at + self.live_grace)
        if stored:
            return stored[-1]
        if datetime.now(timezone.utc) <= issued_at + self.live_grace:
            return self.snapshot(fqdn, use_cache=True)
        return None

    # In-window snapshots of the nearest proper ancestor of fqdn that is at
    # or below `owner` (the name holding the CAA RRset now; None means no
    # CAA anywhere, so any ancestor may be used).
    def _ancestor_snapshots(self, fqdn: str, owner: str | None, issued_at: datetime) -> list[CaaSnapshot]:
        labels = fqdn.split(".")
        for i in range(1, len(labels)):
            ancestor = ".".join(labels[i:])
            if owner is not None and ancestor != owner and not ancestor.endswith("." + owner):
                break
            snaps = self._in_window(ancestor, issued_at)
            if snaps:
                return snaps
        return []

    # Decide one name's status from its snapshots: allowed if any snapshot
    # allowed the issuer; unknown_issuer if CAA grants some CA but the
    # issuer is not in CCADB; otherwise a violation.
    @staticmethod
    def _verdict(name: str, wildcard: bool, issuer_domains: set[str], snaps: list[CaaSnapshot], live: bool) -> CaaResult:
        policies = [s.policy for s in snaps if s.policy is not None]
        last = policies[-1] if policies else None
        owner = last.owner if last else None
        records = tuple(str(r) for r in last.records) if last else ()
        allowing = [p for p in policies if p.allows(issuer_domains, wildcard)]
        if not policies:
            status = LOOKUP_FAILED
        elif allowing:
            status = ALLOWED if any(p.restricts(wildcard) for p in allowing) else NO_POLICY
        elif not issuer_domains and any(p.granted(wildcard) for p in policies):
            status = UNKNOWN_ISSUER
        else:
            status = VIOLATION
        return CaaResult(name, status, tuple(sorted(issuer_domains)), owner, records, len(snaps), live)
