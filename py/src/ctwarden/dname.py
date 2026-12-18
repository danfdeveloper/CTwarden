"""DNAME checks: does a certificate conflict with a DNAME above its name?

A DNAME record at an owner name redirects every name below it to the same
name below the target (RFC 6672). CAA lookups for those names follow the
redirect, so the target's CAA policy, not the owner's, decides which CA may
issue. The design flags a certificate for a name below a DNAME if:

1. its issuer is allowed by the target's CAA policy but not the owner's;
2. it is a wildcard over the redirected subtree;
3. the DNAME target changed in the 7 days before issuance; or
4. the target domain no longer exists (NXDOMAIN).
"""

from __future__ import annotations

import threading
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable

from .caa import CaaChecker
from .dns import NXDOMAIN, DnsResolver
from .x509 import CertInfo

CHANGE_WINDOW = timedelta(days=7)

ISSUER_ONLY_ALLOWED_BY_TARGET = 1
WILDCARD_OVER_SUBTREE = 2
TARGET_CHANGED = 3
TARGET_MISSING = 4


@dataclass(frozen=True)
class DnameInfo:
    """A DNAME record: names below `owner` are redirected below `target`."""

    owner: str
    target: str
    ttl: int | None = None

    # The name that `name` (at or below the owner) is redirected to.
    def rewrite(self, name: str) -> str:
        if name == self.owner:
            return self.target
        return name[: -len(self.owner)] + self.target


class DnameHistory:
    """Remembers which target each DNAME owner had, and when."""

    # Start empty.
    def __init__(self):
        self._data: dict[str, list[tuple[datetime, str | None]]] = defaultdict(list)
        self._lock = threading.Lock()

    # Record that `owner` pointed to `target` (None: no DNAME) at `time`.
    def record(self, owner: str, time: datetime, target: str | None) -> None:
        with self._lock:
            items = self._data[owner]
            items.append((time, target))
            items.sort(key=lambda x: x[0])

    # The targets seen for an owner from the last observation before
    # `start` up to `end`, in time order.
    def targets(self, owner: str, start: datetime, end: datetime) -> list[str | None]:
        with self._lock:
            items = self._data.get(owner, [])
            before = [t for when, t in items if when < start]
            during = [t for when, t in items if start <= when <= end]
        return before[-1:] + during

    # Every owner name seen so far.
    def owners(self) -> list[str]:
        with self._lock:
            return list(self._data)


@dataclass(frozen=True)
class DnameResult:
    """The DNAME verdict for one name in one certificate."""

    name: str
    owner: str
    target: str
    rewritten: str
    conditions: tuple[int, ...]           # which of conditions 1-4 hold
    details: dict = field(default_factory=dict, compare=False)

    # True if any condition holds.
    @property
    def flagged(self) -> bool:
        return bool(self.conditions)


class DnameChecker:
    """Finds DNAMEs above certificate names and checks the four conditions."""

    # Set the resolver, the CAA checker (for condition 1; None skips it),
    # where DNAME observations are kept, and the window for condition 3.
    def __init__(self, resolver: DnsResolver, caa: CaaChecker | None = None,
                 history: DnameHistory | None = None, change_window: timedelta = CHANGE_WINDOW):
        self.resolver = resolver
        self.caa = caa
        self.history = history or DnameHistory()
        self.change_window = change_window

    # Find the DNAME that redirects `name`, if any. A resolver answering a
    # query for a name below a DNAME includes the DNAME record, so one CAA
    # query at the name (the same query the CAA check starts with, usually
    # cached) shows it; the first DNAME followed is the one above the name.
    # A DNAME does not redirect its own owner, but a wildcard "*.b.example"
    # covers the names below b.example, so for wildcards a DNAME at
    # b.example itself is also looked for. Each DNAME found is saved in the
    # history.
    def find_dname(self, name: str, now: datetime | None = None) -> DnameInfo | None:
        now = now or datetime.now(timezone.utc)
        wildcard = name.startswith("*.")
        base = name[2:] if wildcard else name
        if wildcard:
            answer = self.resolver.query(base, "DNAME")
            if answer.records:
                self.history.record(base, now, answer.records[0])
                return DnameInfo(base, answer.records[0], answer.ttl)
        answer = self.resolver.query(base, "CAA")
        if answer.dnames:
            owner, target = answer.dnames[0]
            if base == owner or base.endswith("." + owner):
                self.history.record(owner, now, target)
                return DnameInfo(owner, target, None)
        return None

    # Look up the DNAME owners seen so far again, so condition 3 has a
    # record of their targets over time. The monitor calls this on a timer.
    def refresh(self, extra_names: Iterable[str] = (), now: datetime | None = None) -> None:
        now = now or datetime.now(timezone.utc)
        for owner in set(self.history.owners()) | set(extra_names):
            answer = self.resolver.query(owner, "DNAME")
            if answer.ok:
                self.history.record(owner, now, answer.records[0] if answer.records else None)

    # Check each name of a certificate (by default all its DNS names; the
    # monitor passes the watched ones). Returns one result per name that is
    # below a DNAME; result.flagged tells whether any condition holds.
    def check(self, cert: CertInfo, issued_at: datetime, names: Iterable[str] | None = None) -> list[DnameResult]:
        results = []
        for name in (names if names is not None else cert.dns_names):
            info = self.find_dname(name)
            if info is None:
                continue
            wildcard = name.startswith("*.")
            base = name[2:] if wildcard else name
            rewritten = info.rewrite(base)
            conditions, details = [], {}

            if self.caa is not None:
                issuer = self.caa.ids.ids_for(cert.authority_key_id)
                owner_policy = self.caa.relevant_policy(info.owner)
                target_policy = self.caa.relevant_policy(rewritten)
                if (issuer and owner_policy is not None and target_policy is not None
                        and target_policy.allows(issuer, wildcard) and not owner_policy.allows(issuer, wildcard)):
                    conditions.append(ISSUER_ONLY_ALLOWED_BY_TARGET)
                    details["owner_caa"] = [str(r) for r in owner_policy.records]
                    details["target_caa"] = [str(r) for r in target_policy.records]

            if wildcard:
                conditions.append(WILDCARD_OVER_SUBTREE)

            seen = self.history.targets(info.owner, issued_at - self.change_window, issued_at)
            if len(set(seen)) > 1:
                conditions.append(TARGET_CHANGED)
                details["targets"] = seen

            if self.resolver.query(info.target, "A").rcode == NXDOMAIN:
                conditions.append(TARGET_MISSING)

            results.append(DnameResult(name, info.owner, info.target, rewritten, tuple(conditions), details))
        return results
