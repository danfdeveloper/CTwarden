"""Watched domains: exact, subdomain, wildcard and lookalike matches."""

from __future__ import annotations

import itertools
import threading
from dataclasses import dataclass, field
from typing import Callable, Iterable

from .lookalike import LookalikeIndex
from .names import normalize_dns_name, registrable_domain, reverse_labels
from .x509 import CertInfo

EXACT = "exact"
SUBDOMAIN = "subdomain"
WILDCARD = "wildcard"
LOOKALIKE = "lookalike"

# How a certificate name relates to a watched domain, as found by the trie.
_REL_EXACT = "exact"            # name == watched
_REL_BELOW = "below"            # name is under watched
_REL_WILD_BELOW = "wild_below"  # *.X with X at or under watched: covers watched's subdomains
_REL_WILD_COVERS = "wild_covers"  # *.X where watched is one label under X: covers watched itself


@dataclass(frozen=True)
class Watch:
    """A watched domain and what to report for it."""

    id: int
    domain: str
    subdomains: bool = True     # report names below the domain
    lookalikes: bool = True     # report lookalike domains


@dataclass(frozen=True)
class Match:
    """One certificate name that matched a watch."""

    watch_id: int
    domain: str                 # the watched domain
    name: str                   # the certificate name
    kind: str                   # exact, subdomain, wildcard or lookalike
    technique: str | None = None  # lookalike technique


@dataclass
class _Node:
    children: dict[str, _Node] = field(default_factory=dict)
    values: list = field(default_factory=list)


class LabelTrie:
    """A trie of domain names keyed by reversed labels (com -> example -> www).

    Walking a name's reversed labels passes through every watched domain
    that is equal to it or above it, so one walk finds exact and subdomain
    matches; wildcard names are handled by also looking one level below
    where the walk ends.
    """

    # Start empty.
    def __init__(self):
        self.root = _Node()

    # Store `value` under a domain name.
    def insert(self, domain: str, value) -> None:
        node = self.root
        for label in reverse_labels(domain):
            node = node.children.setdefault(label, _Node())
        node.values.append(value)

    # Remove `value` from a domain name (other values stay).
    def remove(self, domain: str, value) -> None:
        node = self.root
        for label in reverse_labels(domain):
            node = node.children.get(label)
            if node is None:
                return
        if value in node.values:
            node.values.remove(value)

    # Every (value, relation) for the watched domains a certificate name
    # touches. For a plain name: "exact" at the name, "below" for watched
    # domains above it. For a wildcard "*.X": "wild_below" for watched
    # domains at or above X (the wildcard covers names under them) and
    # "wild_covers" for watched domains exactly one label under X (the
    # wildcard covers that name itself).
    def find_all(self, name: str) -> list[tuple[object, str]]:
        wildcard = name.startswith("*.")
        base = name[2:] if wildcard else name
        labels = reverse_labels(base)
        out = []
        node = self.root
        for depth, label in enumerate(labels):
            node = node.children.get(label)
            if node is None:
                return out
            last = depth == len(labels) - 1
            if node.values:
                if wildcard:
                    rel = _REL_WILD_BELOW
                else:
                    rel = _REL_EXACT if last else _REL_BELOW
                out.extend((v, rel) for v in node.values)
        if wildcard:
            for child in node.children.values():
                out.extend((v, _REL_WILD_COVERS) for v in child.values)
        return out


class Watchlist:
    """The set of watched domains, and matching certificates against it.

    Safe to use from several threads: add() and remove() build new indexes
    and swap them in, so match() always sees a consistent set.
    """

    # Start with no watches; lookalike parameters go to LookalikeIndex.
    def __init__(self, **lookalike_options):
        self._lock = threading.Lock()
        self._watches: dict[int, Watch] = {}
        self._ids = itertools.count(1)
        self._lookalike_options = lookalike_options
        self._trie = LabelTrie()
        self._lookalike = LookalikeIndex(**lookalike_options)
        self._lookalike_watches: dict[str, list[Watch]] = {}
        self._listeners: list[Callable[[list[Watch]], None]] = []

    # Call `callback(watches)` with the full list of watches after every
    # change (ShardedMonitor uses this to update its child processes). It
    # runs with the watchlist locked, so changes arrive in order; it must
    # be quick and must not change the watchlist.
    def subscribe(self, callback: Callable[[list[Watch]], None]) -> None:
        with self._lock:
            self._listeners.append(callback)

    # Stop calling a subscribed callback.
    def unsubscribe(self, callback: Callable[[list[Watch]], None]) -> None:
        with self._lock:
            if callback in self._listeners:
                self._listeners.remove(callback)

    # Replace all watches with these (keeping their IDs), rebuilding the
    # indexes once.
    def replace(self, watches: Iterable[Watch]) -> None:
        with self._lock:
            self._watches = {w.id: w for w in watches}
            self._rebuild()

    # Watch a domain. Returns the new Watch (with `watch_id` if given, for
    # callers such as the web service that keep their own IDs). Raises
    # ValueError for names that are not valid domains.
    def add(self, domain: str, subdomains: bool = True, lookalikes: bool = True,
            watch_id: int | None = None) -> Watch:
        norm = normalize_dns_name(domain)
        if not norm or norm.startswith("*."):
            raise ValueError(f"not a domain name: {domain!r}")
        with self._lock:
            wid = watch_id if watch_id is not None else next(self._ids)
            if wid in self._watches:
                raise ValueError(f"watch id {wid} already used")
            watch = Watch(wid, norm, subdomains, lookalikes)
            self._watches[wid] = watch
            self._rebuild()
        return watch

    # Stop watching. Returns the removed Watch, or None if there was none.
    def remove(self, watch_id: int) -> Watch | None:
        with self._lock:
            watch = self._watches.pop(watch_id, None)
            if watch is not None:
                self._rebuild()
        return watch

    # All current watches.
    def watches(self) -> list[Watch]:
        return list(self._watches.values())

    # Rebuild the trie and lookalike index from the watches (lock held).
    # Names under any watched registrable domain are never lookalikes, even
    # for watches that have lookalikes turned off.
    def _rebuild(self) -> None:
        trie = LabelTrie()
        for w in self._watches.values():
            trie.insert(w.domain, w)
        targets = [w for w in self._watches.values() if w.lookalikes]
        by_target: dict[str, list[Watch]] = {}
        for w in targets:
            by_target.setdefault(registrable_domain(w.domain) or w.domain, []).append(w)
        lookalike = LookalikeIndex(**self._lookalike_options)
        lookalike.build([w.domain for w in targets],
                        exclude=[registrable_domain(w.domain) or w.domain for w in self._watches.values()])
        self._trie, self._lookalike, self._lookalike_watches = trie, lookalike, by_target
        current = list(self._watches.values())
        for callback in self._listeners:
            callback(current)

    # Match every DNS name in a certificate against the watches. Returns
    # one Match per (watch, name, kind, technique).
    def match(self, cert: CertInfo) -> list[Match]:
        return self.match_names(cert.dns_names)

    # Match a list of (normalized) DNS names; match() uses this.
    def match_names(self, names: Iterable[str]) -> list[Match]:
        trie, lookalike, lookalike_watches = self._trie, self._lookalike, self._lookalike_watches
        out: dict[tuple, Match] = {}
        for name in names:
            for watch, rel in trie.find_all(name):
                if rel == _REL_EXACT:
                    kind = EXACT
                elif rel == _REL_WILD_COVERS:
                    kind = WILDCARD
                elif not watch.subdomains:
                    continue
                else:
                    kind = WILDCARD if rel == _REL_WILD_BELOW else SUBDOMAIN
                out.setdefault((watch.id, name, kind, None), Match(watch.id, watch.domain, name, kind))
            for hit in lookalike.query(name):
                for watch in lookalike_watches.get(hit.target, ()):
                    key = (watch.id, name, LOOKALIKE, hit.technique)
                    out.setdefault(key, Match(watch.id, watch.domain, name, LOOKALIKE, hit.technique))
        return list(out.values())
