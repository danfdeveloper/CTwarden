"""Lookalike domains of the watched domains.

A name is a lookalike of a watched domain if its registrable domain is
different and one of these techniques matches (the label is the part of the
registrable domain before the public suffix, "paypal" in "paypal.com"):

- homoglyph: the label has the same UTS #39 confusables skeleton;
- typo: Damerau-Levenshtein distance 1 (labels of 6 characters or fewer)
  or 2 from the watched label;
- tld_swap: the same label with a different public suffix;
- word_added: the watched label plus other words (paypal-login);
- subdomain_embed: the watched domain appears in the subdomain labels
  (paypal.com.account-check.net).

Typos are found with a deletion index (the SymSpell idea): every string
reachable from a watched label by deleting up to two characters is stored,
and a candidate label matches if one of its own deletion strings is in the
index. That finds every label within the edit distance without comparing
against every watched label; candidates are then confirmed with the real
distance.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable

from rapidfuzz.distance import DamerauLevenshtein

from .names import registrable_domain, skeleton, to_unicode

HOMOGLYPH = "homoglyph"
TYPO = "typo"
TLD_SWAP = "tld_swap"
WORD_ADDED = "word_added"
SUBDOMAIN_EMBED = "subdomain_embed"


@dataclass(frozen=True)
class LookalikeHit:
    """One lookalike match: `name` looks like the watched `target`."""

    target: str        # watched registrable domain
    name: str          # the name from the certificate
    technique: str
    detail: str = ""


# Every string made by deleting up to `depth` characters from `s`,
# including `s` itself.
def _deletes(s: str, depth: int) -> set[str]:
    out = {s}
    frontier = {s}
    for _ in range(depth):
        frontier = {w[:i] + w[i + 1:] for w in frontier for i in range(len(w))}
        out |= frontier
    return out


# How many registrable domains LookalikeIndex remembers results for.
_CACHE_SIZE = 200_000


# The typo distance limit for a watched label: 1 for labels of 6
# characters or fewer, else 2.
def max_typo_distance(label: str, short_len: int = 6) -> int:
    return 1 if len(label) <= short_len else 2


# Split a registrable domain into (label, public suffix).
def _split(rd: str) -> tuple[str, str]:
    label, _, suffix = rd.partition(".")
    return label, suffix


class LookalikeIndex:
    """Index of watched domains for finding lookalikes of a name."""

    # Set the technique parameters: labels this short use typo distance 1;
    # word_added uses substring matching for labels at least min_word_len
    # long and whole hyphen-separated words for shorter ones.
    def __init__(self, short_len: int = 6, min_word_len: int = 4):
        self.short_len = short_len
        self.min_word_len = min_word_len
        self.build(())

    # (Re)build the index from watched domains. Each domain is reduced to
    # its registrable domain, so watching "mail.paypal.com" looks for
    # lookalikes of "paypal.com". Names under an `exclude` registrable
    # domain (or a target) are never reported.
    def build(self, domains: Iterable[str], exclude: Iterable[str] = ()) -> None:
        self.targets: dict[str, str] = {}                      # registrable domain -> label (Unicode)
        self._exclude: set[str] = set(exclude)
        self._by_label: dict[str, set[str]] = defaultdict(set)
        self._by_skeleton: dict[str, set[str]] = defaultdict(set)
        self._deletes: dict[str, set[str]] = defaultdict(set)  # deletion string -> labels
        self._lengths: set[int] = set()
        self._cache: dict[str, list[tuple[str, str, str]]] = {}
        for domain in domains:
            rd = registrable_domain(domain) or domain
            if rd in self.targets:
                continue
            label = to_unicode(_split(rd)[0])
            self.targets[rd] = label
            self._by_label[label].add(rd)
            self._by_skeleton[skeleton(label)].add(rd)
            for d in _deletes(label, max_typo_distance(label, self.short_len)):
                self._deletes[d].add(label)
            self._lengths.add(len(label))
        self._exclude |= set(self.targets)

    # Find the watched domains that `name` looks like. Names under a watched
    # registrable domain are not lookalikes (they are exact or subdomain
    # matches) and return nothing. One hit per (target, technique).
    def query(self, name: str) -> list[LookalikeHit]:
        base = name[2:] if name.startswith("*.") else name
        rd = registrable_domain(base)
        if not rd or rd in self._exclude or not self.targets:
            return []
        hits: dict[tuple[str, str], LookalikeHit] = {}
        for target, technique, detail in self._label_hits(rd):
            hits.setdefault((target, technique), LookalikeHit(target, name, technique, detail))

        if base != rd:
            sub = base[: -len(rd) - 1].split(".")
            for i in range(len(sub)):
                for j in range(i + 2, len(sub) + 1):
                    embedded = ".".join(sub[i:j])
                    if embedded in self.targets:
                        hits.setdefault((embedded, SUBDOMAIN_EMBED),
                                        LookalikeHit(embedded, name, SUBDOMAIN_EMBED, ""))

        return list(hits.values())

    # The hits that depend only on the registrable domain's label (TLD swap,
    # homoglyph, typo, word added), as (target, technique, detail). Cached:
    # a certificate's names usually share one registrable domain, and the
    # same certificate shows up in several logs. The cache is emptied when
    # the index is rebuilt, or when it reaches _CACHE_SIZE entries.
    def _label_hits(self, rd: str) -> list[tuple[str, str, str]]:
        cached = self._cache.get(rd)
        if cached is not None:
            return cached
        label = to_unicode(_split(rd)[0])
        hits: dict[tuple[str, str], str] = {}

        def add(target: str, technique: str, detail: str = "") -> None:
            hits.setdefault((target, technique), detail)

        for target in self._by_label.get(label, ()):
            add(target, TLD_SWAP)

        for target in self._by_skeleton.get(skeleton(label), ()):
            if self.targets[target] != label:
                add(target, HOMOGLYPH)

        if any(abs(len(label) - n) <= 2 for n in self._lengths):
            candidates: set[str] = set()
            for d in _deletes(label, 2):
                candidates |= self._deletes.get(d, set())
            for watched in candidates:
                limit = max_typo_distance(watched, self.short_len)
                dist = DamerauLevenshtein.distance(label, watched, score_cutoff=limit)
                if 0 < dist <= limit:
                    for target in self._by_label[watched]:
                        add(target, TYPO, f"distance={dist}")

        words = label.split("-")
        for watched, targets in self._by_label.items():
            if watched == label:
                continue
            if len(watched) >= self.min_word_len:
                found = watched in label
            else:
                found = watched in words
            if found:
                for target in targets:
                    add(target, WORD_ADDED)

        out = [(target, technique, detail) for (target, technique), detail in hits.items()]
        if len(self._cache) >= _CACHE_SIZE:
            self._cache.clear()
        self._cache[rd] = out
        return out
