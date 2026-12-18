"""Recorded log entries, replayed through the matching and checks.

The library agreement test (design section 4) runs the Python and C++
libraries on the same recorded entries and compares what they report.
A recording keeps the bytes exactly as the logs served them, so both
libraries also decode them independently.

File format (all integers big-endian):

    "CTWREC1\\n"
    record*:  u8 kind | 32-byte log ID | u64 first index | u32 count | payload
      kind 1, RFC 6962 entries: count x (u32 length, leaf_input, u32 length, extra_data)
      kind 2, static-ct-api data tile: u32 length, tile bytes; count = entries to use
"""

from __future__ import annotations

import base64
import json
import random
import struct
import time
from collections import Counter
from datetime import timedelta
from typing import BinaryIO, Iterable, Iterator

from .caa import CaaChecker, CaaIdentifierDb
from .dname import DnameChecker
from .dns import FakeResolver
from .log_reader import TILE_WIDTH, LogReader, Rfc6962Reader, StaticCtReader
from .loglist import LogInfo
from .monitor import EntryProcessor, Result
from .watch import Watchlist
from .x509 import DecodeError, LogEntry, decode_entry, decode_tile

MAGIC = b"CTWREC1\n"
KIND_ENTRIES = 1
KIND_TILE = 2
_HEADER = struct.Struct(">B32sQI")


class RecordingWriter:
    """Writes a recording file."""

    # Open `path` for writing and write the magic line.
    def __init__(self, path: str):
        self._f: BinaryIO = open(path, "wb")
        self._f.write(MAGIC)
        self.entries = 0

    # Write RFC 6962 (leaf_input, extra_data) pairs starting at `first`.
    def write_entries(self, log_id: bytes, first: int, pairs: list[tuple[bytes, bytes]]) -> None:
        self._f.write(_HEADER.pack(KIND_ENTRIES, log_id, first, len(pairs)))
        for leaf, extra in pairs:
            self._f.write(struct.pack(">I", len(leaf)) + leaf + struct.pack(">I", len(extra)) + extra)
        self.entries += len(pairs)

    # Write one static-ct-api data tile whose first entry is `first`; only
    # its first `count` entries count.
    def write_tile(self, log_id: bytes, first: int, count: int, data: bytes) -> None:
        self._f.write(_HEADER.pack(KIND_TILE, log_id, first, count) + struct.pack(">I", len(data)) + data)
        self.entries += count

    # Close the file.
    def close(self) -> None:
        self._f.close()

    def __enter__(self) -> RecordingWriter:
        return self

    def __exit__(self, *exc) -> None:
        self.close()


# Read exactly n bytes, or raise ValueError at a truncated file.
def _read(f: BinaryIO, n: int) -> bytes:
    data = f.read(n)
    if len(data) != n:
        raise ValueError("truncated recording")
    return data


# Read a recording: yields (log ID, entries) per record, decoded the same
# way the readers decode them (an entry that cannot be decoded is kept with
# .error set).
def read_recording(path: str) -> Iterator[tuple[bytes, list[LogEntry]]]:
    with open(path, "rb") as f:
        if f.read(len(MAGIC)) != MAGIC:
            raise ValueError(f"{path} is not a ctwarden recording")
        while True:
            header = f.read(_HEADER.size)
            if not header:
                return
            if len(header) != _HEADER.size:
                raise ValueError("truncated recording")
            kind, log_id, first, count = _HEADER.unpack(header)
            if kind == KIND_ENTRIES:
                entries = []
                for i in range(count):
                    leaf = _read(f, struct.unpack(">I", _read(f, 4))[0])
                    extra = _read(f, struct.unpack(">I", _read(f, 4))[0])
                    try:
                        entries.append(decode_entry(leaf, extra, first + i))
                    except DecodeError as exc:
                        entries.append(LogEntry(first + i, 0, -1, leaf, b"", error=str(exc)))
                yield log_id, entries
            elif kind == KIND_TILE:
                data = _read(f, struct.unpack(">I", _read(f, 4))[0])
                try:
                    entries = decode_tile(data, first)[:count]
                except DecodeError:
                    entries = []
                yield log_id, entries
            else:
                raise ValueError(f"unknown record kind {kind}")


# The batches (first index, count) to record from a log: the last `count`
# entries below `end`, or with sample=True, `count` entries in whole
# 256-entry batches spread at random over [start, end).
def plan_batches(start: int, end: int, count: int, sample: bool = False, seed: int = 4402) -> list[tuple[int, int]]:
    if not sample:
        first = max(start, end - count)
        return [(i, min(TILE_WIDTH, end - i)) for i in range(first - first % TILE_WIDTH, end, TILE_WIDTH)
                if i + TILE_WIDTH > first]
    tiles = list(range(start // TILE_WIDTH, (end - 1) // TILE_WIDTH + 1))
    chosen = sorted(random.Random(seed).sample(tiles, min(len(tiles), -(-count // TILE_WIDTH))))
    return [(t * TILE_WIDTH, min(TILE_WIDTH, end - t * TILE_WIDTH)) for t in chosen]


# Record batches of entries from one log (see plan_batches) into `writer`,
# downloading up to reader.parallel batches at once. Batches are whole
# data tiles for static-ct-api logs, and get-entries chunks for RFC 6962
# logs. Returns the number of entries written.
def record_log(reader: LogReader, writer: RecordingWriter, batches: list[tuple[int, int]]) -> int:
    log = reader.log
    if isinstance(reader, StaticCtReader):
        def fetch(batch):
            first, count = batch
            return batch, reader.get_data_tile(first // TILE_WIDTH, count)
    elif isinstance(reader, Rfc6962Reader):
        def fetch(batch):
            first, count = batch
            pairs: list[tuple[bytes, bytes]] = []
            while len(pairs) < count:
                got = reader.get_entries(first + len(pairs), first + count - 1)
                if not got:
                    raise RuntimeError(f"{log.description}: get-entries returned nothing")
                pairs.extend(got[:count - len(pairs)])
            return batch, pairs
    else:
        raise TypeError(f"cannot record from {type(reader).__name__}")
    written = 0
    for (first, count), payload in reader._prefetch(fetch, batches, reader.parallel):
        if isinstance(payload, bytes):
            writer.write_tile(log.log_id, first, count, payload)
        else:
            writer.write_entries(log.log_id, first, payload)
        written += count
    return written


# A FakeResolver loaded from a zone file, so both libraries see the same DNS:
# {"records": {"name": {"CAA": [[flags, "tag", "value"], ...], "DNAME": ["target"],
#                       "CNAME": ["target"], "A": ["192.0.2.1"]}},
#  "nxdomain": ["name", ...], "ttl": 300}
def load_zone(path: str) -> FakeResolver:
    with open(path) as f:
        doc = json.load(f)
    resolver = FakeResolver()
    ttl = int(doc.get("ttl", 300))
    for name, types in doc.get("records", {}).items():
        for type_, records in types.items():
            if type_ == "CAA":
                records = [tuple(r) for r in records]
            resolver.set(name, type_, records, ttl)
    for name in doc.get("nxdomain", []):
        resolver.set_nxdomain(name)
    return resolver


# A Watchlist from a JSON list of watches ({"id", "domain", "subdomains",
# "lookalikes"}), as written by `python -m ctwarden_service.experiment export-watches`.
def load_watches(path: str) -> Watchlist:
    with open(path) as f:
        watches = json.load(f)
    wl = Watchlist()
    for w in watches:
        wl.add(w["domain"], w.get("subdomains", True), w.get("lookalikes", True), watch_id=w.get("id"))
    return wl


# One result as a plain dict with sorted lists, the form both libraries
# print (one JSON object per line) so their outputs can be compared.
def result_record(r: Result) -> dict:
    return {
        "log": base64.b64encode(r.log.log_id).decode(),
        "index": r.entry.index,
        "key": r.dedup_key.hex(),
        "names": list(r.cert.dns_names),
        "ca": r.cert.is_ca,
        "matches": sorted([m.domain, m.name, m.kind, m.technique or ""] for m in r.matches),
        "flags": sorted([f.kind, f.name or ""] for f in r.flags),
        "caa": sorted([c.name, c.status] for c in r.caa),
        "dname": sorted([d.name, d.owner, d.target, list(d.conditions)] for d in r.dname),
    }


# Replay a recording through an EntryProcessor: yields one record per
# result, then a summary ({"summary": {...}}) with the counts and the time
# spent decoding and processing. With a resolver (a zone file), CAA and
# DNAME checks run too; every check then uses one lookup made at replay
# time (no snapshots exist), so the result depends only on the zone.
def replay(path: str, watchlist: Watchlist, resolver=None, ccadb_csv: str | None = None) -> Iterator[dict]:
    caa = dname = None
    if resolver is not None:
        ids = CaaIdentifierDb()
        if ccadb_csv:
            ids.load_ccadb_csv(ccadb_csv)
        caa = CaaChecker(resolver, ids, live_grace=timedelta(days=365 * 100))
        caa.climb_cache_seconds = 0
        dname = DnameChecker(resolver, caa)
    proc = EntryProcessor(watchlist, caa, dname, check_threads=1)
    seconds = 0.0
    results = 0
    t = time.perf_counter()
    for log_id, entries in read_recording(path):
        info = LogInfo("", "", log_id, b"", "", "", "", None, 0)
        batch = proc.process(info, entries)
        seconds += time.perf_counter() - t
        for r in batch:
            results += 1
            yield result_record(r)
        t = time.perf_counter()
    yield {"summary": {"seconds": round(seconds, 3), "results": results, **dict(proc.counts),
                       "entries_per_second": round(proc.counts["entries"] / seconds, 1) if seconds else None}}


# Compare two replay outputs (JSON lines). Returns (summary counts, list of
# differences as (log, index, what, a, b)).
def compare(path_a: str, path_b: str) -> tuple[dict, list[tuple]]:
    def load(path):
        out, summary = {}, {}
        with open(path) as f:
            for line in f:
                rec = json.loads(line)
                if "summary" in rec:
                    summary = rec["summary"]
                else:
                    out[(rec["log"], rec["index"])] = rec
        return out, summary

    a, sa = load(path_a)
    b, sb = load(path_b)
    diffs = []
    for key in sorted(set(a) | set(b)):
        ra, rb = a.get(key), b.get(key)
        if ra is None or rb is None:
            diffs.append((*key, "only in " + ("b" if ra is None else "a"), ra, rb))
            continue
        for field_ in ("key", "names", "ca", "matches", "flags", "caa", "dname"):
            if ra.get(field_) != rb.get(field_):
                diffs.append((*key, field_, ra.get(field_), rb.get(field_)))
    counts = Counter(d[2] for d in diffs)
    summary = {"results_a": len(a), "results_b": len(b), "differences": len(diffs), "by_field": dict(counts),
               "entries_a": sa.get("entries"), "entries_b": sb.get("entries"),
               "entries_per_second_a": sa.get("entries_per_second"),
               "entries_per_second_b": sb.get("entries_per_second")}
    return summary, diffs


# dnstwist's permutations of a domain, as (fuzzer, domain) pairs: through
# its Python API if installed, else from `dnstwist --format json DOMAIN`
# output files given in `json_files` ({domain: path}).
def dnstwist_variants(domain: str, json_files: dict[str, str] | None = None) -> list[tuple[str, str]]:
    if json_files and domain in json_files:
        with open(json_files[domain]) as f:
            items = json.load(f)
    else:
        try:
            import dnstwist  # type: ignore[import-not-found]
        except ImportError as exc:
            raise SystemExit("dnstwist is not installed: pip install dnstwist "
                             "(or pass dnstwist --format json output files)") from exc
        fuzzer_cls = getattr(dnstwist, "Fuzzer", None) or dnstwist.DomainFuzz
        fuzz = fuzzer_cls(domain)
        fuzz.generate()
        items = list(fuzz.domains)
    out = []
    for item in items:
        fuzzer, name = item.get("fuzzer", ""), item.get("domain", item.get("domain-name", ""))
        if name and "original" not in fuzzer:
            out.append((fuzzer, name))
    return out


# Lookalike recall: generate dnstwist variants of each target domain and
# check which ones ctwarden's LookalikeIndex (built over all the targets,
# as in the run) reports as a lookalike of that target. Returns per
# dnstwist fuzzer: [variants, detected, {ctwarden technique: count}].
def lookalike_recall(targets: Iterable[str], variants: dict[str, list[tuple[str, str]]],
                     **index_options) -> dict[str, list]:
    from .lookalike import LookalikeIndex
    from .names import normalize_dns_name, registrable_domain
    targets = list(targets)
    index = LookalikeIndex(**index_options)
    index.build(targets)
    per: dict[str, list] = {}
    for target in targets:
        rd = registrable_domain(target) or target
        for fuzzer, name in variants.get(target, []):
            norm = normalize_dns_name(name)
            row = per.setdefault(fuzzer, [0, 0, Counter()])
            row[0] += 1
            if norm is None:
                continue
            hits = [h for h in index.query(norm) if h.target == rd]
            if hits:
                row[1] += 1
                for h in {h.technique for h in hits}:
                    row[2][h] += 1
    return per
