"""Reading tree heads and entries from RFC 6962 and Static CT API (tiled) logs."""

from __future__ import annotations

import base64
import hashlib
import json
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Callable, Iterator
from urllib.parse import urlsplit

import httpx

from . import merkle
from .loglist import RFC6962, STATIC, LogInfo
from .merkle import CompactRange
from .net import make_client
from .x509 import DecodeError, LogEntry, decode_entry, decode_tile

TILE_WIDTH = 256
HASH_SIZE = 32

# The least time between two requests to a host, from one process.
# Cloudflare blocks an IP for about a minute after 100 requests in 10
# seconds, so its logs are paced at 4 requests a second per process: a
# few processes together stay under the limit, and 256 entries a request
# is still about 1,000 entries a second, several times what its busiest
# log grows by.
HOST_INTERVALS = {"ct.cloudflare.com": 0.25}


class _HostPacer:
    """Spaces the requests to each host, across all readers in a process."""

    def __init__(self):
        self._lock = threading.Lock()
        self._next: dict[str, float] = {}

    # Reserve the next free slot for this host, then sleep until it.
    def wait(self, host: str, interval: float, sleep: Callable[[float], None]) -> None:
        with self._lock:
            now = time.monotonic()
            at = max(now, self._next.get(host, 0.0))
            self._next[host] = at + interval
        if at > now:
            sleep(at - now)

    # Hold back every request to this host for `seconds` (it answered 429).
    def hold(self, host: str, seconds: float) -> None:
        with self._lock:
            self._next[host] = max(self._next.get(host, 0.0), time.monotonic() + seconds)


_pacer = _HostPacer()


class LogError(Exception):
    """A log returned something wrong, or could not be reached."""


class NotFound(LogError):
    """The log answered 404."""


@dataclass(frozen=True)
class TreeHead:
    """A signed tree head (RFC 6962 STH, or a static-ct-api checkpoint)."""

    tree_size: int
    timestamp: int        # milliseconds since the epoch
    root_hash: bytes
    signature: bytes      # the DigitallySigned struct over TreeHeadSignature


class LogReader:
    """Common parts of reading one log: HTTP with retries, and verification."""

    batch_size = TILE_WIDTH

    # Set up a reader for one log. A shared httpx client can be passed;
    # otherwise the reader makes its own. force_ipv4 binds to an IPv4
    # address, for machines with broken IPv6. `parallel` requests or tiles
    # are downloaded at once when catching up. sleep is called between
    # retries (the monitor passes one that returns early on stop).
    def __init__(self, log: LogInfo, client: httpx.Client | None = None, *, contact: str | None = None,
                 timeout: float = 30.0, retries: int = 5, force_ipv4: bool = False, parallel: int = 4,
                 sleep: Callable[[float], None] = time.sleep):
        self.log = log
        self.parallel = parallel
        self.retries = retries
        self._sleep = sleep
        self._host = urlsplit(log.url).hostname or ""
        self._own_client = client is None
        if client is None:
            client = make_client(timeout, force_ipv4, contact)
        self.client = client
        self.tree_size: int | None = None   # size of the last verified tree head

    # Close the HTTP client if this reader made it.
    def close(self) -> None:
        if self._own_client:
            self.client.close()

    # GET a URL relative to the log's base URL and return the body. Retries
    # with exponential backoff on network errors, 429 and 5xx (honouring
    # Retry-After); raises NotFound on 404 and LogError otherwise.
    def _get(self, path: str, params: dict | None = None) -> bytes:
        url = self.log.url + path
        delay = 1.0
        last: Exception | None = None
        for attempt in range(self.retries + 1):
            _pacer.wait(self._host, HOST_INTERVALS.get(self._host, 0.0), self._sleep)
            try:
                resp = self.client.get(url, params=params)
            except httpx.TransportError as exc:
                last = LogError(f"{url}: {type(exc).__name__}: {exc}")
            else:
                if resp.status_code == 200:
                    return resp.content
                if resp.status_code == 404:
                    raise NotFound(f"{url}: 404")
                if resp.status_code not in (429, 500, 502, 503, 504):
                    raise LogError(f"{url}: HTTP {resp.status_code}")
                last = LogError(f"{url}: HTTP {resp.status_code}")
                retry_after = resp.headers.get("retry-after", "")
                if retry_after.isdigit():
                    delay = max(delay, float(retry_after))
                if resp.status_code == 429:                # the other readers of this host wait too
                    _pacer.hold(self._host, min(delay, 60.0))
            if attempt < self.retries:
                self._sleep(min(delay, 60.0))
                delay *= 2
        raise last or LogError(f"{url}: failed")

    # GET a URL and parse the body as JSON.
    def _get_json(self, path: str, params: dict | None = None) -> dict:
        body = self._get(path, params)
        try:
            return json.loads(body)
        except ValueError as exc:
            raise LogError(f"{self.log.url}{path}: bad JSON") from exc

    # Fetch the latest tree head, check its signature, and remember its size.
    def latest_tree_head(self) -> TreeHead:
        th = self._fetch_tree_head()
        self.verify(th)
        self.tree_size = th.tree_size
        return th

    # Check a tree head's signature with the log's public key. Raises
    # merkle.SignatureError if it does not verify.
    def verify(self, tree_head: TreeHead) -> None:
        merkle.verify_tree_head_signature(self.log.key, tree_head.timestamp, tree_head.tree_size,
                                          tree_head.root_hash, tree_head.signature)

    # Yield the entries [start, end) in order, in batches (one per request
    # or tile), so the caller can save its position after each batch.
    def read(self, start: int, end: int) -> Iterator[list[LogEntry]]:
        raise NotImplementedError

    # Call fetch(key) for each key, up to `parallel` at once, and yield the
    # results in key order. If the caller stops early, downloads still in
    # flight are not waited for.
    def _prefetch(self, fetch: Callable, keys, parallel: int) -> Iterator:
        keys = iter(keys)
        pool = ThreadPoolExecutor(max_workers=max(1, parallel))
        pending: deque = deque()
        try:
            for _ in range(max(1, parallel)):
                k = next(keys, None)
                if k is not None:
                    pending.append(pool.submit(fetch, k))
            while pending:
                result = pending.popleft().result()
                k = next(keys, None)
                if k is not None:
                    pending.append(pool.submit(fetch, k))
                yield result
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    # The compact range for [0, tree_head.tree_size), built from data the
    # log serves, and checked against the tree head's root. This is where a
    # monitor that starts at the current tree head begins.
    def compact_range(self, tree_head: TreeHead) -> CompactRange:
        if tree_head.tree_size == 0:
            cr = CompactRange()
        else:
            cr = self._compact_range(tree_head)
        if cr.root() != tree_head.root_hash:
            raise LogError(f"{self.log.description}: compact range does not match tree head root")
        return cr

    def _fetch_tree_head(self) -> TreeHead:
        raise NotImplementedError

    def _compact_range(self, tree_head: TreeHead) -> CompactRange:
        raise NotImplementedError


class Rfc6962Reader(LogReader):
    """Reads a log through the RFC 6962 JSON API (section 4)."""

    EMPTY_RETRIES = 3

    # GET ct/v1/get-sth: the latest signed tree head as JSON.
    def get_sth(self) -> dict:
        return self._get_json("ct/v1/get-sth")

    # GET ct/v1/get-entries for entries start..end (both inclusive, as in
    # the RFC). Returns (leaf_input, extra_data) pairs; the log may return
    # fewer than asked for.
    def get_entries(self, start: int, end: int) -> list[tuple[bytes, bytes]]:
        doc = self._get_json("ct/v1/get-entries", {"start": start, "end": end})
        try:
            return [(base64.b64decode(e["leaf_input"]), base64.b64decode(e["extra_data"]))
                    for e in doc["entries"]]
        except (KeyError, TypeError, ValueError) as exc:
            raise LogError(f"{self.log.description}: bad get-entries response") from exc

    # GET ct/v1/get-entry-and-proof: one entry and its inclusion proof
    # (audit path) in the tree of the given size.
    def get_entry_and_proof(self, index: int, tree_size: int) -> tuple[bytes, bytes, list[bytes]]:
        doc = self._get_json("ct/v1/get-entry-and-proof", {"leaf_index": index, "tree_size": tree_size})
        try:
            return (base64.b64decode(doc["leaf_input"]), base64.b64decode(doc["extra_data"]),
                    [base64.b64decode(h) for h in doc["audit_path"]])
        except (KeyError, TypeError, ValueError) as exc:
            raise LogError(f"{self.log.description}: bad get-entry-and-proof response") from exc

    # Turn get-sth into a TreeHead.
    def _fetch_tree_head(self) -> TreeHead:
        doc = self.get_sth()
        try:
            return TreeHead(int(doc["tree_size"]), int(doc["timestamp"]),
                            base64.b64decode(doc["sha256_root_hash"]),
                            base64.b64decode(doc["tree_head_signature"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise LogError(f"{self.log.description}: bad get-sth response") from exc

    # Start the compact range from the inclusion proof of the last entry.
    def _compact_range(self, tree_head: TreeHead) -> CompactRange:
        n = tree_head.tree_size
        leaf_input, _extra, path = self.get_entry_and_proof(n - 1, n)
        return CompactRange.from_inclusion_proof(n, merkle.leaf_hash(leaf_input), path)

    # Read entries with get-entries in chunks of batch_size, fetching up to
    # `parallel` chunks at once. A log may return fewer entries than asked
    # for, so each chunk asks again for the rest. An entry that cannot be
    # decoded is still returned (with .error set) so its leaf hash keeps the
    # compact range correct.
    #
    # Chunks end on multiples of batch_size: some logs (Cloudflare's) answer
    # only up to the next multiple of 256, so a chunk that crossed one would
    # take two requests.
    def read(self, start: int, end: int) -> Iterator[list[LogEntry]]:
        if start >= end:
            return
        first = min(end, start - start % self.batch_size + self.batch_size)
        chunks = [(start, first)] + [(i, min(i + self.batch_size, end))
                                     for i in range(first, end, self.batch_size)]
        yield from self._prefetch(self._fetch_chunk, chunks, self.parallel)

    # Fetch and decode entries [lo, hi). Some logs (Sectigo's) briefly
    # answer with no entries just below a new tree head, so an empty answer
    # is retried EMPTY_RETRIES times, waiting 2, 4, 8... seconds, before
    # giving up.
    def _fetch_chunk(self, chunk: tuple[int, int]) -> list[LogEntry]:
        lo, hi = chunk
        batch: list[LogEntry] = []
        empty = 0
        while lo + len(batch) < hi:
            i = lo + len(batch)
            raw = self.get_entries(i, hi - 1)
            if not raw:
                empty += 1
                if empty > self.EMPTY_RETRIES:
                    raise LogError(f"{self.log.description}: get-entries returned nothing at {i}")
                self._sleep(2.0 ** empty)
                continue
            empty = 0
            for leaf_input, extra_data in raw[:hi - i]:
                index = lo + len(batch)
                try:
                    batch.append(decode_entry(leaf_input, extra_data, index))
                except DecodeError as exc:
                    batch.append(LogEntry(index, 0, -1, leaf_input, b"", error=str(exc)))
        return batch


# Encode a tile index as static-ct-api path elements: groups of three
# digits, all but the last prefixed with "x" (1234067 -> "x001/x234/067").
def tile_index_path(n: int) -> str:
    parts = []
    while True:
        parts.append(f"{n % 1000:03d}")
        n //= 1000
        if n == 0:
            break
    parts.reverse()
    return "/".join([f"x{p}" for p in parts[:-1]] + [parts[-1]])


# The path of a tile: "tile/<L>/<N>" or "tile/data/<N>", with ".p/<W>" for
# a partial tile of width W < 256.
def tile_path(level: int | str, n: int, width: int = TILE_WIDTH) -> str:
    path = f"tile/{level}/{tile_index_path(n)}"
    return path if width == TILE_WIDTH else f"{path}.p/{width}"


# Parse a checkpoint (c2sp.org/tlog-checkpoint) and pick out the log's own
# RFC6962NoteSignature: the signature line whose key name is the origin and
# whose key ID is SHA-256(origin || 0x0A || 0x05 || log ID)[:4]. Other lines
# (witness cosignatures, grease) are ignored, as the spec requires.
def parse_checkpoint(text: str, origin: str, log_id: bytes) -> TreeHead:
    body, sep, sigs = text.rpartition("\n\n")
    if not sep:
        raise LogError("checkpoint has no signature block")
    lines = body.split("\n")
    if len(lines) < 3:
        raise LogError("checkpoint note text too short")
    if lines[0] != origin:
        raise LogError(f"checkpoint origin {lines[0]!r} is not {origin!r}")
    try:
        tree_size = int(lines[1])
        root_hash = base64.b64decode(lines[2], validate=True)
    except ValueError as exc:
        raise LogError("bad checkpoint size or root hash") from exc
    key_id = hashlib.sha256(origin.encode() + b"\n\x05" + log_id).digest()[:4]
    for line in sigs.split("\n"):
        if not line.startswith("— "):
            continue
        name, _, sig_b64 = line[2:].rpartition(" ")
        if name != origin:
            continue
        try:
            raw = base64.b64decode(sig_b64, validate=True)
        except ValueError:
            continue
        if raw[:4] == key_id and len(raw) > 12:
            timestamp = int.from_bytes(raw[4:12], "big")
            return TreeHead(tree_size, timestamp, root_hash, raw[12:])
    raise LogError("checkpoint has no signature from the log's key")


class StaticCtReader(LogReader):
    """Reads a log through the static-ct-api: a checkpoint plus tiles."""

    # Set up the reader (see LogReader); the log must have a submission URL,
    # which gives the checkpoint origin.
    def __init__(self, log: LogInfo, client: httpx.Client | None = None, **kwargs):
        super().__init__(log, client, **kwargs)
        if not log.origin:
            raise LogError(f"{log.description}: static log without a submission URL")

    # GET <monitoring prefix>/checkpoint: the latest checkpoint as text.
    def get_checkpoint(self) -> str:
        return self._get("checkpoint").decode("utf-8")

    # GET a tile; if a partial tile is gone because the full tile now
    # exists (allowed by the spec), fetch the full tile and cut it down.
    def _get_tile(self, level: int | str, n: int, width: int) -> bytes:
        try:
            return self._get(tile_path(level, n, width))
        except NotFound:
            if width == TILE_WIDTH:
                raise
            return self._get(tile_path(level, n))

    # GET data tile n (entries n*256 .. n*256+width-1). The tile can't be
    # cut by bytes, so a full tile is returned whole; decode_tile() and
    # read() keep only the entries wanted.
    def get_data_tile(self, n: int, width: int = TILE_WIDTH) -> bytes:
        return self._get_tile("data", n, width)

    # GET hash tile n at level L, cut to `width` hashes.
    def get_hash_tile(self, level: int, n: int, width: int = TILE_WIDTH) -> bytes:
        return self._get_tile(level, n, width)[:width * HASH_SIZE]

    # Turn the checkpoint into a TreeHead (signature checked by the caller).
    def _fetch_tree_head(self) -> TreeHead:
        return parse_checkpoint(self.get_checkpoint(), self.log.origin, self.log.log_id)

    # Build the compact range for [0, n) from hash tiles. Each subtree in
    # the range is perfect, of height h, and starts at a multiple of 2**h,
    # so its root is the Merkle root of 2**(h % 8) consecutive hashes in
    # one tile at level h // 8.
    def _compact_range(self, tree_head: TreeHead) -> CompactRange:
        n = tree_head.tree_size
        tiles: dict[tuple[int, int], bytes] = {}
        roots = []
        start = 0
        for height in range(n.bit_length() - 1, -1, -1):
            if not (n >> height) & 1:
                continue
            level, rest = divmod(height, 8)
            first = start >> (8 * level)
            tile_n, offset = divmod(first, TILE_WIDTH)
            key = (level, tile_n)
            if key not in tiles:
                width = min(TILE_WIDTH, (n >> (8 * level)) - tile_n * TILE_WIDTH)
                tiles[key] = self.get_hash_tile(level, tile_n, width)
            data = tiles[key]
            count = 1 << rest
            hashes = [data[(offset + i) * HASH_SIZE:(offset + i + 1) * HASH_SIZE] for i in range(count)]
            if any(len(h) != HASH_SIZE for h in hashes):
                raise LogError(f"{self.log.description}: hash tile {level}/{tile_n} too short")
            roots.append(merkle.merkle_root(hashes))
            start += 1 << height
        return CompactRange(n, roots)

    # Fetch and decode the data tile holding entries from `first`.
    def _fetch_entries(self, tile_n: int, tree_size: int) -> list[LogEntry]:
        first = tile_n * TILE_WIDTH
        width = min(TILE_WIDTH, tree_size - first)
        try:
            entries = decode_tile(self.get_data_tile(tile_n, width), first)
        except DecodeError as exc:
            raise LogError(f"{self.log.description}: data tile {tile_n}: {exc}") from exc
        if len(entries) < width:
            raise LogError(f"{self.log.description}: data tile {tile_n} has {len(entries)} entries, need {width}")
        return entries[:width]

    # Read entries [start, end) one data tile at a time, downloading up to
    # `parallel` tiles ahead. Partial tiles are sized against the last
    # verified tree head (or `end` if none was fetched).
    def read(self, start: int, end: int) -> Iterator[list[LogEntry]]:
        if start >= end:
            return
        tree_size = max(self.tree_size or 0, end)
        tiles = range(start // TILE_WIDTH, (end - 1) // TILE_WIDTH + 1)
        for entries in self._prefetch(lambda t: self._fetch_entries(t, tree_size), tiles, self.parallel):
            yield [e for e in entries if start <= e.index < end]


# Make the right reader for a log from the log list.
def make_reader(log: LogInfo, client: httpx.Client | None = None, **kwargs) -> LogReader:
    if log.kind == RFC6962:
        return Rfc6962Reader(log, client, **kwargs)
    if log.kind == STATIC:
        return StaticCtReader(log, client, **kwargs)
    raise ValueError(f"unknown log kind {log.kind}")
