"""Merkle tree hashes, the compact range, and tree head signatures (RFC 6962)."""

from __future__ import annotations

import hashlib
import struct
from typing import Iterable, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key

# Root hash of an empty tree: SHA-256 of nothing (RFC 6962 section 2.1).
EMPTY_ROOT = hashlib.sha256(b"").digest()

# TLS enum values used in a DigitallySigned struct (RFC 5246 section 7.4.1.4.1).
HASH_SHA256 = 4
SIG_RSA = 1
SIG_ECDSA = 3


class SignatureError(Exception):
    """A tree head or checkpoint signature did not verify."""


# Hash of one leaf: SHA-256(0x00 || leaf). For CT the leaf is the
# serialized MerkleTreeLeaf (RFC 6962 section 2.1).
def leaf_hash(leaf: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + leaf).digest()


# Hash of an interior node: SHA-256(0x01 || left || right).
def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


# The Merkle Tree Hash of a list of leaf hashes, computed directly from the
# RFC 6962 definition (split at the largest power of two below n). Used for
# hash tiles and in tests; CompactRange is the streaming version.
def merkle_root(leaf_hashes: Sequence[bytes]) -> bytes:
    n = len(leaf_hashes)
    if n == 0:
        return EMPTY_ROOT
    if n == 1:
        return leaf_hashes[0]
    k = 1 << ((n - 1).bit_length() - 1)
    return node_hash(merkle_root(leaf_hashes[:k]), merkle_root(leaf_hashes[k:]))


class CompactRange:
    """The roots of the perfect subtrees that make up the tree [0, size).

    A tree of size n is a row of perfect subtrees, one per set bit of n,
    largest (leftmost) first. Keeping just those roots (at most 64 hashes)
    is enough to append new leaves and to compute the root of the whole
    tree, so a monitor can check every entry it downloads against a signed
    root without storing the tree.
    """

    # Start a compact range for [0, size) from its subtree roots (an empty
    # range by default). The number of hashes must equal the set bits of size.
    def __init__(self, size: int = 0, hashes: Iterable[bytes] = ()):
        self.size = size
        self.hashes = list(hashes)
        if len(self.hashes) != bin(size).count("1"):
            raise ValueError(f"compact range of size {size} needs {bin(size).count('1')} hashes, got {len(self.hashes)}")

    # Build the compact range for [0, tree_size) from the inclusion proof of
    # the tree's last leaf. The proof of leaf n-1 lists the roots of the
    # subtrees of [0, n-1) from smallest to largest, which is that compact
    # range reversed; appending leaf n-1 then gives [0, n).
    @classmethod
    def from_inclusion_proof(cls, tree_size: int, last_leaf_hash: bytes, audit_path: Sequence[bytes]) -> CompactRange:
        if tree_size < 1:
            raise ValueError("tree must have at least one leaf")
        cr = cls(tree_size - 1, reversed(audit_path))
        cr.append(last_leaf_hash)
        return cr

    # Add one leaf hash at index `size`. Like binary addition: while the
    # lowest subtree has the same size as the carry, merge the two.
    def append(self, leaf: bytes) -> None:
        h = leaf
        size = self.size
        while size & 1:
            h = node_hash(self.hashes.pop(), h)
            size >>= 1
        self.hashes.append(h)
        self.size += 1

    # The Merkle Tree Hash of [0, size): fold the subtree roots from the
    # right (smallest) to the left (largest).
    def root(self) -> bytes:
        if not self.hashes:
            return EMPTY_ROOT
        h = self.hashes[-1]
        for left in reversed(self.hashes[:-1]):
            h = node_hash(left, h)
        return h

    # A copy that can be changed without changing this one.
    def copy(self) -> CompactRange:
        return CompactRange(self.size, self.hashes)

    # A JSON-friendly form for saving state: size plus hex hashes.
    def to_dict(self) -> dict:
        return {"size": self.size, "hashes": [h.hex() for h in self.hashes]}

    # Rebuild a compact range saved with to_dict().
    @classmethod
    def from_dict(cls, data: dict) -> CompactRange:
        return cls(data["size"], (bytes.fromhex(h) for h in data["hashes"]))

    def __eq__(self, other: object) -> bool:
        return isinstance(other, CompactRange) and self.size == other.size and self.hashes == other.hashes

    def __repr__(self) -> str:
        return f"CompactRange(size={self.size}, hashes={len(self.hashes)})"


# The bytes a log signs for a tree head: the TreeHeadSignature struct of
# RFC 6962 section 3.5 (version v1, signature_type tree_hash, timestamp,
# tree_size, root hash).
def tree_head_signed_data(timestamp: int, tree_size: int, root_hash: bytes) -> bytes:
    return struct.pack(">BBQQ", 0, 1, timestamp, tree_size) + root_hash


# Split a TLS DigitallySigned struct into (hash algorithm, signature
# algorithm, signature bytes).
def parse_digitally_signed(data: bytes) -> tuple[int, int, bytes]:
    if len(data) < 4:
        raise SignatureError("digitally-signed struct too short")
    hash_alg, sig_alg, length = struct.unpack(">BBH", data[:4])
    sig = data[4:]
    if len(sig) != length:
        raise SignatureError("digitally-signed length does not match")
    return hash_alg, sig_alg, sig


# Check a log's signature over a tree head (an RFC 6962 STH, or the
# RFC6962NoteSignature in a static-ct-api checkpoint, which signs the same
# struct). public_key_der is the log's SubjectPublicKeyInfo from the log
# list; signature is the DigitallySigned struct. Raises SignatureError if
# the signature is wrong or uses an algorithm the key does not match.
def verify_tree_head_signature(public_key_der: bytes, timestamp: int, tree_size: int,
                               root_hash: bytes, signature: bytes) -> None:
    hash_alg, sig_alg, sig = parse_digitally_signed(signature)
    if hash_alg != HASH_SHA256:
        raise SignatureError(f"unsupported hash algorithm {hash_alg}")
    data = tree_head_signed_data(timestamp, tree_size, root_hash)
    key = load_der_public_key(public_key_der)
    try:
        if sig_alg == SIG_ECDSA and isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(sig, data, ec.ECDSA(hashes.SHA256()))
        elif sig_alg == SIG_RSA and isinstance(key, rsa.RSAPublicKey):
            key.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
        else:
            raise SignatureError(f"signature algorithm {sig_alg} does not match key type {type(key).__name__}")
    except InvalidSignature:
        raise SignatureError("tree head signature does not verify") from None
