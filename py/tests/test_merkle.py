import base64
import json
from pathlib import Path

import pytest

from ctwarden import merkle
from ctwarden.loglist import LogList
from ctwarden.merkle import CompactRange, SignatureError

from helpers import audit_path

DATA = Path(__file__).parent / "data"


def leaves(n):
    return [merkle.leaf_hash(i.to_bytes(4, "big")) for i in range(n)]


def test_hash_prefixes():
    assert merkle.leaf_hash(b"") == bytes.fromhex("6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d")
    assert merkle.node_hash(b"a", b"b") == __import__("hashlib").sha256(b"\x01ab").digest()


def test_compact_range_matches_merkle_root_for_every_size():
    hs = leaves(70)
    cr = CompactRange()
    assert cr.root() == merkle.EMPTY_ROOT
    for n, h in enumerate(hs, start=1):
        cr.append(h)
        assert cr.size == n
        assert len(cr.hashes) == bin(n).count("1")
        assert cr.root() == merkle.merkle_root(hs[:n])


@pytest.mark.parametrize("n", list(range(1, 40)) + [255, 256, 257, 1000])
def test_compact_range_from_inclusion_proof(n):
    hs = leaves(n)
    cr = CompactRange.from_inclusion_proof(n, hs[-1], audit_path(n - 1, hs))
    assert cr.root() == merkle.merkle_root(hs)
    # and it keeps working after more appends
    more = leaves(n + 5)
    for h in more[n:]:
        cr.append(h)
    assert cr.root() == merkle.merkle_root(more)


def test_compact_range_round_trip_and_validation():
    cr = CompactRange()
    for h in leaves(11):
        cr.append(h)
    assert CompactRange.from_dict(cr.to_dict()) == cr
    with pytest.raises(ValueError):
        CompactRange(3, [b"x" * 32])


def _nimbus():
    logs = {l.description: l for l in LogList().parse((DATA / "log_list.json").read_bytes())}
    return logs["Cloudflare Nimbus2026"]


def test_real_sth_signature_and_proof():
    log = _nimbus()
    sth = json.loads((DATA / "nimbus2026_sth.json").read_text())
    root = base64.b64decode(sth["sha256_root_hash"])
    sig = base64.b64decode(sth["tree_head_signature"])
    merkle.verify_tree_head_signature(log.key, sth["timestamp"], sth["tree_size"], root, sig)
    with pytest.raises(SignatureError):
        merkle.verify_tree_head_signature(log.key, sth["timestamp"], sth["tree_size"] + 1, root, sig)

    eap = json.loads((DATA / "nimbus2026_entry_and_proof.json").read_text())
    cr = CompactRange.from_inclusion_proof(
        sth["tree_size"], merkle.leaf_hash(base64.b64decode(eap["leaf_input"])),
        [base64.b64decode(h) for h in eap["audit_path"]])
    assert cr.root() == root
