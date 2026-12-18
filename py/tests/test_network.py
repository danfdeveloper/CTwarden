"""Live tests against real CT logs. Run with CTWARDEN_NETWORK=1 pytest tests/test_network.py"""

import os
import time

import pytest

from ctwarden import merkle
from ctwarden.log_reader import Rfc6962Reader, make_reader
from ctwarden.loglist import LogList
from ctwarden.merkle import CompactRange
from ctwarden.monitor import EntryProcessor
from ctwarden.watch import Watchlist

pytestmark = [pytest.mark.network,
              pytest.mark.skipif(not os.environ.get("CTWARDEN_NETWORK"), reason="set CTWARDEN_NETWORK=1")]

LOGS = ["Cloudflare Nimbus2026", "Sectigo 'Elephant2026h2'", "Let's Encrypt Sycamore2026h2",
        "Google ParcelYard2026h2", "Geomys Tuscolo2026h2"]
BACK = 2000


@pytest.fixture(scope="module")
def log_list():
    ll = LogList()
    ll.fetch()
    ll.parse()
    return {l.description.replace("'", ""): l for l in ll.logs()}


# Start BACK entries before the current tree head: RFC 6962 logs give an
# inclusion proof for any earlier tree size; static logs grow every second,
# so for them wait for the next checkpoint. Then read up to the signed size
# and check the root.
@pytest.mark.parametrize("name", LOGS)
def test_follow_real_log(log_list, name):
    log = log_list.get(name.replace("'", ""))
    if log is None:
        pytest.skip(f"{name} not in the current list")
    reader = make_reader(log, contact=os.environ.get("CTWARDEN_CONTACT"))
    th = reader.latest_tree_head()
    if isinstance(reader, Rfc6962Reader):
        start = th.tree_size - BACK
        leaf, _, path = reader.get_entry_and_proof(start - 1, start)
        cr = CompactRange.from_inclusion_proof(start, merkle.leaf_hash(leaf), path)
        target = th
    else:
        cr = reader.compact_range(th)
        deadline, target = time.time() + 60, th
        while target.tree_size == th.tree_size and time.time() < deadline:
            time.sleep(3)
            target = reader.latest_tree_head()
        if target.tree_size == th.tree_size:
            pytest.skip("log did not grow")
    t0 = time.time()
    proc = EntryProcessor(Watchlist())
    for batch in reader.read(cr.size, target.tree_size):
        for e in batch:
            cr.append(e.leaf_hash)
        proc.process(log, batch)
    counts = proc.counts
    print(f"\n{name}: {counts['entries']} entries in {time.time() - t0:.1f}s; {dict(counts)}")
    assert counts["certs"] >= 0.99 * counts["entries"]
    assert cr.root() == target.root_hash
    reader.close()
