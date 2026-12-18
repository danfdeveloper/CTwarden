"""ctwarden: a Certificate Transparency log monitor.

The modules follow the design document: loglist, log_reader, merkle, x509,
names, watch, lookalike, dns, caa, dname and monitor, plus net (HTTP
clients, IPv4/IPv6) and sharded (the monitor spread over processes). The
main classes are re-exported here for convenience.
"""

from .caa import CaaChecker, CaaIdentifierDb
from .dname import DnameChecker
from .dns import DnsResolver, FakeResolver
from .log_reader import LogReader, Rfc6962Reader, StaticCtReader, make_reader
from .loglist import LogInfo, LogList
from .lookalike import LookalikeIndex
from .merkle import CompactRange
from .monitor import EntryProcessor, Monitor, Result, ResultSink, StateStore
from .sharded import ShardConfig, ShardedMonitor
from .watch import LabelTrie, Watchlist
from .x509 import CertInfo

__version__ = "0.1.0"

__all__ = [
    "CaaChecker", "CaaIdentifierDb", "CertInfo", "CompactRange", "DnameChecker", "DnsResolver",
    "EntryProcessor", "FakeResolver", "LabelTrie", "LogInfo", "LogList", "LogReader", "LookalikeIndex",
    "Monitor", "Result", "ResultSink", "Rfc6962Reader", "ShardConfig", "ShardedMonitor", "StateStore",
    "StaticCtReader", "Watchlist", "make_reader",
]
