"""ShardedMonitor with real child processes, reading fake logs over local HTTP."""

import dataclasses
import http.server
import json
import multiprocessing
import os
import threading
import time

import httpx

from ctwarden.loglist import RFC6962, STATIC
from ctwarden.monitor import ListSink
from ctwarden.sharded import ShardConfig, ShardedMonitor
from ctwarden.watch import Watchlist

from helpers import NOW, Entry, FakeLog, dummy_entry, make_ca, make_cert

TS = int(NOW.timestamp() * 1000)


# Serve a FakeLog over HTTP on 127.0.0.1 (child processes cannot share the
# in-memory MockTransport the other tests use).
def serve(fake: FakeLog) -> http.server.ThreadingHTTPServer:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            resp = fake.handle(httpx.Request("GET", "http://127.0.0.1" + self.path))
            body = resp.content
            self.send_response(resp.status_code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


# Wait until cond() is true; False after `timeout` seconds.
def wait_for(cond, timeout: float = 60.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cond():
            return True
        time.sleep(0.1)
    return False


def test_sharded_monitor(tmp_path):
    ca = make_ca()
    fakes = [FakeLog([dummy_entry(i) for i in range(3)], kind) for kind in (RFC6962, STATIC, RFC6962)]
    servers = [serve(f) for f in fakes]
    watchlist = Watchlist()
    watchlist.add("example.com", watch_id=1)
    sink = ListSink()
    mon = ShardedMonitor(watchlist, sink, processes=2,
                         config=ShardConfig(state_dir=str(tmp_path), poll_interval=0.2))
    for f, s in zip(fakes, servers, strict=True):
        mon.add_log(dataclasses.replace(f.info, url=f"http://127.0.0.1:{s.server_port}/log/"))
    mon.start()
    try:
        # Both children run and have started at their logs' tree heads.
        assert wait_for(lambda: len(mon.stats()["logs"]) == 3
                        and all(s["next_index"] == 3 for s in mon.stats()["logs"].values()))
        assert len({c.process.pid for c in mon._children}) == 2

        # A watch added now reaches the children.
        watchlist.add("example.org", watch_id=2)
        time.sleep(1.0)
        names = ["www.example.com", "a.example.org", "unrelated.net"]
        for i, f in enumerate(fakes):
            f.grow([Entry(make_cert([names[i]], ca, serial=10 + i), TS, index=3)])
        assert wait_for(lambda: len(sink.results) == 2)
        assert sorted(r.cert.dns_names[0] for r in sink.results) == ["a.example.org", "www.example.com"]
        assert wait_for(lambda: mon.stats()["totals"].get("entries") == 3)

        # A child that dies is restarted and resumes from its saved state.
        mon._children[0].process.kill()
        for i, f in enumerate(fakes):
            f.grow([Entry(make_cert([f"n{i}.example.com"], ca, serial=20 + i), TS, index=4)])
        assert wait_for(lambda: len(sink.results) == 5, timeout=90)
        assert sorted(r.cert.dns_names[0] for r in sink.results[2:]) == [
            "n0.example.com", "n1.example.com", "n2.example.com"]
    finally:
        processes = [c.process for c in mon._children]
        mon.stop()
        for s in servers:
            s.shutdown()
    assert not any(p.is_alive() for p in processes)


class DeferredSink(ListSink):
    """Like a background writer: results count as stored only when store() runs."""

    def __init__(self):
        super().__init__()
        self.pending = []

    def after_stored(self, callback, key=None):
        with self._lock:
            self.pending.append(callback)

    def store(self):
        with self._lock:
            pending, self.pending = self.pending, []
        for callback in pending:
            callback()


# The saved size of every log in a state directory, by file name.
def saved_sizes(state_dir) -> dict:
    return {f.name: json.loads(f.read_text())["compact_range"]["size"] for f in state_dir.glob("*.json")}


def test_parent_saves_positions_after_results_stored(tmp_path):
    ca = make_ca()
    fake = FakeLog([dummy_entry(i) for i in range(3)], RFC6962)
    server = serve(fake)
    watchlist = Watchlist()
    watchlist.add("example.com", watch_id=1)
    sink = DeferredSink()
    mon = ShardedMonitor(watchlist, sink, processes=1, config=ShardConfig(state_dir=str(tmp_path), poll_interval=0.2))
    mon.add_log(dataclasses.replace(fake.info, url=f"http://127.0.0.1:{server.server_port}/log/"))
    mon.start()
    try:
        assert wait_for(lambda: sink.pending)                 # the child's starting position arrived...
        assert saved_sizes(tmp_path) == {}                    # ...and waits for the sink
        sink.store()
        assert list(saved_sizes(tmp_path).values()) == [3]

        fake.grow([Entry(make_cert(["www.example.com"], ca, serial=10), TS, index=3)])
        assert wait_for(lambda: len(sink.results) == 1 and sink.pending)
        time.sleep(0.5)
        assert list(saved_sizes(tmp_path).values()) == [3]   # not stored yet: not saved
        sink.store()
        assert list(saved_sizes(tmp_path).values()) == [4]
    finally:
        mon.stop()
        server.shutdown()


# Run a ShardedMonitor in this (child) process and report its children's PIDs.
def _run_monitor(infos, state_dir, pids):
    mon = ShardedMonitor(Watchlist(), ListSink(), processes=2, config=ShardConfig(state_dir=state_dir,
                                                                                    poll_interval=0.2))
    for info in infos:
        mon.add_log(info)
    mon.start()
    pids.put([c.process.pid for c in mon._children])
    time.sleep(300)


# Whether a process is still running. One that has exited but not been
# reaped (a zombie) counts as gone: orphans stay zombies until init reaps
# them, and in a container whose first process isn't an init, nothing does.
def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except FileNotFoundError:
        return False
    except OSError:                                        # no /proc: trust kill
        return True


def test_children_exit_when_parent_is_killed(tmp_path):
    fakes = [FakeLog([dummy_entry(i) for i in range(3)], RFC6962) for _ in range(2)]
    servers = [serve(f) for f in fakes]
    infos = [dataclasses.replace(f.info, url=f"http://127.0.0.1:{s.server_port}/log/")
             for f, s in zip(fakes, servers, strict=True)]
    ctx = multiprocessing.get_context("spawn")
    pids = ctx.Queue()
    parent = ctx.Process(target=_run_monitor, args=(infos, str(tmp_path), pids))
    parent.start()
    try:
        children = pids.get(timeout=60)
        assert len(children) == 2 and all(_alive(pid) for pid in children)
        parent.kill()                                      # no clean shutdown
        parent.join()
        assert wait_for(lambda: not any(_alive(pid) for pid in children), timeout=30)
    finally:
        if parent.is_alive():
            parent.kill()
        for s in servers:
            s.shutdown()
