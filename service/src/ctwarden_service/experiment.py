"""Experiment tools (design section 4). Run: python -m ctwarden_service.experiment <command> --help

  watches             choose the 150 watched domains from the Tranco list and add them
  export-watches      write the watches as JSON, for `python -m ctwarden replay`
  runs                each start of the service: when, the downtime before it, and the code it ran
  performance         throughput, lag and detection delay over the run(s)
  prevalence          wildcard and CA shares, flags, CAA use among the correctness domains
  crtsh               compare the matches with crt.sh, in both directions
  lookalike-sample    a random sample of lookalike hits to label by hand
  lookalike-precision precision per technique from the labelled sample
  dname-changes       DNAME target changes seen, and certificates issued within 7 days after one
  log-ranges          the entries each log added during the run, for `python -m ctwarden record --ranges`

Commands that read results use CTWARDEN_DATABASE_URL (or --database).
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import random
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import httpx

from ctwarden.names import normalize_dns_name, registrable_domain
from ctwarden.net import make_client

TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
TRANCO_ID_URL = "https://tranco-list.eu/top-1m-id"
CORRECTNESS = "correctness"
LOOKALIKE = "lookalike"


# --- choosing the watches ----------------------------------------------------

# Load the Tranco list (ranked domains) from a CSV or ZIP file, or download
# the current one. Returns (list id or file name, domains in rank order).
def load_tranco(path: str | None = None, force_ipv4: bool = False) -> tuple[str, list[str]]:
    if path:
        data, list_id = Path(path).read_bytes(), Path(path).name
    else:
        with make_client(timeout=120, force_ipv4=force_ipv4) as client:
            data = client.get(TRANCO_URL).raise_for_status().content
            try:
                list_id = client.get(TRANCO_ID_URL).raise_for_status().text.strip()
            except httpx.HTTPError:
                list_id = "unknown"
    if data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            data = z.read(z.namelist()[0])
    domains = [row[1].strip().lower() for row in csv.reader(io.StringIO(data.decode())) if len(row) >= 2]
    return list_id, domains


# Choose the experiment's watches: the Tranco top 100 for the lookalike test
# (exact name only, lookalikes on), and for correctness and performance:
# uconn.edu, your own test domain and `n_random` domains drawn with a fixed
# seed from ranks 101 to 100,000 (whole names, lookalikes off). Domains
# sharing a registrable domain with an earlier pick are skipped.
def choose_watches(ranked: list[str], own_domain: str, seed: int = 4402, n_random: int = 48,
                   fixed: tuple[str, ...] = ("uconn.edu",)) -> dict[str, list[str]]:
    def norm(d: str) -> str | None:
        n = normalize_dns_name(d)
        return n if n and "." in n and not n.startswith("*.") else None

    top = [d for d in (norm(x) for x in ranked[:100]) if d]
    taken = {registrable_domain(d) or d for d in top}
    correctness = []
    for d in [norm(x) for x in fixed] + [norm(own_domain)]:
        if d and (registrable_domain(d) or d) not in taken:
            correctness.append(d)
            taken.add(registrable_domain(d) or d)
    pool = [d for d in (norm(x) for x in ranked[100:100_000]) if d]
    rng = random.Random(seed)
    rng.shuffle(pool)
    for d in pool:
        if len(correctness) >= len(fixed) + 1 + n_random:
            break
        rd = registrable_domain(d) or d
        if rd not in taken:
            correctness.append(d)
            taken.add(rd)
    return {CORRECTNESS: correctness, LOOKALIKE: top}


# Add the chosen watches through the running service's API (so the monitor
# picks them up at once). Domains already watched are skipped.
def post_watches(api: str, plan: dict[str, list[str]]) -> tuple[int, int]:
    added = skipped = 0
    with httpx.Client(base_url=api, timeout=30) as client:
        for group, domains in plan.items():
            for d in domains:
                body = {"domain": d, "group": group,
                        "subdomains": group == CORRECTNESS, "lookalikes": group == LOOKALIKE}
                r = client.post("/watches", json=body)
                if r.status_code == 201:
                    added += 1
                elif r.status_code == 409:
                    skipped += 1
                else:
                    raise SystemExit(f"POST /watches {d}: HTTP {r.status_code} {r.text}")
    return added, skipped


def cmd_watches(args) -> None:
    list_id, ranked = load_tranco(args.tranco, args.force_ipv4)
    plan = choose_watches(ranked, args.own_domain, args.seed, args.random)
    record = {"tranco_list": list_id, "seed": args.seed, "chosen_at": datetime.now(timezone.utc).isoformat(),
              **plan}
    Path(args.out).write_text(json.dumps(record, indent=1))
    print(f"Tranco list {list_id}: {len(plan[CORRECTNESS])} correctness + {len(plan[LOOKALIKE])} lookalike "
          f"domains, written to {args.out}")
    if args.dry_run:
        return
    added, skipped = post_watches(args.api, plan)
    print(f"added {added} watches ({skipped} already watched) through {args.api}")


# --- command line --------------------------------------------------------------

def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m ctwarden_service.experiment", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("watches", help="choose the 150 watches and add them to the running service")
    p.add_argument("--own-domain", required=True, help="your test domain")
    p.add_argument("--api", default="http://127.0.0.1:8402", help="the running service")
    p.add_argument("--tranco", help="a Tranco CSV/ZIP file (default: download the current list)")
    p.add_argument("--seed", type=int, default=4402)
    p.add_argument("--random", type=int, default=48, help="how many domains to draw from ranks 101-100,000")
    p.add_argument("--out", default="watch-plan.json", help="where to save the chosen lists")
    p.add_argument("--force-ipv4", action="store_true")
    p.add_argument("--dry-run", action="store_true", help="only choose and save, do not add")
    p.set_defaults(func=cmd_watches)

    _add_report_commands(sub)
    args = parser.parse_args(argv)
    args.func(args)


# --- reading results ---------------------------------------------------------

# A session factory for the results database (--database, else CTWARDEN_DATABASE_URL).
def _sessions(args):
    from .config import Settings
    from .db import make_engine, make_sessionmaker
    url = args.database or Settings.from_env().database_url
    return make_sessionmaker(make_engine(url))


# Treat naive datetimes (SQLite) as UTC.
def _utc(dt: datetime | None) -> datetime | None:
    return dt if dt is None or dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# Parse a --since/--until value (ISO 8601; a date means midnight UTC).
def _when(value: str | None) -> datetime | None:
    if not value:
        return None
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return _utc(dt)


# The p-th percentile (0-100) of a list of numbers, by nearest rank; None if empty.
def percentile(values: list[float], p: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    k = max(0, min(len(ordered) - 1, round(p / 100 * len(ordered) + 0.5) - 1))
    return ordered[k]


# Format a number for a report table.
def _fmt(x) -> str:
    if x is None:
        return "-"
    if isinstance(x, float):
        return f"{x:,.1f}" if abs(x) >= 10 else f"{x:.3g}"
    return f"{x:,}" if isinstance(x, int) else str(x)


# Print rows as an aligned text table.
def _table(header: list[str], rows: list[list]) -> None:
    cells = [header] + [[_fmt(c) for c in r] for r in rows]
    widths = [max(len(r[i]) for r in cells) for i in range(len(header))]
    for k, r in enumerate(cells):
        print("  ".join(c.ljust(w) if i == 0 else c.rjust(w) for i, (c, w) in enumerate(zip(r, widths, strict=True))))
        if k == 0:
            print("  ".join("-" * w for w in widths))


# Write rows to a CSV file.
def _csv(path: str, header: list[str], rows: list[list]) -> None:
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)
    print(f"wrote {len(rows)} rows to {path}")


# The watches of a group ("" or None: all).
def _watches(s, group: str | None):
    from sqlalchemy import select

    from .models import Watch
    q = select(Watch).order_by(Watch.id)
    if group:
        q = q.where(Watch.group == group)
    return s.scalars(q).all()


def cmd_export_watches(args) -> None:
    with _sessions(args)() as s:
        watches = [{"id": w.id, "domain": w.domain, "subdomains": w.subdomains, "lookalikes": w.lookalikes,
                    "group": w.group} for w in _watches(s, args.group)]
    Path(args.out).write_text(json.dumps(watches, indent=1))
    print(f"wrote {len(watches)} watches to {args.out}")


# --- performance ----------------------------------------------------------------

# Did ctwarden find this entry only because it was catching up after a
# restart? True if it was seen by a run other than the first and issued
# before that run started: its detection delay includes the downtime.
# `starts` is every run's start time, in order.
def after_restart(issued: datetime, seen: datetime, starts: list[datetime]) -> bool:
    started = [t for t in starts if t <= seen]
    return len(started) > 1 and issued < started[-1]


# Per log: entries per second, lag (entries and seconds) over the stats
# snapshots, and detection delay (seen_at - SCT time) of stored entries.
# Entries found while catching up after a restart are counted apart, since
# their delay measures the downtime, not the monitor.
def cmd_performance(args) -> None:
    from sqlalchemy import select

    from .models import LogEntryRow, RunRow, StatsSnapshot
    with _sessions(args)() as s:
        q = select(StatsSnapshot).order_by(StatsSnapshot.taken_at)
        if args.run:
            q = q.where(StatsSnapshot.run_id == args.run)
        snaps = s.scalars(q).all()
        delays = s.execute(select(LogEntryRow.log_name, LogEntryRow.timestamp, LogEntryRow.seen_at)
                           .where(LogEntryRow.seen_at.is_not(None))).all()
        starts = [_utc(t) for t in s.scalars(select(RunRow.started_at).order_by(RunRow.started_at))]
    if not snaps:
        raise SystemExit("no stats snapshots yet (is the service running with CTWARDEN_STATS_INTERVAL > 0?)")
    per_log: dict[str, dict] = {}
    series = []
    for snap in snaps:
        if snap.log_id is None:
            continue
        d = snap.data
        st = per_log.setdefault(snap.log_name, {"runs": {}, "lag": [], "lag_s": []})
        first, last = st["runs"].setdefault(snap.run_id, [snap, snap])
        st["runs"][snap.run_id][1] = snap
        if d.get("lag_entries") is not None:
            st["lag"].append(d["lag_entries"])
        if d.get("lag_seconds") is not None:
            st["lag_s"].append(d["lag_seconds"])
        series.append([_utc(snap.taken_at).isoformat(), snap.run_id, snap.log_name, d.get("entries"),
                       d.get("lag_entries"), d.get("lag_seconds"), d.get("errors")])
    delay_by_log: dict[str, list[float]] = {}
    catch_up: list[float] = []
    for name, ts, seen in delays:
        delay = (_utc(seen) - _utc(ts)).total_seconds()
        if after_restart(_utc(ts), _utc(seen), starts):
            catch_up.append(delay)
        else:
            delay_by_log.setdefault(name, []).append(delay)
    rows = []
    total_entries = total_seconds = 0.0
    for name, st in sorted(per_log.items()):
        entries = sum(last.data.get("entries", 0) - first.data.get("entries", 0) for first, last in st["runs"].values())
        seconds = sum((_utc(last.taken_at) - _utc(first.taken_at)).total_seconds() for first, last in st["runs"].values())
        total_entries += entries
        total_seconds = max(total_seconds, seconds)
        dl = delay_by_log.get(name, [])
        rows.append([name, int(entries), entries / seconds if seconds else None, percentile(st["lag"], 50),
                     percentile(st["lag"], 95), max(st["lag"], default=None), percentile(st["lag_s"], 50),
                     percentile(st["lag_s"], 95), len(dl), percentile(dl, 50), percentile(dl, 95)])
    _table(["log", "entries", "entries/s", "lag p50", "lag p95", "lag max", "lag s p50", "lag s p95",
            "delays", "delay p50 s", "delay p95 s"], rows)
    all_delays = [x for v in delay_by_log.values() for x in v]
    print(f"\nall logs: {total_entries:,.0f} entries, {total_entries / total_seconds if total_seconds else 0:,.0f} "
          f"entries/s over {total_seconds / 3600:.1f} h of snapshots")
    print(f"detection delay over {len(all_delays):,} stored entries: p50 {_fmt(percentile(all_delays, 50))} s, "
          f"p95 {_fmt(percentile(all_delays, 95))} s, max {_fmt(max(all_delays, default=None))} s")
    if catch_up:
        print(f"not counted above: {len(catch_up):,} entries found while catching up after a restart "
              f"(issued before the run that found them started; see `runs`): p50 "
              f"{_fmt(percentile(catch_up, 50))} s, max {_fmt(max(catch_up))} s")
    if args.csv:
        _csv(args.csv, ["taken_at", "run", "log", "entries", "lag_entries", "lag_seconds", "errors"], series)


# --- runs -------------------------------------------------------------------------

# Each start of the service: when it started, its last stats snapshot, how
# it ended, the downtime before it (when nothing was recorded), and the
# code it ran (git commit, "+changes" if the tree had uncommitted changes).
def cmd_runs(args) -> None:
    from sqlalchemy import func, select

    from .models import RunRow, StatsSnapshot
    from .version import code_label
    with _sessions(args)() as s:
        runs = s.scalars(select(RunRow).order_by(RunRow.started_at)).all()
        last = dict(s.execute(select(StatsSnapshot.run_id, func.max(StatsSnapshot.taken_at))
                              .group_by(StatsSnapshot.run_id)).all())
    if not runs:
        raise SystemExit("no runs in the database")
    rows, covered, prev_end = [], 0.0, None
    for i, r in enumerate(runs):
        start, end = _utc(r.started_at), _utc(last.get(r.id))
        if r.stopped_at is not None:
            ended = "stopped"
        elif i == len(runs) - 1:
            ended = "running?"
        else:
            ended = "crashed or killed"
        down = None if prev_end is None else max((start - prev_end).total_seconds(), 0.0) / 3600
        rows.append([r.id[:8], start.isoformat(timespec="seconds"), end.isoformat(timespec="seconds") if end else "-",
                     ended, "-" if down is None else f"{down:.1f}", code_label((r.settings or {}).get("code"))])
        if end is not None:
            covered += (end - start).total_seconds()
            prev_end = end if prev_end is None else max(prev_end, end)
    _table(["run", "started (UTC)", "last snapshot", "ended", "down before (h)", "code"], rows)
    span = (prev_end - _utc(runs[0].started_at)).total_seconds() if prev_end else 0.0
    print(f"\n{len(runs)} run(s); recorded {covered / 3600:.1f} h of {span / 3600:.1f} h"
          + (f" ({covered / span:.1%})" if span else ""))
    labels = {code_label((r.settings or {}).get("code")) for r in runs}
    if len(labels) > 1:
        print("note: the runs used different code; see the code column")


# --- prevalence -------------------------------------------------------------------

# Totals summed over runs (each run's last snapshot), flags by kind, and
# CAA use and violations among the correctness domains.
def cmd_prevalence(args) -> None:
    from sqlalchemy import func, select

    from .models import Certificate, DnsObservation, FlagRow, MatchRow, StatsSnapshot, Watch
    with _sessions(args)() as s:
        last_per_run = {}
        for snap in s.scalars(select(StatsSnapshot).where(StatsSnapshot.log_id.is_(None))
                              .order_by(StatsSnapshot.taken_at)):
            last_per_run[snap.run_id] = snap.data
        totals: dict[str, int] = {}
        for data in last_per_run.values():
            for k, v in data.items():
                totals[k] = totals.get(k, 0) + v
        print(f"over {len(last_per_run)} run(s), all logs (counts are log entries, so a certificate in "
              f"several logs, or as precertificate and final certificate, counts more than once):")
        certs = totals.get("certs", 0)
        _table(["measure", "count", "share of certs"], [
            [k, totals.get(k, 0), (totals.get(k, 0) / certs) if certs and k != "entries" else None]
            for k in ("entries", "certs", "precerts", "wildcard", "ca", "matched", "flagged", "parse_errors",
                      "decode_errors")])
        print("\nflags stored (one per certificate, name and kind):")
        _table(["kind", "certificates"], [list(r) for r in s.execute(
            select(FlagRow.kind, func.count(func.distinct(FlagRow.certificate_id))).group_by(FlagRow.kind))])
        group = args.group
        domains = [w.domain for w in _watches(s, group)]
        ids = [w.id for w in _watches(s, group)]
        print(f"\nCAA among the {len(domains)} '{group}' domains (latest observation of each):")
        rows, with_caa = [], 0
        for d in domains:
            obs = s.scalars(select(DnsObservation).where(DnsObservation.name == d)
                            .order_by(DnsObservation.taken_at)).all()
            ok = [o for o in obs if o.caa_ok]
            last = ok[-1] if ok else None
            distinct = {tuple(o.caa_records) for o in ok}
            if last and last.caa_owner:
                with_caa += 1
            rows.append([d, len(obs), last.caa_owner if last else None,
                         "; ".join(last.caa_records) if last else None, len(distinct)])
        _table(["domain", "observations", "caa owner", "records (latest)", "distinct record sets"], rows)
        print(f"{with_caa} of {len(domains)} domains have CAA ({with_caa / len(domains):.0%})" if domains else "")
        viol = s.execute(select(Watch.domain, FlagRow.name, Certificate.issuer_cn, Certificate.first_seen,
                                Certificate.dedup_key, FlagRow.detail)
                         .join(MatchRow, MatchRow.certificate_id == FlagRow.certificate_id)
                         .join(Watch, Watch.id == MatchRow.watch_id)
                         .join(Certificate, Certificate.id == FlagRow.certificate_id)
                         .where(FlagRow.kind == "caa", Watch.id.in_(ids)).distinct()).all()
        print(f"\nCAA violations flagged among them: {len({v.dedup_key for v in viol})} certificates")
        for v in viol:
            print(f"  {v.domain}: {v.name} issuer={v.issuer_cn} first_seen={v.first_seen} "
                  f"issuer_domains={v.detail.get('issuer_domains')} records={v.detail.get('records')} "
                  f"live={v.detail.get('live')}")


# --- crt.sh comparison ------------------------------------------------------------

# Query crt.sh's JSON API for certificates of a domain and its subdomains.
def crtsh_query(client: httpx.Client, domain: str, retries: int = 4) -> list[dict]:
    import time
    out: dict[int, dict] = {}
    for q in (domain, f"%.{domain}"):
        for attempt in range(retries):
            try:
                r = client.get("https://crt.sh/", params={"q": q, "output": "json"})
                if r.status_code == 200:
                    for row in r.json():
                        out[row["id"]] = row
                    break
            except (httpx.HTTPError, ValueError):
                pass
            time.sleep(5 * (attempt + 1))
        else:
            raise RuntimeError(f"crt.sh did not answer for {q}")
        time.sleep(2)       # be polite: crt.sh is a shared free service
    return list(out.values())


# A serial number in one spelling: lowercase hex without leading zeros.
def _serial(value: str) -> str:
    return value.replace(":", "").lower().lstrip("0") or "0"


# Compare the certificates ctwarden matched for each domain of a group
# (exact, subdomain and wildcard matches) with crt.sh, by serial number,
# for certificates logged between --since and --until (default: the
# first run's start until the last snapshot).
def cmd_crtsh(args) -> None:
    from sqlalchemy import func, select

    from .models import Certificate, MatchRow, RunRow, StatsSnapshot
    with _sessions(args)() as s:
        since = _when(args.since) or _utc(s.scalar(select(func.min(RunRow.started_at))))
        until = _when(args.until) or _utc(s.scalar(select(func.max(StatsSnapshot.taken_at)))) or datetime.now(
            timezone.utc)
        watches = _watches(s, args.group)
        ours: dict[str, dict[str, Certificate]] = {}
        for w in watches:
            certs = s.scalars(select(Certificate).join(MatchRow, MatchRow.certificate_id == Certificate.id)
                              .where(MatchRow.watch_id == w.id, MatchRow.kind != "lookalike")).unique().all()
            ours[w.domain] = {_serial(c.serial): c for c in certs if since <= _utc(c.first_seen) <= until}
    if since is None:
        raise SystemExit("no runs in the database; give --since")
    print(f"comparing {len(watches)} domains, {since.isoformat()} to {until.isoformat()}")
    rows, summary = [], []
    margin = 3600
    with make_client(timeout=180, force_ipv4=args.force_ipv4) as client:
        for domain, mine in ours.items():
            try:
                theirs_rows = crtsh_query(client, domain)
            except RuntimeError as exc:
                print(f"  {domain}: {exc}")
                summary.append([domain, len(mine), None, None, None, None])
                continue
            theirs: dict[str, list[dict]] = {}
            for row in theirs_rows:
                ts = _when(row.get("entry_timestamp"))
                if ts and since <= ts <= until:
                    theirs.setdefault(_serial(row["serial_number"]), []).append(row)
            both = set(mine) & set(theirs)
            for serial in sorted(set(mine) - set(theirs)):
                c = mine[serial]
                near = min(abs((_utc(c.first_seen) - since).total_seconds()),
                           abs((until - _utc(c.first_seen)).total_seconds())) < margin
                rows.append([domain, "only_ctwarden", serial, " ".join(c.names[:5]), c.issuer_cn,
                             _utc(c.first_seen).isoformat(), near, ""])
            for serial in sorted(set(theirs) - set(mine)):
                r = theirs[serial][0]
                ts = _when(r["entry_timestamp"])
                near = min(abs((ts - since).total_seconds()), abs((until - ts).total_seconds())) < margin
                rows.append([domain, "only_crtsh", serial, r.get("name_value", "").replace("\n", " ")[:200],
                             r.get("issuer_name"), ts.isoformat(), near, f"https://crt.sh/?id={r['id']}"])
            summary.append([domain, len(mine), len(theirs), len(both), len(set(mine) - set(theirs)),
                            len(set(theirs) - set(mine))])
            print(f"  {domain}: ctwarden {len(mine)}, crt.sh {len(theirs)}, both {len(both)}")
    print()
    _table(["domain", "ctwarden", "crt.sh", "both", "only ctwarden", "only crt.sh"], summary)
    _csv(args.out, ["domain", "where", "serial", "names", "issuer", "time", "near_window_edge", "crtsh_link"], rows)


# --- lookalike sample and precision -------------------------------------------------

# A random sample of distinct lookalike hits (name, technique) to label by
# hand; fill the "label" column with y (a real lookalike) or n.
def cmd_lookalike_sample(args) -> None:
    from sqlalchemy import select

    from .models import Certificate, CertVariant, MatchRow, Watch
    with _sessions(args)() as s:
        q = (select(MatchRow.name, MatchRow.technique, Watch.domain, Certificate.issuer_cn, Certificate.first_seen,
                    Certificate.id)
             .join(Watch, Watch.id == MatchRow.watch_id).join(Certificate, Certificate.id == MatchRow.certificate_id)
             .where(MatchRow.kind == "lookalike"))
        if args.group:
            q = q.where(Watch.group == args.group)
        hits: dict[tuple, list] = {}
        for name, technique, target, issuer, first_seen, cid in s.execute(q):
            hits.setdefault((name, technique, target), [issuer, first_seen, cid])
        keys = sorted(hits)
        random.Random(args.seed).shuffle(keys)
        if args.per_technique:
            taken: dict[str, int] = {}
            chosen = []
            for k in keys:
                if taken.get(k[1], 0) < args.per_technique:
                    taken[k[1]] = taken.get(k[1], 0) + 1
                    chosen.append(k)
            keys = chosen
        else:
            keys = keys[:args.n]
        rows = []
        for name, technique, target in keys:
            issuer, first_seen, cid = hits[(name, technique, target)]
            sha = s.scalar(select(CertVariant.sha256).where(CertVariant.certificate_id == cid).limit(1))
            rows.append([name, technique, target, issuer, _utc(first_seen).isoformat(),
                         f"https://crt.sh/?q={sha}", ""])
    print(f"{len(hits)} distinct lookalike hits; sampled {len(rows)}")
    _csv(args.out, ["name", "technique", "target", "issuer", "first_seen", "crtsh_link", "label"], rows)


# Precision per technique from a labelled sample (label y/yes/1/true counts
# as a real lookalike; empty labels are skipped).
def cmd_lookalike_precision(args) -> None:
    counts: dict[str, list[int]] = {}
    with open(args.labelled, newline="") as f:
        for row in csv.DictReader(f):
            label = (row.get("label") or "").strip().lower()
            if not label:
                continue
            c = counts.setdefault(row["technique"], [0, 0])
            c[1] += 1
            c[0] += label in ("y", "yes", "1", "true")
    rows = [[t, n, good, good / n] for t, (good, n) in sorted(counts.items())]
    good, n = sum(c[0] for c in counts.values()), sum(c[1] for c in counts.values())
    rows.append(["all", n, good, good / n if n else None])
    _table(["technique", "labelled", "real lookalikes", "precision"], rows)


# --- DNAME changes ----------------------------------------------------------------

# DNAME targets seen over time for each observed name, and the certificates
# matched below a DNAME owner within 7 days after its target changed
# (condition 3, worked out from the observations so it survives restarts).
def cmd_dname_changes(args) -> None:
    from datetime import timedelta

    from sqlalchemy import select

    from .models import Certificate, DnsObservation, FlagRow, MatchRow
    with _sessions(args)() as s:
        obs = s.scalars(select(DnsObservation).where(DnsObservation.dname_owner.is_not(None))
                        .order_by(DnsObservation.taken_at)).all()
        history: dict[str, list[tuple[datetime, str]]] = {}
        for o in obs:
            h = history.setdefault(o.dname_owner, [])
            if not h or h[-1][1] != o.dname_target:
                h.append((_utc(o.taken_at), o.dname_target))
        if not history:
            print("no DNAME seen in the DNS observations")
            return
        for owner, changes in history.items():
            print(f"{owner}:")
            for when, target in changes:
                print(f"  {when.isoformat()}  -> {target}")
            for when, target in changes[1:]:
                certs = s.execute(select(Certificate.id, Certificate.names, Certificate.first_seen)
                                  .join(MatchRow, MatchRow.certificate_id == Certificate.id).distinct()).all()
                for cid, names, first_seen in certs:
                    fs = _utc(first_seen)
                    below = [n for n in names if n.removeprefix("*.").endswith("." + owner)
                             or n.removeprefix("*.") == owner]
                    if below and when <= fs <= when + timedelta(days=7):
                        flagged = s.scalar(select(FlagRow.detail).where(FlagRow.certificate_id == cid,
                                                                        FlagRow.kind == "dname").limit(1))
                        conds = (flagged or {}).get("conditions")
                        print(f"    certificate {cid} {below} issued {fs.isoformat()} after the change to "
                              f"{target}: condition 3 holds; monitor flagged conditions {conds}")


# --- log ranges -------------------------------------------------------------------

# The range of entries each log added while the monitor ran: from the first
# stats snapshot's position to the last one's (over all runs). Written as
# JSON for `python -m ctwarden record --ranges`, which samples entries from
# these ranges, e.g. to measure prevalence again or for the agreement test.
def cmd_log_ranges(args) -> None:
    from sqlalchemy import select

    from .models import StatsSnapshot
    ranges: dict[str, list[int]] = {}
    with _sessions(args)() as s:
        for snap in s.scalars(select(StatsSnapshot).where(StatsSnapshot.log_id.is_not(None))
                              .order_by(StatsSnapshot.taken_at)):
            pos = snap.data.get("next_index")
            if pos is None:
                continue
            r = ranges.setdefault(snap.log_name, [pos, pos])
            r[0], r[1] = min(r[0], pos), max(r[1], pos)
    ranges = {k: v for k, v in ranges.items() if v[1] > v[0]}
    Path(args.out).write_text(json.dumps(ranges, indent=1))
    total = sum(e - b for b, e in ranges.values())
    print(f"{len(ranges)} logs, {total:,} entries in all; wrote {args.out}")


def _add_report_commands(sub) -> None:
    def add(name, func, help):
        p = sub.add_parser(name, help=help)
        p.add_argument("--database", help="database URL (default: CTWARDEN_DATABASE_URL)")
        p.set_defaults(func=func)
        return p

    p = add("export-watches", cmd_export_watches, "write the watches as JSON for replay")
    p.add_argument("--group", default="")
    p.add_argument("--out", default="watches.json")

    add("runs", cmd_runs, "each start of the service, the downtime before it, and its code")

    p = add("performance", cmd_performance, "throughput, lag and detection delay")
    p.add_argument("--run", help="one run id (default: all runs)")
    p.add_argument("--csv", help="also write the per-log time series here, for graphs")

    p = add("prevalence", cmd_prevalence, "wildcard/CA shares, flags, CAA use and violations")
    p.add_argument("--group", default=CORRECTNESS)

    p = add("crtsh", cmd_crtsh, "compare matches with crt.sh")
    p.add_argument("--group", default=CORRECTNESS)
    p.add_argument("--since", help="ISO time (default: first run start)")
    p.add_argument("--until", help="ISO time (default: last stats snapshot)")
    p.add_argument("--out", default="crtsh-diff.csv")
    p.add_argument("--force-ipv4", action="store_true")

    p = add("lookalike-sample", cmd_lookalike_sample, "sample lookalike hits to label")
    p.add_argument("--n", type=int, default=300)
    p.add_argument("--per-technique", type=int, help="instead of --n: this many per technique (e.g. 60 x 5 = 300)")
    p.add_argument("--group", default=LOOKALIKE)
    p.add_argument("--seed", type=int, default=4402)
    p.add_argument("--out", default="lookalike-sample.csv")

    p = add("lookalike-precision", cmd_lookalike_precision, "precision per technique from a labelled sample")
    p.add_argument("labelled", help="the sample CSV with its label column filled in")

    add("dname-changes", cmd_dname_changes, "DNAME target changes and condition 3")

    p = add("log-ranges", cmd_log_ranges, "entries each log added during the run(s), for record --ranges")
    p.add_argument("--out", default="ranges.json")


if __name__ == "__main__":
    main(sys.argv[1:])
