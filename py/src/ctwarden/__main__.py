"""ctwarden command line. Run: python -m ctwarden <command> --help

  record            download log entries into a recording file
  replay            run a recording through matching and checks; JSON lines out
  compare           compare two replay outputs (e.g. Python and C++)
  lookalike-recall  how many dnstwist variants of the targets are reported as lookalikes
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

from .log_reader import make_reader
from .loglist import STATIC, LogList
from .recording import (RecordingWriter, compare, dnstwist_variants, load_watches, load_zone, lookalike_recall,
                        plan_batches, record_log, replay)


# record: pick logs from the log list and record entries from each.
def cmd_record(args) -> None:
    log_list = LogList(force_ipv4=args.force_ipv4)
    log_list.fetch()
    log_list.parse()
    logs = log_list.logs()
    ranges = json.loads(Path(args.ranges).read_text()) if args.ranges else {}
    if args.logs == "tiled":
        logs = [log for log in logs if log.kind == STATIC]
    elif args.logs != "all":
        wanted = {n.strip() for n in args.logs.split(",")}
        logs = [log for log in logs if log.description in wanted or log.name in wanted]
    if ranges:
        logs = [log for log in logs if log.description in ranges]
    if not logs:
        raise SystemExit("no logs selected")
    total = 0
    with RecordingWriter(args.out) as writer:
        for log in logs:
            reader = make_reader(log, force_ipv4=args.force_ipv4, contact=args.contact, parallel=args.parallel)
            try:
                if log.description in ranges:
                    start, end = ranges[log.description]
                else:
                    th = reader.latest_tree_head()
                    start, end = 0, th.tree_size
                batches = plan_batches(start, end, args.count, sample=args.sample or bool(ranges), seed=args.seed)
                n = record_log(reader, writer, batches)
                total += n
                print(f"{log.description}: {n:,} entries from [{start:,}, {end:,})", file=sys.stderr)
            except Exception as exc:
                print(f"{log.description}: skipped: {exc}", file=sys.stderr)
            finally:
                reader.close()
    print(f"wrote {total:,} entries to {args.out}", file=sys.stderr)


# replay: print one JSON object per result, then a summary line.
def cmd_replay(args) -> None:
    watchlist = load_watches(args.watches)
    resolver = load_zone(args.zone) if args.zone else None
    out = open(args.out, "w") if args.out else sys.stdout
    try:
        for record in replay(args.recording, watchlist, resolver, args.ccadb):
            out.write(json.dumps(record, sort_keys=True) + "\n")
            if "summary" in record:
                print(json.dumps(record["summary"]), file=sys.stderr)
    finally:
        if args.out:
            out.close()


# compare: print the summary and the first differences; exit 1 if any.
def cmd_compare(args) -> None:
    summary, diffs = compare(args.a, args.b)
    print(json.dumps(summary, indent=1))
    for log, index, what, a, b in diffs[:args.show]:
        print(f"{log} #{index} {what}:\n  a: {a}\n  b: {b}")
    if args.csv:
        with open(args.csv, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["log", "index", "what", "a", "b"])
            w.writerows([log, index, what, json.dumps(a), json.dumps(b)] for log, index, what, a, b in diffs)
    raise SystemExit(1 if diffs else 0)


# lookalike-recall: recall per dnstwist fuzzer, and which techniques caught them.
def cmd_lookalike_recall(args) -> None:
    if args.plan:
        targets = json.loads(Path(args.plan).read_text())["lookalike"]
    else:
        targets = [d.strip() for d in Path(args.domains_file).read_text().split() if d.strip()]
    json_files = {}
    if args.dnstwist_dir:
        json_files = {p.stem: str(p) for p in Path(args.dnstwist_dir).glob("*.json")}
    variants = {t: dnstwist_variants(t, json_files) for t in targets}
    per = lookalike_recall(targets, variants)
    rows = sorted(([f, n, d, d / n if n else 0.0, dict(tech)] for f, (n, d, tech) in per.items()),
                  key=lambda r: -r[1])
    n_all, d_all = sum(r[1] for r in rows), sum(r[2] for r in rows)
    width = max([len(r[0]) for r in rows] + [7])
    print(f"{'fuzzer':{width}}  variants  detected  recall  techniques")
    for f, n, d, rec, tech in rows:
        print(f"{f:{width}}  {n:8}  {d:8}  {rec:6.1%}  {tech}")
    print(f"{'all':{width}}  {n_all:8}  {d_all:8}  {d_all / n_all if n_all else 0:6.1%}")
    if args.csv:
        with open(args.csv, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["fuzzer", "variants", "detected", "recall", "techniques"])
            w.writerows([f_, n, d, f"{rec:.4f}", json.dumps(tech)] for f_, n, d, rec, tech in rows)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m ctwarden", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("record", help="download log entries into a recording file")
    p.add_argument("--logs", default="tiled", help='"tiled" (default), "all", or log names/descriptions, comma-separated')
    p.add_argument("--count", type=int, default=250_000, help="entries per log")
    p.add_argument("--sample", action="store_true", help="spread the entries over the log instead of the newest")
    p.add_argument("--ranges", help='JSON {log description: [start, end]} to sample from (see experiment log-ranges)')
    p.add_argument("--seed", type=int, default=4402)
    p.add_argument("--parallel", type=int, default=8)
    p.add_argument("--contact", help="contact address for the User-Agent")
    p.add_argument("--force-ipv4", action="store_true")
    p.add_argument("--out", default="entries.ctwrec")
    p.set_defaults(func=cmd_record)

    p = sub.add_parser("replay", help="replay a recording; JSON lines out")
    p.add_argument("recording")
    p.add_argument("--watches", required=True, help="watches JSON (experiment export-watches)")
    p.add_argument("--zone", help="DNS zone JSON for CAA/DNAME checks (default: no DNS checks)")
    p.add_argument("--ccadb", help="CCADB CAA identifiers CSV (for CAA checks)")
    p.add_argument("--out", help="output file (default: stdout)")
    p.set_defaults(func=cmd_replay)

    p = sub.add_parser("compare", help="compare two replay outputs")
    p.add_argument("a")
    p.add_argument("b")
    p.add_argument("--show", type=int, default=20, help="differences to print")
    p.add_argument("--csv", help="write every difference here")
    p.set_defaults(func=cmd_compare)

    p = sub.add_parser("lookalike-recall", help="dnstwist recall of the lookalike detection")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--plan", help="watch-plan.json from `experiment watches` (uses its lookalike list)")
    g.add_argument("--domains-file", help="file with one target domain per line")
    p.add_argument("--dnstwist-dir", help="folder of `dnstwist --format json D > D.json` outputs")
    p.add_argument("--csv", help="also write the table here")
    p.set_defaults(func=cmd_lookalike_recall)

    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main(sys.argv[1:])
