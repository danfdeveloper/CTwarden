# Results

ctwarden ran unattended from **7 December 2026, 07:50 UTC to 14 December 2026, 16:38 UTC**. It read all 80 usable CT logs from Google's log list and watched 150 domains chosen at random from the Tranco list. The full write-up is in [report.pdf](report.pdf).

## Summary

| Measure | Result |
|---|---|
| Time recording | 175.4 of 176.8 hours (99.2%); 7 starts, then 6 days 12 hours with no restart |
| Certificates lost | none: positions are saved only after results are stored, so each restart re-read what it missed |
| Log entries read | 2,483,115,695, about 3,931 per second |
| Detection delay (log timestamp to ctwarden), p50 / p95 / max | 14.1 s / 3,319 s / 30,648 s |
| Entries that could not be parsed | 0 |
| Test certificates found | 4 of 4 (Let's Encrypt and ZeroSSL), each 5.3 to 10.5 s after it was first logged |
| DNAME warnings, live run | conditions 1, 2 and 3 each flagged by a test certificate |
| DNAME warnings, replay with a test zone | conditions 1, 2 and 4 flagged; both libraries gave the same results |
| Lookalike recall (dnstwist, 441,083 variants) | 82.1% overall; 100% on most typo methods |
| Lookalike precision (260 hand-labelled hits) | homoglyph 95%; subdomain embed 90%; typo 2%; TLD swap 0%; word added 0% |
| Python vs C++ on 1,287,108 real entries | 0 differences; C++ 3.1× faster (34,058 vs 10,938 entries/s) |

The slow p95 delay comes mostly from Cloudflare Nimbus2027, which ctwarden kept falling behind on (up to 9 million entries). On logs it kept up with, the p95 was about 15 to 30 seconds. See `performance.txt` for the figures for each log.

## Files

| File | What it is |
|---|---|
| `runs.txt` | Each service start, how it ended, and the downtime before it |
| `performance.txt` | For each log: entries read, speed, lag, and detection delay (p50 / p95) |
| `perf-timeseries.csv.gz` | The stats snapshot taken every 60 seconds, for every log (96 MB uncompressed) |
| `prevalence.txt` | Counts of precertificates, wildcards, CA certificates, matches and flags; CAA records of the 50 correctness domains |
| `dname-changes.txt` | DNAME target changes ctwarden saw on the test domains, and the certificate that triggered condition 3 |
| `recall.txt`, `recall.csv` | Lookalike recall for each dnstwist fuzzer |
| `lookalike-sample-reviewed.csv` | 260 random lookalike hits with a hand label (`y`/`n`), a category, a reason and the evidence for each |
| `lookalike-precision.txt` | Precision per technique, computed from the labels above |
| `watch-plan.json` | The 150 watched domains (Tranco list `8PN5V`, seed 4402): 50 correctness and 100 lookalike targets |
| `library-comparison/` | Python vs C++ replay of 1,287,108 entries from 79 logs: `record.log` (what was downloaded), `ranges.json`, `watches.json`, `replay-*.log` (timings), `compare.log` and `agreement-diffs.csv` (0 differences) |
| `library-comparison/zone-test/` | Replay of the test certificates against a made-up DNS zone (`zone.json`), so both libraries' CAA and DNAME checks are compared: `tests.ctwrec` (input), `py.jsonl`, `cpp.jsonl`, `nozone.jsonl` (no DNS), `compare.log` |

## Notes on the results

- **Precision.** Most false alarms come from the rules themselves, not bugs: a one-letter typo rule on very short targets (`qq`, `x`, `t.me`), TLD swaps and added words that hit the brands' own domains (`azure.net`, `amazonaws.com.cn`), and generic words as targets (`cloud.microsoft`). 48 `subdomain_embed` hits put a brand's real hostname in front of an unrelated domain, such as `support.zoom.us.sg7.ihsantbn.biz.id`. They are labelled as imitations (`y`). Some may be VPN/tunnel hosts that copy an app hostname to get around mobile data billing rather than to fool people; that can't be confirmed without visiting the sites. Row 207 (`sharepoint.com` in front of an `oob` test domain) is labelled the same way, though it may be a security scanner's test host. If all 49 were VPN hosts or test hosts, subdomain-embed precision would drop from 90% (54/60) to 8% (5/60).
- **Zone test.** In `zone.json`, glossr.io's CAA record allows only Let's Encrypt, so the ZeroSSL test certificate is correctly flagged as a CAA violation. In the live run, glossr.io had no CAA record, so there was no violation.
- **The run used two code versions.** The first run (`76da198df1`) and the later ones (`7697a6c052`) differ; see the `code` column in `runs.txt`.
- **crt.sh comparison not done.** The plan was to check ctwarden's results against crt.sh. When I ran it, crt.sh was returning outdated data, so the comparison isn't valid and isn't included.

## Not included

The SQLite database (2 GB), the recorded week of entries (`week.ctwrec`, 3.5 GB), the full replay outputs (`py.jsonl`, `cpp.jsonl`, 28 MB each), service logs and the environment file. They are too large or contain local settings. `compare.log` records the result of the full replay.
