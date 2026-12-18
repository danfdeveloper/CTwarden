# Running the 7-day experiment

Commands are run from the repository root unless a step says otherwise.
Anything in CAPITALS is yours to fill in.

## 0. One-time setup (about 10 minutes)

```bash
cd ~/cse4402/ctlog2
python3 -m venv .venv && . .venv/bin/activate
pip install -e 'py[test]' -e 'service[test]' dnstwist
cmake -S cpp -B cpp/build && cmake --build cpp/build -j8
cpp/build/ctwarden_tests                    # 28 tests should pass
(cd py && pytest -q) && (cd service && pytest -q)
```

This uses SQLite: PostgreSQL isn't installed here, and SQLite (in WAL mode)
handles the load. To use PostgreSQL instead, install it and set
`CTWARDEN_DATABASE_URL=postgresql+psycopg://localhost/ctwarden`.

The code is in git. Each start of the service records the commit it runs
(and whether there were uncommitted changes), so **commit before you
start or restart the service with changed code**. `runs` (section 4)
shows which code each part of the data came from.

## 0b. Or run it on a VM (Azure)

A VM avoids sleep, lid and power worries. In the Azure portal, create a
virtual machine: Ubuntu Server 24.04 LTS (x64), a non-burstable size with
4 vCPUs (e.g. D4as_v5; B-series slow down under steady load), SSH public
key authentication with your `~/.ssh/id_ed25519.pub`, only port 22 open,
a 64 GB disk, and **auto-shutdown off** (Management tab). Then, from the
laptop (VM_IP is its public IP address):

```bash
cd ~/cse4402/ctlog2 && git status --short          # commit anything listed first
ssh azureuser@VM_IP 'mkdir -p ~/cse4402 ~/ctwarden-run'
rsync -a --exclude .venv --exclude cpp/build --exclude __pycache__ --exclude '*.egg-info' \
    ~/cse4402/ctlog2 azureuser@VM_IP:cse4402/
scp ~/ctwarden-run/ctwarden.env azureuser@VM_IP:ctwarden-run/
ssh azureuser@VM_IP '~/cse4402/ctlog2/ops/setup-vm.sh'    # packages, build, tests, cron
```

Then follow section 1 on the VM (`ssh azureuser@VM_IP`). There are no
desktop notifications there: check with `ssh azureuser@VM_IP
'~/cse4402/ctlog2/ops/check.sh'`. Remove the laptop's cron jobs
(`crontab -r` on the laptop) so only one copy records. After the run,
copy the results back (`rsync -a azureuser@VM_IP:ctwarden-run/
~/ctwarden-run-vm/`), then stop the VM, and delete its resource group
when you no longer need it so nothing keeps using the credit.

## 1. Start recording (day 0)

1. Fill in the capitals in `~/ctwarden-run/ctwarden.env` (a copy of
   `ops/ctwarden.env.example`). The service won't start while any are
   left. Leave `CTWARDEN_DNS_NAMES` empty if you haven't made the DNAMEs
   yet (fill it in later and restart).
2. Start it, and once it answers, add the 150 watches:

   ```bash
   nohup ops/start.sh > /dev/null 2>&1 &     # or wait: cron starts it within 5 minutes
   ops/check.sh                                # "starting" for a minute or two, then "ok: 80 logs, ..."
   cd ~/ctwarden-run
   ~/cse4402/ctlog2/.venv/bin/python -m ctwarden_service.experiment watches --own-domain YOUR_TEST_DOMAIN --force-ipv4
   ```

   **Run `watches` only this once.** The watches are stored in the
   database and come back with every restart. Running it again could pick
   different domains from a newer Tranco list and overwrite
   `watch-plan.json`, which the recall test and the report need.

3. Keep the laptop plugged in (the battery then also covers power cuts),
   turn off automatic suspend in the power settings, and don't close the
   lid: while it sleeps, nothing is recorded.

From then on the service records everything that can only be measured
live:

| What                                                                       | Where                                             | How often                                          |
| -------------------------------------------------------------------------- | ------------------------------------------------- | -------------------------------------------------- |
| Throughput, lag, detection delay, prevalence counters (per log and totals) | `stats_snapshots`                                 | every 60 s (`CTWARDEN_STATS_INTERVAL`)             |
| CAA and DNAME of every watched domain and `CTWARDEN_DNS_NAMES`             | `dns_observations`                                | hourly, and within a minute of a watch being added |
| Matched certificates, with `seen_at` for detection delay                   | `certificates`, `log_entries`, `matches`, `flags` | as found                                           |
| Each start: settings, git commit, package versions                         | `runs`                                            | each start                                         |
| The log list and CCADB CAA report the run started with                     | `~/ctwarden-run/lists/`                           | each start                                         |

Lookalike-only hits are all counted in the stats, but only 2% are stored
(`CTWARDEN_LOOKALIKE_SAMPLE`): watching the Tranco top 100 for lookalikes
matched about 40,000 certificates (630,000 log entries) an hour during
the run. Direct matches, CA
certificates and flagged certificates are always stored. The 2% is chosen
by dedup key, so a sample drawn from it is unbiased.

Also keep a notes file of what you do, with UTC times: each test
certificate (CA, names, when you asked for it) and each DNS change on your
domain. Keep the certificate files your ACME client saves: their serial
numbers match them to what ctwarden stored.

### The C++ monitor alongside, for the performance comparison

```bash
cd ~/ctwarden-run
~/cse4402/ctlog2/.venv/bin/python -m ctwarden_service.experiment export-watches --out watches.json
nohup ~/cse4402/ctlog2/cpp/build/ctwarden-monitor --watches watches.json --state-dir cpp-state \
    --force-ipv4 --contact YOUR_EMAIL --stats-interval 60 \
    --stats-out cpp-stats.jsonl --out cpp-results.jsonl > cpp.log 2>&1 &
```

Its stats lines have the same keys as the Python stats. It takes `--duration
SECONDS` if you only want a fixed window. Cron does not restart it: after a
reboot, run the same command again (it appends to its files and resumes
from `cpp-state/`).

## 2. Running unattended

Three cron jobs are installed (`crontab -l`; the lines are in
`ops/crontab.txt`):

| Job             | When             | What                                                                                                                                                                                                                                |
| --------------- | ---------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ops/start.sh`  | every 5 minutes  | starts the service if it isn't running, so it is back within 5 minutes of a crash or reboot (a lock makes sure only one copy runs)                                                                                                  |
| `ops/check.sh`  | every 15 minutes | one status line in `~/ctwarden-run/health.log`, and a desktop notification if the service isn't answering, database writes fail, a log stops, stats stop being saved, the last backup is over a day old, or the disk is nearly full |
| `ops/backup.sh` | 4:00 every night | a consistent copy of the database and the log positions in `~/ctwarden-run/backup`, and in `CTWARDEN_BACKUP_DEST` if set                                                                                                            |

- **Check on it** morning and evening: `ops/check.sh` (logs "behind" are
  catching up and are not a problem by themselves), and
  `tail ~/ctwarden-run/health.log`.
- **Restart** (to apply a code or settings change): commit, then
  `ops/stop.sh`. It stops cleanly and cron starts it again within 5
  minutes. To keep it stopped, comment out the `start.sh` line with
  `crontab -e` first.
- **Backups off the laptop:** a copy on the same disk does not survive the
  disk. Set `CTWARDEN_BACKUP_DEST` to a mounted USB drive or a synced cloud
  folder (it must already exist; the copy is skipped, and reported, while
  it is missing), or copy `~/ctwarden-run/backup` somewhere yourself each
  day.
- **Restore** (new disk or machine): do the setup in section 0, copy the
  backup folder's contents to `~/ctwarden-run` (`ctwarden.db`, `state/`,
  `watch-plan.json`, `ctwarden.env`, `lists/`), install the cron lines and
  start. It reads the logs again from the backed-up positions, so the
  certificates come back; only the live measurements since the backup are
  lost.

If the service or the laptop crashes, nothing found is lost: a log's
position is saved only after its results are in the database (flushed to
disk), so after a restart the service reads again whatever might not have
been stored. What a crash costs is the live measurements for the time it
was down: throughput and lag (a gap in the time series), and the hourly
DNS observations. Certificates issued while it was down are found when it
catches up; `performance` reports their detection delay separately, since
it measures the downtime rather than the monitor.

## 3. During the experiment

- Issue test certificates for YOUR_TEST_DOMAIN from two CAs (for example
  Let's Encrypt with certbot, and ZeroSSL or Google Trust Services with
  acme.sh): exact, subdomain and wildcard. Note the times.
- DNAME conditions 1–3 with real DNS: put DNAMEs under YOUR_TEST_DOMAIN
  (their owners are the `CTWARDEN_DNS_NAMES`), give the owner and target
  different CAA records, issue a wildcard over one, and change one DNAME's
  target, then issue under it within 7 days.
- **After the first hour**, run the reports from section 4 once
  (`runs`, `performance`, `prevalence`, `crtsh`) to make sure they give
  sensible output while there is still time to fix anything.

## 4. After the run

```bash
cd ~/ctwarden-run; . ~/cse4402/ctlog2/.venv/bin/activate
set -a; . ./ctwarden.env; set +a                   # CTWARDEN_DATABASE_URL and the rest
E="python -m ctwarden_service.experiment"

$E runs                                            # each start, downtime between, and the code each ran
$E performance --csv perf-timeseries.csv          # throughput, lag, detection delay
$E prevalence                                      # wildcard/CA shares; CAA use and violations (correctness group)
$E crtsh --out crtsh-diff.csv --force-ipv4         # correctness against crt.sh, both directions
$E dname-changes                                   # condition 3 from the recorded observations
$E lookalike-sample --per-technique 60 --out lookalike-sample.csv
#   fill in the label column by hand, then:
$E lookalike-precision lookalike-sample.csv
python -m ctwarden lookalike-recall --plan watch-plan.json --csv recall.csv   # dnstwist recall
```

Run `crtsh` about a day after the run ends: crt.sh can lag behind the
logs, and it only compares up to the last stats snapshot anyway.

### Library agreement (about 1M entries, from the week's logs)

```bash
$E log-ranges --out ranges.json
$E export-watches --out watches.json
python -m ctwarden record --logs all --ranges ranges.json --count 25000 --contact YOUR_EMAIL --force-ipv4 --out week.ctwrec
python -m ctwarden replay week.ctwrec --watches watches.json --out py.jsonl
~/cse4402/ctlog2/cpp/build/ctwarden-replay week.ctwrec --watches watches.json --out cpp.jsonl
python -m ctwarden compare py.jsonl cpp.jsonl --csv agreement-diffs.csv
```

Add `--zone zone.json --ccadb lists/FIRST-ccadb.csv` to both replays to
compare the CAA and DNAME checks too (FIRST: the earliest file in
`lists/`, the CA list the live run used). A zone file also covers what
real DNS can't safely produce: CAA violations and DNAME condition 4 (the
target gone):

```json
{
  "records": {
    "example.com": { "CAA": [[0, "issue", "letsencrypt.org"]] },
    "old.example.com": { "DNAME": ["gone.example"] }
  },
  "nxdomain": ["gone.example"],
  "ttl": 3600
}
```

The replay summary lines also give each library's entries per second on
the same input.
