#!/bin/bash
# Stop the service cleanly: it writes what is queued and saves its last
# stats first. Cron starts it again within 5 minutes (that is how to apply
# a code or settings change); to keep it stopped, comment out the start.sh
# line with `crontab -e` first.
set -u
. "$(dirname "$0")/common.sh"
pid=$(service_pid) || { echo "the service is not running"; exit 0; }
kill -TERM "$pid"
for _ in $(seq 120); do
  kill -0 "$pid" 2>/dev/null || { echo "stopped"; exit 0; }
  sleep 1
done
echo "still running after 2 minutes (pid $pid)"
exit 1
