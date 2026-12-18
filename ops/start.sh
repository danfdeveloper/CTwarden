#!/bin/bash
# Start the ctwarden service for the run, unless it is already running.
#
# Cron runs this every 5 minutes (ops/crontab.txt), so the service comes
# back by itself within 5 minutes of a crash or a reboot. Settings come
# from ~/ctwarden-run/ctwarden.env (CTWARDEN_RUN_DIR to change the folder);
# it does not start while that file still has placeholders. Each start
# also keeps a copy of the log list and the CCADB report it starts with.
set -u
. "$(dirname "$0")/common.sh"
load_settings
case $? in
  1) exit 0 ;;                                            # no run set up: nothing to do
  2) echo "$(date -Is) not starting: fill in the placeholders in $RUN_DIR/ctwarden.env"; exit 1 ;;
esac
cd "$RUN_DIR" || exit 1

# One copy only: the lock is held for as long as the service runs (the
# service inherits it), and a second start exits here.
exec 9>>.service.lock
flock -n 9 || exit 0
echo $$ > service.pid                                     # exec below keeps this PID
echo "$(date -Is) starting the service (pid $$)"

mkdir -p lists
stamp=$(date -u +%Y%m%dT%H%M%SZ)
curl -4 -sS --max-time 60 -o "lists/$stamp-log_list.json" https://www.gstatic.com/ct/log_list/v3/log_list.json \
  || echo "$(date -Is) could not save the log list"
curl -4 -sS --max-time 180 -o "lists/$stamp-ccadb.csv" \
  https://ccadb.my.salesforce-sites.com/ccadb/AllCAAIdentifiersReportCSVV2 \
  || echo "$(date -Is) could not save the CCADB report"

# shellcheck disable=SC1091
. "$CTWARDEN_VENV/bin/activate"
exec uvicorn ctwarden_service.main:app --host 127.0.0.1 --port "$CTWARDEN_PORT" >> service.log 2>&1
