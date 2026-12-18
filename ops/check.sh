#!/bin/bash
# Health check (cron runs it every 15 minutes; run it yourself any time).
# Prints one line, appends it to ~/ctwarden-run/health.log, and pops up a
# desktop notification when something is wrong: the service not answering,
# database writes failing, a log stopped, no stats being saved, the last
# backup over a day old, or under 10 GB of disk left.
set -u
. "$(dirname "$0")/common.sh"
load_settings || exit 0                                    # the run has not started
[ -f "$RUN_DIR/service.pid" ] || exit 0
cd "$RUN_DIR" || exit 1

# Turn the /health answer into one summary line plus a "PROBLEM ..." line per problem.
SUMMARY_PY=$(cat <<'PY'
import json, sys
h = json.load(sys.stdin)
behind = h.get("logs_behind") or []
names = " (" + ", ".join(behind) + ")" if behind else ""
print(f"{h.get('logs', 0)} logs, {len(behind)} behind{names}, db queue {h.get('db_queue')}, "
      f"last stats {h.get('stats_age_seconds')} s ago")
for p in h.get("problems", []):
    print("PROBLEM " + p)
PY
)

problems=()
info=""
if body=$(curl -sf --max-time 20 "http://127.0.0.1:$CTWARDEN_PORT/health"); then
  while IFS= read -r line; do
    case $line in
      PROBLEM\ *) problems+=("${line#PROBLEM }") ;;
      *) info=$line ;;
    esac
  done < <(printf '%s' "$body" | python3 -I -c "$SUMMARY_PY")
else
  # Not answering. Just started (it downloads the log list and the CCADB
  # report first)? Then wait for the next check.
  pid=$(cat service.pid 2>/dev/null)
  started=$(ps -o etimes= -p "${pid:-0}" 2>/dev/null | tr -d ' ')
  if [ -n "$started" ] && [ "$started" -lt 300 ]; then
    info="starting (${started} s)"
  else
    problems+=("the service is not answering on port $CTWARDEN_PORT")
    info="down"
  fi
fi

if [ -f backup/done-at ]; then
  age=$(( ($(date +%s) - $(date -d "$(cat backup/done-at)" +%s)) / 3600 ))
  [ "$age" -ge 26 ] && problems+=("the last backup is $age h old")
fi
free_gb=$(df -BG --output=avail "$RUN_DIR" | tail -1 | tr -dc 0-9)
[ "$free_gb" -lt 10 ] && problems+=("only $free_gb GB of disk left")

if [ ${#problems[@]} -eq 0 ]; then
  line="ok: $info"
else
  line="PROBLEM: $(IFS='; '; echo "${problems[*]}") [$info]"
  if command -v notify-send >/dev/null; then
    DBUS_SESSION_BUS_ADDRESS=${DBUS_SESSION_BUS_ADDRESS:-unix:path=/run/user/$(id -u)/bus} \
      notify-send -u critical "ctwarden" "$(IFS=$'\n'; echo "${problems[*]}")" 2>/dev/null
  fi
fi
echo "$(date -Is) $line" | tee -a health.log
