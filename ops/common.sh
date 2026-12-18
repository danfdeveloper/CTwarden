# Shared by the ops scripts: find the repository and the run folder, and
# load the run's settings. Sourced, not run.
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
RUN_DIR=${CTWARDEN_RUN_DIR:-$HOME/ctwarden-run}

# Load ctwarden.env (exported). Returns 1 if the run is not set up yet, 2 if
# the file still has placeholders.
load_settings() {
  [ -f "$RUN_DIR/ctwarden.env" ] || return 1
  if grep -Eq '^[^#]*(YOUR_|DNAME_OWNER)' "$RUN_DIR/ctwarden.env"; then
    return 2
  fi
  set -a
  # shellcheck disable=SC1091
  . "$RUN_DIR/ctwarden.env"
  set +a
  CTWARDEN_VENV=${CTWARDEN_VENV:-$REPO/.venv}
  CTWARDEN_PORT=${CTWARDEN_PORT:-8402}
}

# The PID of the running service, if any (from service.pid, checked).
service_pid() {
  local pid
  pid=$(cat "$RUN_DIR/service.pid" 2>/dev/null) || return 1
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && grep -qa uvicorn "/proc/$pid/cmdline" 2>/dev/null || return 1
  echo "$pid"
}
