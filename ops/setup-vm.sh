#!/bin/bash
# Set up a fresh Ubuntu 24.04 machine (e.g. an Azure VM) for the run: system
# packages, the Python virtualenv (with dnstwist), the C++ build, every test,
# the run folder and the cron jobs. The repository must be at
# ~/cse4402/ctlog2, where the cron lines expect it. Safe to run again.
#
#     ~/cse4402/ctlog2/ops/setup-vm.sh
set -euo pipefail
trap 'echo "SETUP STOPPED: the step above failed (cron jobs not installed)" >&2' ERR
REPO=$(cd "$(dirname "$0")/.." && pwd)
if [ "$REPO" != "$HOME/cse4402/ctlog2" ]; then
  echo "put the repository at ~/cse4402/ctlog2 (the cron lines expect it there), not $REPO" >&2
  exit 1
fi
cd "$REPO"

echo "== system packages"
sudo apt-get update -q
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q \
  python3-venv python3-dev build-essential cmake pkg-config git curl rsync dnsutils cron \
  libssl-dev libcurl4-openssl-dev nlohmann-json3-dev libunbound-dev libidn2-dev libpsl-dev libgtest-dev
sudo systemctl enable --now cron

echo "== Python virtualenv"
[ -d .venv ] || python3 -m venv .venv
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -e 'py[test]' -e 'service[test]' dnstwist

echo "== C++ build"
cmake -S cpp -B cpp/build > /dev/null
cmake --build cpp/build -j"$(nproc)"

echo "== tests"
cpp/build/ctwarden_tests --gtest_brief=1                 # prints failures and the totals
(cd py && ../.venv/bin/pytest -q -rfE)
(cd service && ../.venv/bin/pytest -q -rfE)

echo "== run folder and cron jobs"
mkdir -p "$HOME/ctwarden-run"
if [ ! -f "$HOME/ctwarden-run/ctwarden.env" ]; then
  cp ops/ctwarden.env.example "$HOME/ctwarden-run/ctwarden.env"
  echo "created ~/ctwarden-run/ctwarden.env from the template: fill it in, or copy yours over it"
fi
if ! crontab -l 2>/dev/null | grep -q 'ops/start.sh'; then
  (crontab -l 2>/dev/null || true; cat ops/crontab.txt) | crontab -
fi
crontab -l | grep ctlog2

echo
echo "Set up. Cron starts the service within 5 minutes once ~/ctwarden-run/ctwarden.env has no"
echo "placeholders left; or start it now: nohup ~/cse4402/ctlog2/ops/start.sh > /dev/null 2>&1 &"
