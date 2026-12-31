#!/bin/bash
# Burst experiment (ANALYSIS_PLAN.md, "Burst experiment"): pilot with automatic check, then
# 20 repetitions at 45, 80 and 125 switches. About 1.5 hours. One password prompt, keeps
# going in the background even if the terminal is closed:
#     sudo -E -b setsid bash run_burst.sh
# Progress: results/burst_status.txt. Nothing else should run on the VM meanwhile.
set -o pipefail
cd "$(dirname "$0")"
mkdir -p results
S=results/burst_status.txt
[ "$(id -u)" = 0 ] || { echo "run with: sudo -E -b setsid bash run_burst.sh"; exit 1; }
[ -x build/pqcproxy ] || { echo "build first: make"; exit 1; }
exec 9>/tmp/pqc_run_burst.lock; flock -n 9 || { echo "already running"; exit 1; }
echo "started, progress in native/$S"
exec >>results/burst.log 2>&1 </dev/null
trap 'chown -R "${SUDO_USER:-rvce}" results /tmp/pqc_mnbench 2>/dev/null' EXIT
say() { echo "$(date '+%F %T') $*" | tee -a "$S"; chown "${SUDO_USER:-rvce}" "$S" results/burst.log; }
VENV=${VENV:-$(dirname "$(realpath "$(command -v python3)")")}
export PATH="$VENV:$PATH" PYTHONPATH="$(realpath ../src)"
P="$VENV/python3 -u"
say "pilot started"
$P bench_burst.py --pilot && $P bench_burst.py --check results/burst_pilot/burst.json \
    || { say "FINISHED: pilot failed, main run not started"; exit 1; }
say "pilot passed, main run started"
$P bench_burst.py && $P bench_burst.py --check results/burst/burst.json \
    && say "FINISHED: everything complete" || say "FINISHED with problems, see results/burst.log"
