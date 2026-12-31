#!/bin/bash
# The complete run for the revised paper: pilot with automatic checks, then the main
# benchmark, the attacks and connection flood, and the fat tree. One password prompt, and
# it keeps going in the background even if the terminal is closed:
#     sudo -E -b setsid bash run_v2.sh
# Progress: results/v2_status.txt. Starting it again continues after the last finished part.
# Finished files are never measured again. If a check reports problems, move the folder it
# names (for example results/main_v2_pilot) aside before starting again.
set -o pipefail
cd "$(dirname "$0")"
mkdir -p results
S=results/v2_status.txt
[ "$(id -u)" = 0 ] || { echo "run with: sudo -E -b setsid bash run_v2.sh"; exit 1; }
[ -x build/pqcproxy ] || { echo "build first: make"; exit 1; }
exec 9>/tmp/pqc_run_v2.lock; flock -n 9 || { echo "already running"; exit 1; }
echo "started, progress in native/$S"
exec >>results/v2.log 2>&1 </dev/null
trap 'chown -R "${SUDO_USER:-rvce}" results /tmp/pqc_mnbench 2>/dev/null' EXIT
say() { echo "$(date '+%F %T') $*" | tee -a "$S"; chown "${SUDO_USER:-rvce}" "$S" results/v2.log; }
VENV=${VENV:-$(dirname "$(realpath "$(command -v python3)")")}
export PATH="$VENV:$PATH" PYTHONPATH="$(realpath ../src)"
P="$VENV/python3 -u"
say "pilot started"
$P bench_native.py --pilot && $P bench_native.py --check results/main_v2_pilot || { say "FINISHED: main pilot failed, nothing else started"; exit 1; }
$P bench_threats.py --pilot --only attacks,hsflood --out threats_v2_pilot && $P bench_threats.py --check results/threats_v2_pilot \
    || { say "FINISHED: threat pilot failed, nothing else started"; exit 1; }
$P bench_fattree.py --k 4 --reps 1 --iperf 2 --configs plain,n_kem_cap --out fattree_v2_pilot && $P bench_fattree.py --check results/fattree_v2_pilot/fattree.json \
    || { say "FINISHED: fat-tree pilot failed, nothing else started"; exit 1; }
bad=
say "pilot passed, main benchmark started (the longest part)"
$P bench_native.py && $P bench_native.py --check results/main_v2 || { bad=1; say "main benchmark had problems"; }
say "attacks and connection flood started"
$P bench_threats.py --only attacks,hsflood --out threats_v2 && $P bench_threats.py --check results/threats_v2 || { bad=1; say "threat benchmark had problems"; }
say "fat tree started"
$P bench_fattree.py --reps 10 --out fattree_v2 && $P bench_fattree.py --check results/fattree_v2/fattree.json || { bad=1; say "fat tree had problems"; }
[ -z "$bad" ] && say "FINISHED: everything complete" || say "FINISHED with problems, see results/v2.log"
