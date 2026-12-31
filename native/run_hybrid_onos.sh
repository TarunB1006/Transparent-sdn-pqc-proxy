#!/bin/bash
# Hybrid key exchange on Ryu (about 2 h) and ONOS as a second controller (about 1.5 to 2 h), after
# pilots with automatic checks (about 10 min). Plans in ANALYSIS_PLAN.md. One password prompt,
# keeps going in the background even if the terminal is closed:
#     sudo -E -b setsid bash run_hybrid_onos.sh
# Progress: results/hybrid_onos_status.txt. Starting it again continues after the last finished part.
# Nothing else should run on the VM meanwhile.
set -o pipefail
cd "$(dirname "$0")"
mkdir -p results
S=results/hybrid_onos_status.txt
[ "$(id -u)" = 0 ] || { echo "run with: sudo -E -b setsid bash run_hybrid_onos.sh"; exit 1; }
[ -x build/pqcproxy ] || { echo "build first: make"; exit 1; }
[ -x ../../opt/jdk11/bin/java ] && [ -x ../../opt/onos/bin/onos-service ] || { echo "ONOS or JDK missing in opt/"; exit 1; }
exec 9>/tmp/pqc_run_hybrid_onos.lock; flock -n 9 || { echo "already running"; exit 1; }
echo "started, progress in native/$S"
exec >>results/hybrid_onos.log 2>&1 </dev/null
trap 'chown -R "${SUDO_USER:-rvce}" results /tmp/pqc_mnbench 2>/dev/null' EXIT
say() { echo "$(date '+%F %T') $*" | tee -a "$S"; chown "${SUDO_USER:-rvce}" "$S" results/hybrid_onos.log; }
VENV=${VENV:-$(dirname "$(realpath "$(command -v python3)")")}
export PATH="$VENV:$PATH" PYTHONPATH="$(realpath ../src)"
P="$VENV/python3 -u"
bad=; ok_onos=1
say "pilots started"
$P bench_hybrid.py --pilot && $P bench_hybrid.py --check results/hybrid_pilot || { say "FINISHED: hybrid pilot failed, nothing else started"; exit 1; }
$P bench_onos.py --pilot && $P bench_onos.py --check results/onos_pilot || { ok_onos=; bad=1; say "ONOS pilot failed, ONOS is skipped"; }
say "hybrid experiment started (about 2 h)"
$P bench_hybrid.py && $P bench_hybrid.py --check results/hybrid || { bad=1; say "hybrid experiment had problems"; }
if [ -n "$ok_onos" ]; then
    say "ONOS experiment started (1.5 to 2 h)"
    $P bench_onos.py && $P bench_onos.py --check results/onos || { bad=1; say "ONOS experiment had problems"; }
fi
[ -z "$bad" ] && say "FINISHED: everything complete" || say "FINISHED with problems, see results/hybrid_onos.log"
