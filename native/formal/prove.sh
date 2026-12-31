#!/bin/bash
# Proves every lemma of both models in parallel and checks the negative
# controls. Exit 0 only if every result is the expected one.
#   ./prove.sh           everything (about 4 minutes)
#   ./prove.sh pqsdn     only the signature model (about 20 s)
#   ./prove.sh pqsdn_hybrid   X25519 + ML-KEM: secrecy if one of the two is broken later
#   ./prove.sh pqsdn_psk / pqsdn_bind   the TLS-PSK baseline / the datapath ID binding
# The two well-formedness checks run separately because one takes minutes.
cd "$(dirname "$0")"
export PATH="$(realpath ../../../opt/maude):$PATH"
T=$(realpath ../../../opt/tamarin/tamarin-prover); R=$(mktemp -d); LIMIT=${LIMIT:-1500}
check() { # model
  timeout "$LIMIT" "$T" --derivcheck-timeout=$LIMIT "$1.spthy" +RTS -N2 -RTS >"$R/wf_$1" 2>&1
  if grep -q 'All wellformedness checks were successful' "$R/wf_$1"; then echo "ok   $1 wellformed"
  else echo "FAIL $1 wellformedness (log $R/wf_$1)"; touch "$R/bad"; fi
}
run() { # model lemma expected flag
  local log="$R/$1_$2$4" a=$SECONDS got s=FAIL
  timeout "$LIMIT" "$T" --derivcheck-timeout=0 --prove="$2" $4 "$1.spthy" +RTS -N2 -M${MEM:-6g} -RTS >"$log" 2>&1
  got=$(grep -E "^ *$2 \(" "$log" | tail -1)
  if [[ "$got" == *"$3"* ]]; then s="ok  "; else touch "$R/bad"; fi
  echo "$s $1 ${4:-pinned} ${got:-$2: no result, log $log} [$((SECONDS-a)) s]"
}
L="executable secrecy_switch secrecy_controller agreement_switch agreement_controller rekey_heals"
for m in ${1:-pqsdn pqsdn_kem pqsdn_hybrid pqsdn_psk pqsdn_bind}; do
  check $m &
  if [ $m = pqsdn_psk ]; then   # baseline: no KCI resistance (attack expected), two-sided keys safe
    for l in executable secrecy_controller agreement_controller_both agreement_switch_both; do run $m $l verified "" & done
    for l in agreement_controller_kci agreement_switch_kci; do run $m $l falsified "" & done
    continue
  fi
  if [ $m = pqsdn_bind ]; then  # binding: owner proved, takeover impossible
    for l in executable first_secret unique_switch agreement_controller executable_bind dpid_owner dpid_owner_present; do run $m $l verified "" & done
    run $m takeover falsified "" &
    run $m takeover verified -D=NOBIND &       # negative control: a compromised switch takes over an ID
    run $m dpid_owner falsified -D=NOBIND &
    continue
  fi
  if [ $m = pqsdn_hybrid ]; then   # negative control: without X25519 a later break of ML-KEM is enough
    for l in executable first_secret unique_switch secrecy_switch secrecy_controller agreement_switch agreement_controller; do run $m $l verified "" & done
    for l in secrecy_switch secrecy_controller; do run $m $l falsified -D=NOX & done
    continue
  fi
  for l in $L; do run $m $l verified "" & done
  if [ $m = pqsdn ]; then
    for l in secrecy_switch agreement_switch; do run $m $l falsified -D=NOPIN & done
  else
    for l in first_secret unique_switch; do run $m $l verified "" & done
    run $m attack_without_pin verified -D=NOPIN &
  fi
done
wait
[ ! -e "$R/bad" ]
