# Analysis plan for the run main_v2 / threats_v2 / fattree_v2

Written 2026-12-20, before these data were collected. Changes after that date must be
listed at the end and reported as exploratory in the paper.

**Why a new run.** (1) TLS 1.3 with an external pre-shared key and ML-KEM-1024 (`n_psk`)
was missing as a baseline, although both sides know each other in advance. (2) The run of
2026-12-19 repeated each configuration ten times in a row on the same processes, while the
paper says that every repetition used fresh processes and alternating configurations.
(3) The fat-tree test had too few repetitions to show equivalence.

**Design.** Every repetition starts new proxies and a new Ryu. Within a repetition the
configurations follow each other in a new random order. Exceptions: the 20 trials of the
live attacks run one after another on one set of processes per configuration, the traffic
analysis is a single run, and the switches of Mininet stay in place between repetitions. The repetition is the unit of
analysis and contributes one value. 10 repetitions, 20 for the time of a mass reconnection,
20 trials per live attack. All parts use one build (its hash is in each meta.json). The
DSCP experiment (dscp_v2) is not repeated, its configurations already alternated.

**Comparisons**, each family corrected with Holm, two-sided, 5%:
- `n_kem` and `n_sig` against `n_rpk`, `n_psk` and `n_x509`: registration time, CPU time of
  a mass reconnection on each side, registration time during arrivals (Welch, means).
- Time until all switches are back: **Mann-Whitney is the planned test**, for `n_kem`
  against `n_rpk` and `n_psk`, because single lost connection requests cost one second and
  dominate the mean. This was learned from the old data, and is tested on new data only.
- Flow setup latency at 300 and 1000 flows/s: equivalence of `n_kem` with `n_rpk` and
  `n_psk` within 0.1 ms (two one-sided tests).
- Connection flood at 1000/s without rate limit: CPU of `n_kem`, `n_sig`, `n_psk` against `n_rpk`,
  and of `n_kem` against `n_psk`.
- Fat tree: as before, margins 0.05 ms and 1 Mb/s.

**Reporting.** All results are reported, including those where `n_psk` is better. It is
expected to send fewer bytes than `n_kem`.

**Failures.** If a process dies or a start fails, the whole configuration of that repetition is
measured again once and marked (`retried`). Retries are reported. A mass reconnection that
never completes counts as slower than all others in the rank test.

## Changes after data collection
None so far.
- 2026-12-22, after the verification (VERIFICATION_2026-12-22.md), before any new data:
  DSCP (dscp_v2) used build 566e8692, all other parts 5f158ca2. DSCP, live attacks and the
  flood rates ran in a fixed order. analyze.py uses the per-repetition median where this plan
  says means (same conclusions with means). Holm is applied to bullet 1 as ONE family of 102
  tests, as written above, not the four families of analyze.py. Exploratory, not confirmatory:
  flood p50 Welch tests, registration under flood against none, all DSCP tests, the scaling
  model, the Fisher test of stalled mass reconnections.

- 2026-12-31, correction: "same conclusions with means" above is not fully true. With means, 3 of
  the 102 tests, all n_kem against n_psk, lose significance after Holm: registration during arrival
  at 10 and 30 per second (p 0.07 each) and switch-side CPU at 20 switches (p 0.06, through the
  shared family). The other 99 keep their outcome.

## Burst experiment (written 2026-12-22, before its data)
**Why.** In storm_emu at 125 switches n_kem stalled for about 1 s in 7 of 20 repetitions,
n_psk in 4, n_classical in 4, the others never. A loopback check (results/burst_loopback/,
burst_check.py) tied every stall to kernel ListenOverflows: Ryu listens with eventlet's
default backlog of 50, the fastest handshakes overflow it, and TCP retries after 1 s. With
`--upstream-window 32` on the controller-side proxy: 0/80 stalled repetitions against 10/80,
same median. The proxy build changed (gate and --bind added, both off by default).
**Design.** bench_burst.py: storm_emu method (fresh processes and new random order every
repetition, instrumented switches, 2 ms RTT), 20 repetitions, 45, 80 and 125 switches,
configs plain, n_rpk, n_kem, n_kem_gate, n_psk, n_psk_gate, n_classical, n_classical_gate,
window fixed at 32. ListenOverflows in the controller namespace recorded per repetition.
**Tests**, two-sided, 5%, one Holm family per measure across sizes and the three pairs
(X against X_gate, for n_kem, n_psk, n_classical):
1. Stalled repetitions (all_ready above 900 ms): Fisher's exact test.
2. Time until all switches are back: Mann-Whitney (never completed = slowest).
3. Median registration time: equivalence of X_gate with X within 5 ms (TOST, Welch),
   i.e. the gate costs no time when nothing overflows.
4. Controller CPU: Welch, reported with the 10 ms resolution.
Repeated for the record, not tested: n_kem_gate against n_rpk and n_psk with the planned
Mann-Whitney of the main plan. All results are reported.

## DPID binding experiment (written 2026-12-22, before its data)
**Why.** CVE-2018-1000155: a controller trusts the datapath ID in FEATURES_REPLY. ONOS checks
it against the TLS certificate (fail-open when nothing is configured). `--bind` does it in the
controller-side proxy, fail-closed, for an unmodified controller.
**Design.** Real Ryu (simple_switch_13 plus a probe of connected datapaths), victim and
attacker switch each behind its own switch-side proxy with its own key, both keys trusted.
The attacker announces the victim's datapath ID. 20 trials per mode (native-kem, tls-psk,
tls-rpk) without and with --bind. Outcomes per trial: attacker registered under the victim's
ID, victim disconnected, attacker receives messages meant for the victim. Report counts with
exact 95% intervals; no hypothesis test is needed for 0 against 20.
- 2026-12-22 19:15, before looking at any burst data: the DPID experiment (loopback, real Ryu)
  was still running for about 30-40 s after the main burst run started at 19:13:38 and was then
  stopped. Repetition 0 at 45 switches may have shared the CPU with it. Sensitivity check:
  every burst result is also computed without repetition 0 of 45 switches. The DPID experiment
  is rerun in full after the burst run; its 90 trials from before are kept apart in
  results/dpid_run.log (not used).

## Key-theft experiment (written 2026-12-22, before its data)
**Why.** The answer to "why not TLS-PSK" is a security property: with native-kem (and tls-rpk)
the controller side stores no secret of any switch. Shown live, not only argued.
**Design.** bench_keytheft.py, loopback, real Ryu (ready_probe). The attacker holds every file of
the controller-side proxy and nothing of any switch. Goal A: be registered by the real controller
as switch a. Goal B: be accepted as the controller by switch a. native-kem attacker: test build
with --attack-claim-id (claims switch a's identity with the stolen controller key and ignores
its own failed checks, the strongest attacker the proxy code allows); tls-psk: stock build with
the stolen key line; tls-rpk: stock build with the stolen controller key (best stock attempt,
it cannot claim another raw key; the formal model covers the general case). A legitimate
connection of switch a in every trial is the control. 20 trials per mode, fresh processes and keys,
random mode order per trial.
**Expected and reported either way:** goal B succeeds in every mode (a stolen controller key
always allows posing as the controller); goal A succeeds only for tls-psk. Counts with exact
95% intervals, no test.

## Hybrid experiment (written 2026-12-22, before its data)
**Why.** native-kem relies on lattices only. `native-hybrid` (suite 3) adds X25519 to the ephemeral
exchange of the handshake and of every rekeying, so a recorded session stays secret unless both
problems fall (formal/pqsdn_hybrid.spthy). Authentication still rests on ML-KEM alone.
**Design.** bench_hybrid.py, Ryu, methods of bench_native.py (fresh processes, new random order in
every repetition). Configurations: plain, n_kem, n_hyb, n_psk, n_rpk, and TLS 1.3 with hybrid groups:
n_psk_h, n_rpk_h, n_x509_h with SecP384r1MLKEM1024 (the standard hybrid group of level 5) and
n_psk_h768 with X25519MLKEM768. P-384 is slower than X25519, so n_psk_h alone would favour
native-hybrid through the choice of the curve. n_psk_h768 favours TLS (faster curve AND smaller
ML-KEM) and is always reported next to it. wire, rtt_loss and storm 10 repetitions, storm_emu 20,
20 to 125 switches. New build, so all comparisons stay inside this run; main_v2 is not mixed in.
**Tests**, two-sided, 5%, pairs n_hyb against n_kem, n_psk_h, n_psk_h768 and n_rpk_h, one Holm
family per measure across pairs and sizes:
1. CPU time of the controller side and of the switch-side proxy in storm: Welch.
2. Time until all switches are back in storm_emu: Mann-Whitney (never completed = slowest).
3. Median registration time in rtt_loss without loss: Welch, and equivalence of n_hyb with n_kem
   within 5 ms (TOST).
Descriptive: bytes, registration with loss, n_x509_h, n_psk and n_rpk.

**Interruption (noted 2026-12-29, before the remaining data and before any planned test).** The run
started on 2026-12-28 at 15:21 and was stopped by hand at 16:59:38, for reasons unrelated to the
results. wire, rtt_loss and storm were complete, storm_emu had 34 of 720 rows (20 switches,
repetitions 0 to 3). The measurement in progress was lost and is repeated. The rest, and all of the
ONOS experiment, runs after a restart with the same build (0cf23f0e) and the same random orders.
Preliminary registration times without delay (about 6 repetitions) had been looked at during the
run. The design and the tests were not changed.

## ONOS experiment (written 2026-12-22, before its data; pilots with one trial had been seen)
**Why.** Everything else uses Ryu. ONOS 2.7.0 (Java, multi-threaded) tests whether the proxies work
with a second unmodified controller. It is not a comparison of ONOS with Ryu.
**Design.** bench_onos.py. (a) compat: three real Open vSwitch switches with a host each, 10
repetitions, registration and all-pairs ping. (b) storm: instrumented switches, 45 and 125, 20
repetitions, configurations plain, n_kem, n_hyb, n_psk, n_rpk in random order on one ONOS per
repetition, four warm-up rounds for the Java compiler. The same
switches reconnect in every round, after ONOS has marked them as disconnected. The CPU time of the controller-side proxy
and of ONOS are recorded separately. (c) dpid: 20 trials for each of native-kem, tls-psk, tls-rpk,
without and with --bind, victim first and attacker first. An operator rule for the victim's datapath
ID is sent through the REST interface and we record who receives it.
**Tests**, two-sided, 5%, one Holm family per measure across sizes and the pairs n_kem and n_hyb
against n_psk and n_rpk: CPU time of the controller-side proxy and of the switch-side proxy (paired
t-test within repetitions, since the configurations share one ONOS).
Descriptive: CPU time of ONOS and the total, time until all switches are back (expected to be
dominated by ONOS). compat and dpid: counts with exact 95% intervals, no test.
**Pilot observations.** ONOS refuses a second connection with a datapath ID that is connected, so
the takeover seen with Ryu was not expected with the victim first; it is expected with the
attacker first. Both orders are reported.
