"""Mass reconnection with and without the upstream gate (--upstream-window), plan in
ANALYSIS_PLAN.md section "Burst experiment". Same method as storm_emu in bench_native.py:
fresh Ryu and proxies for every repetition, new random order per repetition, instrumented
switches, 2 ms RTT. Each row also holds the rise of the kernel counters ListenOverflows and
ListenDrops in the controller namespace during the repetition.

run as root:  sudo -E -b setsid bash run_burst.sh       (pilot: --pilot)
"""
import argparse
import json
import os
import sys
import time

import bench_native as bn
from bench_native import mb

WINDOW = 32                                  # fixed before the run, below Ryu's backlog of 50
for base in ("n_kem", "n_psk", "n_classical"):
    bn.NATIVE[base + "_gate"] = bn.NATIVE[base]
    bn.EXTRA[base + "_gate"] = ["--upstream-window", str(WINDOW)]
CONFIGS = ["plain", "n_rpk", "n_kem", "n_kem_gate", "n_psk", "n_psk_gate", "n_classical", "n_classical_gate"]


DRY = False


def counters():
    out = (open("/proc/net/netstat").read() if DRY else
           mb.sh(f"ip netns exec {mb.NS} cat /proc/net/netstat").stdout).splitlines()
    for h, v in zip(out[::2], out[1::2]):
        if h.startswith("TcpExt:"):
            d = dict(zip(h.split()[1:], map(int, v.split()[1:])))
            return d["ListenOverflows"], d["ListenDrops"]
    raise RuntimeError("no TcpExt counters")


def one(n):
    def run(cfg, rep):
        o0, d0 = counters()
        rows = mb.exp_storm_emu([cfg], 1, [n], 2)
        o1, d1 = counters()
        for r in rows:
            r.update(listen_overflows=o1 - o0, listen_drops=d1 - d0, window=WINDOW if cfg.endswith("_gate") else 0)
        return rows
    return run


def check(path):
    rows, bad = json.load(open(path)), []
    bad += [(r["config"], r["n_switches"], r["rep"], r["failures"]) for r in rows if r["failures"]]
    if missing := set(CONFIGS) - {r["config"] for r in rows}:
        bad.append(("missing", sorted(missing)))
    cells = {}
    for r in rows:
        cells.setdefault((r["config"], r["n_switches"]), []).append(r["rep"])
    if len({tuple(sorted(v)) for v in cells.values()}) != 1:
        bad.append("unequal repetitions")
    if retried := sorted({(r["config"], r["n_switches"], r["rep"]) for r in rows if r["retried"]}):
        print("note: repeated after a failure:", retried)
    print("problems:", bad or "none")
    return bad


def dry(reps):
    """The same code on loopback in a user namespace (no root); netem works there."""
    global DRY
    import evaluation.channel_bench as cb
    from pathlib import Path
    DRY = True
    mb.CTL_IP = "127.0.0.2"
    spawn, wait = mb._spawn, mb._wait_port
    mb._spawn = lambda cmd, log, env=None, ns=False: spawn(cmd, log, env, ns=False)
    mb._wait_port = lambda h, p, ns=False, timeout=30: wait(h, p, False, timeout)
    mb.set_wan = lambda rtt, loss: cb.set_wan(rtt, loss, port=mb.PORT_WAN)
    mb.WORK = Path("/tmp") / f"pqc_burst_dry_{os.getuid()}"
    mb.READY_LOG = mb.WORK / "ready.log"
    mb.WORK.mkdir(parents=True, exist_ok=True)
    cb.netns_setup()
    rows = bn.blocks(reps, CONFIGS, one(125), 175)
    for r in rows:
        print(f"DRY {r['config']:17s} rep={r['rep']} all_ready={r['all_ready_ms'] and round(r['all_ready_ms'])} "
              f"fail={r['failures']} overflows={r['listen_overflows']} ctrl_cpu={r['ctrl_cpu_s']:.2f}")
    assert all(r["failures"] == 0 for r in rows), "failures"
    assert {r["config"] for r in rows} == set(CONFIGS)
    print("DRY RUN PASSED")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pilot", action="store_true")
    ap.add_argument("--check")
    ap.add_argument("--dry", type=int, metavar="REPS",
                    help="loopback test inside: unshare -rn python3 bench_burst.py --dry 2")
    a = ap.parse_args()
    if a.check:
        sys.exit(bool(check(a.check)))
    if a.dry:
        return dry(a.dry)
    if os.geteuid() != 0:
        sys.exit("run as root through run_burst.sh")
    reps, sizes = (2, [125]) if a.pilot else (20, [45, 80, 125])
    mb.RESULTS = bn.HERE / "results" / ("burst_pilot" if a.pilot else "burst")
    mb.RESULTS.mkdir(parents=True, exist_ok=True)
    mb.WORK.mkdir(parents=True, exist_ok=True)
    if (mb.RESULTS / "burst.json").exists():
        sys.exit(f"{mb.RESULTS}/burst.json exists, move it aside first")
    sha = mb.sh(f"sha256sum {bn.BIN}").stdout.split()[0]
    meta_path = mb.RESULTS / "meta.json"
    meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
    if meta.setdefault("proxy_sha256", sha) != sha:
        sys.exit(f"{mb.RESULTS} comes from another build of the proxy, move it aside first")
    meta.update(pilot=a.pilot, reps=reps, sizes=sizes, window=WINDOW, configs=CONFIGS)
    meta_path.write_text(json.dumps(meta, indent=1))
    bn.remove_orphans()
    mb.sh("mn -c", check=False)
    mb.wan_setup()
    t = time.time()
    try:
        rows = [x for n in sizes for x in bn.blocks(reps, CONFIGS, one(n), 50 + n, f"burst_{n}")]
        mb.save("burst", rows)
        for f in mb.RESULTS.glob("burst_*.partial.json"):
            f.unlink()
    finally:
        mb.wan_teardown()
        bn.stop_leftovers()
    meta["minutes"] = round((time.time() - t) / 60, 1)
    meta_path.write_text(json.dumps(meta, indent=1))
    print("BURST FINISHED", flush=True)


if __name__ == "__main__":
    main()
