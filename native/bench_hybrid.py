"""Hybrid key exchange (ANALYSIS_PLAN.md, "Hybrid experiment"): native-hybrid against native-kem
and against TLS 1.3 with hybrid groups, with the methods of bench_native.py (Ryu).

run as root:  sudo -E -b setsid bash run_hybrid_onos.sh       (pilot: --pilot)
"""
import argparse
import json
import os
import re
import sys
import time
import traceback

import bench_native as bn
from bench_native import mb

P384, X768 = "SecP384r1MLKEM1024", "X25519MLKEM768"
bn.NATIVE.update({
    "n_hyb": ("native-hybrid", None, None),              # X25519 + ML-KEM-1024
    "n_psk_h": ("tls-psk", None, P384),                  # the only standard hybrid group of level 5
    "n_psk_h768": ("tls-psk", None, X768),               # faster curve, lower ML-KEM level: favours TLS
    "n_rpk_h": ("tls-rpk", None, P384),
    "n_x509_h": ("tls-x509", "pqtls_l5", P384),
})
CONFIGS = ["plain", "n_kem", "n_hyb", "n_psk", "n_psk_h", "n_psk_h768", "n_rpk", "n_rpk_h", "n_x509_h"]


def run(folder, exps, meta_extra):
    """Run the experiments that have no result file yet, bound to one build of the proxy."""
    mb.RESULTS = bn.HERE / "results" / folder
    mb.RESULTS.mkdir(parents=True, exist_ok=True)
    mb.WORK.mkdir(parents=True, exist_ok=True)
    path = mb.RESULTS / "meta.json"
    meta = json.loads(path.read_text()) if path.exists() else {"minutes": {}}
    sha = mb.sh(f"sha256sum {bn.BIN}").stdout.split()[0]
    if meta.setdefault("proxy_sha256", sha) != sha:
        sys.exit(f"{mb.RESULTS} comes from another build of the proxy, move it aside first")
    meta.update(meta_extra)
    path.write_text(json.dumps(meta, indent=1))
    failed = []
    bn.remove_orphans()
    mb.sh("mn -c", check=False)
    mb.wan_setup()
    try:
        for name, fn in exps.items():
            if (mb.RESULTS / f"{name}.json").exists():
                print(f"skip {name}: already done", flush=True)
                continue
            t = time.time()
            try:
                mb.save(name, fn())
                for f in mb.RESULTS.glob("*.partial.json"):
                    if re.fullmatch(name + r"(_\d+)?\.partial\.json", f.name):
                        f.unlink()
                meta["minutes"][name] = round((time.time() - t) / 60, 1)
            except Exception:
                traceback.print_exc()
                failed.append(name)
                bn.stop_leftovers()
                mb.set_wan(0, 0)
            path.write_text(json.dumps({**meta, "failed": failed}, indent=1))
    finally:
        bn.stop_leftovers()
        mb.wan_teardown()
        mb.sh("mn -c", check=False)
    print("FAILED: " + ", ".join(failed) if failed else "ALL EXPERIMENTS FINISHED", flush=True)
    sys.exit(bool(failed))


def cells_complete(rows, configs, keys):
    """Problems of the design: missing configurations, unequal or repeated repetitions."""
    bad, cells = [], {}
    if missing := set(configs) - {r["config"] for r in rows}:
        bad.append(("missing", sorted(missing)))
    for r in rows:
        cells.setdefault((r["config"], *(r.get(k) for k in keys)), []).append(r["rep"])
    if len({tuple(sorted(v)) for v in cells.values()}) != 1 or any(len(set(v)) != len(v) for v in cells.values()):
        bad.append("unequal or repeated repetitions")
    return bad


def check(d):
    bad = []
    for n in ("wire", "rtt_loss", "storm", "storm_emu"):
        rows = json.loads((bn.Path(d) / f"{n}.json").read_text())
        bad += [(n, r["config"], r["rep"], r["failures"]) for r in rows if r.get("failures")]
        bad += [(n, x) for x in cells_complete(rows, CONFIGS, ("rtt_ms", "loss_pct", "n_switches"))]
        if n == "wire":
            bad += [(n, r["config"]) for r in rows if r["bytes_up"] < 100]
        if retried := sorted({(r["config"], r["rep"]) for r in rows if r["retried"]}):
            print(f"note: {n} repeated after a failure: {retried}")
    print("problems:", bad or "none")
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pilot", action="store_true")
    ap.add_argument("--check")
    a = ap.parse_args()
    if a.check:
        sys.exit(bool(check(a.check)))
    if os.geteuid() != 0:
        sys.exit("run as root through run_hybrid_onos.sh")
    p, reps = a.pilot, 1 if a.pilot else 10
    grid = [(50, 0)] if p else [(0, 0), (2, 0), (10, 0), (50, 0), (100, 0), (10, 1), (10, 2), (50, 1), (50, 2)]
    sizes, n_conn = ([20], 3) if p else ([20, 45, 80, 125], 20)
    one = lambda f: (lambda c, r: f(c))
    run("hybrid_pilot" if p else "hybrid", {
        "wire": lambda: bn.blocks(reps, CONFIGS, one(lambda c: mb.exp_wire([c], 1)), 201, "wire"),
        "rtt_loss": lambda: bn.blocks(reps, CONFIGS, one(lambda c: mb.exp_rtt_emu([c], 1, n_conn, grid)), 202, "rtt_loss"),
        "storm": lambda: [x for n in sizes for x in bn.blocks(reps, CONFIGS, one(lambda c: mb.exp_storm([c], 1, [n], 2)), 300 + n, f"storm_{n}")],
        "storm_emu": lambda: [x for n in sizes for x in bn.blocks(reps if p else 2 * reps, CONFIGS, one(lambda c: mb.exp_storm_emu([c], 1, [n], 2)), 500 + n, f"storm_emu_{n}")],
    }, {"pilot": p, "reps": reps, "sizes": sizes, "configs": CONFIGS})


if __name__ == "__main__":
    main()
