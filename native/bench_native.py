"""Mininet benchmark of the native proxies, built on evaluation/mininet_bench.py.

Every n_* configuration runs the same pqcproxy program, so differences between
them come from the protocol. stunnel_l5 is kept as an independent reference.

    sudo -E bash run_native_bench.sh --pilot       short check
    sudo -E bash run_native_bench.sh               full run, 10 repetitions
    unshare -rn python3 bench_native.py --dry      loopback check without root

Every repetition starts fresh proxies and a fresh Ryu, and the configurations follow
each other in a new random order within every repetition (see blocks). The run of
2026-12-19 (results/mininet) instead repeated each configuration ten times in a row on
the same processes. Its results must not be mixed with those of results/main_v2.

Finished experiments are skipped when the same command is started again.
"""
import argparse
import json
import os
import random
import re
import shutil
import sys
import time
import traceback
from pathlib import Path

import psutil

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import evaluation.mininet_bench as mb  # noqa: E402

BIN = HERE / "build" / "pqcproxy"
mb.TLS_PROFILES["stunnel_l5"] = ("MLKEM1024", "ML-DSA-87", False)
# name: (proxy mode, TLS profile for certificates, TLS groups)
NATIVE = {
    "n_classical": ("tls-x509", "tls_classical", "X25519"),
    "n_hybrid": ("tls-x509", "pqtls_hybrid", "X25519MLKEM768"),
    "n_x509": ("tls-x509", "pqtls_l5", "MLKEM1024"),
    "n_x509_chain": ("tls-x509", "pqtls_l5_chain", "MLKEM1024"),
    "n_rpk": ("tls-rpk", None, "MLKEM1024"),
    "n_psk": ("tls-psk", None, "MLKEM1024"),
    "n_sig": ("native", None, None),
    "n_kem": ("native-kem", None, None),
}
# The same channels with DSCP priority on the controller side (used by bench_threats.py).
EXTRA = {}                      # extra controller-side options per configuration
for _b in ("n_kem", "n_rpk"):
    NATIVE[_b + "_prio"] = NATIVE[_b + "_cap"] = NATIVE[_b]
    EXTRA[_b + "_prio"] = ["--priority", "--urgent-rate", "0"]
    EXTRA[_b + "_cap"] = ["--priority"]
VIA = None                      # port of an attacker between the proxies, if any
CONFIGS = ["plain", "stunnel_l5", *(c for c in NATIVE if c not in EXTRA)]
FLOOD = ["plain", "stunnel_l5", "n_rpk", "n_psk", "n_sig", "n_kem"]
TA = ["plain"] + [f"{c}_pad{p}" for c in ("n_rpk", "n_sig") for p in (0, 256, 1024, 2048)]


def ossl(*a):
    mb.sh(f"LD_LIBRARY_PATH={mb.OPENSSL_LIB} {mb.OPENSSL} " + " ".join(map(str, a)))


def start_native(name, work, env):
    base, _, pad = name.partition("_pad")
    mode, profile, groups = NATIVE[base]
    extra, key = {}, os.urandom(48).hex()
    if profile:
        d = mb.make_tls_material(profile, work)
        for role, me, peer in (("ctrl", "srv", "cli"), ("sw", "cli", "srv")):
            extra[role] = ["--key", d / f"{me}.key", "--cert", d / f"{me}.crt", "--ca", d / f"{peer}_ca.crt"]
    elif mode == "tls-psk":         # one key for the switch proxy, known to both sides
        for r in ("ctrl", "sw"):
            (work / f"{r}.psk").write_text(f"sw {key}\n")
            extra[r] = ["--trust", work / f"{r}.psk"]
    else:
        alg = "ML-KEM-1024" if mode in ("native-kem", "native-hybrid") else "ML-DSA-87"
        for r in ("ctrl", "sw"):
            ossl("genpkey -algorithm", alg, "-out", work / f"{r}.key")
            ossl("pkey -pubout -in", work / f"{r}.key", "-out", work / f"{r}.pub")
        for r, peer in (("ctrl", "sw"), ("sw", "ctrl")):
            extra[r] = ["--key", work / f"{r}.key", "--trust", work / f"{peer}.pub"]
    if groups:
        for r in extra:
            extra[r] += ["--groups", groups]

    def cmd(role, listen, connect):
        return [str(x) for x in (BIN, "--role", role, "--mode", mode, "--listen", listen, "--connect", connect,
                                 "--pad", pad or 256, *extra[role],
                                 *(EXTRA.get(base, ()) if role == "ctrl" else ()))]
    ctrl = mb._spawn(cmd("ctrl", f"{mb.CTL_IP}:{mb.PORT_WAN}", f"127.0.0.1:{mb.PORT_RYU}"),
                     work / "ctrl.log", env, ns=True)
    mb._wait_port(mb.CTL_IP, mb.PORT_WAN, ns=True)
    sw = mb._spawn(mb._sw_cmd(cmd("sw", f"127.0.0.1:{mb.PORT_LOCAL}", f"{mb.CTL_IP}:{VIA or mb.PORT_WAN}")),
                   work / "sw.log", env)
    mb._wait_port("127.0.0.1", mb.PORT_LOCAL)
    return mb.Stack(name, f"tcp:127.0.0.1:{mb.PORT_LOCAL}", mb.PORT_WAN, ctrl=[ctrl], sw=[sw])


# A process that outlives its configuration would keep the ports, answer for the next
# configuration and produce plausible but wrong numbers. Every process is therefore
# recorded, removed before the next start, and checked after the start and before the stop.
_children = []
_spawn = mb._spawn


def spawn(*a, **kw):
    p = _spawn(*a, **kw)
    _children.append(p)
    return p


def stop_leftovers():
    for p in _children:
        if p.poll() is None:
            print(f"leftover process removed: {' '.join(map(str, p.args))[:120]}", flush=True)
            p.kill()
            p.wait()
    _children.clear()


def remove_orphans():
    """Processes of an earlier run that was killed. Called once, before anything starts."""
    found = []
    for q in psutil.process_iter(["cmdline"]):
        c = q.info["cmdline"] or []
        line = " ".join(c)
        if c and q.pid != os.getpid() and (c[0] == str(BIN) or (c[0] == str(mb.STUNNEL) and str(mb.WORK) in line) or
                                           ("ryu-manager" in line and str(mb.ROOT) in line and str(mb.PORT_RYU) in c)):
            print(f"process of an earlier run removed: {line[:120]}", flush=True)
            q.kill()
            found.append(q)
    _, alive = psutil.wait_procs(found, timeout=10)
    assert not alive, f"cannot remove {alive}"


def require_alive(st):
    dead = [f"{' '.join(map(str, p.args))[:100]} (exit code {p.poll()})" for p in st.ctrl + st.sw if p.poll() is not None]
    if dead:
        raise RuntimeError(f"{st.name}: process ended unexpectedly: {dead}")


_start_stack = mb.start_stack


def start_stack(name, no_aesni=False):
    stop_leftovers()
    try:
        if name.partition("_pad")[0] not in NATIVE:
            st = _start_stack(name, no_aesni)
        else:
            work = mb.WORK / name
            shutil.rmtree(work, ignore_errors=True)
            work.mkdir(parents=True)
            ryu = mb.start_ryu(work)
            st = start_native(name, work, {})
            st.ctrl.insert(0, ryu)
        require_alive(st)
    except BaseException:
        stop_leftovers()
        raise
    stop = st.stop

    def checked_stop():
        try:
            require_alive(st)               # the measurement is void if one of them died
        finally:
            stop()
    st.stop = checked_stop
    return st


mb._spawn, mb.start_stack = spawn, start_stack


def blocks(reps, configs, one, seed, name=None):
    """Each repetition runs every configuration once, with fresh processes and in a new order.

    A failed configuration is repeated once, as a whole, and marked in its rows. With a
    name, finished rows are kept in NAME.partial.json and a restart continues there."""
    part = mb.RESULTS / f"{name}.partial.json" if name else None
    rows = json.loads(part.read_text()) if part and part.exists() else []
    done, nets, make = {(r["rep"], r["config"]) for r in rows}, {}, mb.Net

    def drop():
        for net in list(nets.values()):
            try:
                net.really_stop()
            except Exception:
                traceback.print_exc()
        nets.clear()

    def shared(n, hosts=0):                 # building the switches again would add nothing but time
        if (n, hosts) not in nets:
            drop()
            net = nets[n, hosts] = make(n, hosts)
            net.really_stop, net.stop = net.stop, lambda: net.disconnect()
        return nets[n, hosts]
    mb.Net = shared
    try:
        for rep in range(reps):
            order = random.Random(seed * 1000 + rep).sample(configs, len(configs))
            for i, cfg in enumerate(order):
                if (rep, cfg) in done:
                    continue
                for attempt in (0, 1):
                    try:
                        new = one(cfg, rep)
                        break
                    except Exception:
                        traceback.print_exc()
                        stop_leftovers()
                        mb.set_wan(0, 0)
                        drop()
                        if attempt:
                            raise
                        print(f"RETRY {name} {cfg} rep={rep}", flush=True)
                rows += [{**r, "rep": rep, "order": i, "retried": bool(attempt)} for r in new]
                if part:
                    tmp = part.with_suffix(".tmp")
                    tmp.write_text(json.dumps(rows))
                    tmp.replace(part)
    finally:
        mb.Net = make
        drop()
    return rows


def dry():
    """Run the instrumented-client experiments on loopback inside unshare -rn."""
    import evaluation.channel_bench as cb
    mb.CTL_IP = "127.0.0.2"
    spawn, wait = mb._spawn, mb._wait_port
    mb._spawn = lambda cmd, log, env=None, ns=False: spawn(cmd, log, env, ns=False)
    mb._wait_port = lambda h, p, ns=False, timeout=30: wait(h, p, False, timeout)
    mb.set_wan = lambda rtt, loss: cb.set_wan(rtt, loss, port=mb.PORT_WAN)
    mb.WORK = Path("/tmp") / f"pqc_native_dry_{os.getuid()}"
    mb.READY_LOG = mb.WORK / "ready.log"
    mb.WORK.mkdir(parents=True, exist_ok=True)
    cb.netns_setup()
    rows = mb.exp_rtt_emu(CONFIGS, 1, 5, [(50, 0)]) + mb.exp_storm_emu(CONFIGS, 1, [40], 2)
    rows += blocks(2, ["n_psk", "n_kem"], lambda c, r: mb.exp_storm_emu([c], 1, [20], 2) + mb.exp_arrival_emu([c], 1, 10, [30], 2, r), 1)
    assert [r["rep"] for r in rows[-8:]] == [0] * 4 + [1] * 4
    for c in ("n_rpk_pad2048", "n_sig_pad0"):
        st = start_stack(c)
        t = mb._emu_connect_many(st, 2, 30, concurrent=False)
        st.stop()
        assert all(x is not None for x in t), c
    assert all(r["failures"] == 0 for r in rows), rows
    print("DRY RUN PASSED")


def check(d):
    """Problems that make a run unusable. Unfavourable results are not problems."""
    load, bad = lambda n: json.loads((Path(d) / f"{n}.json").read_text()), []
    for n in ("rtt_loss", "storm", "storm_emu", "arrival_emu"):
        bad += [(n, r["config"], r["failures"]) for r in load(n) if r["failures"]]
    bad += [("wire", r["config"]) for r in load("wire") if r["bytes_up"] < 100]
    bad += [("flood", r["config"], r["rate"], r["delivered"], r["sent"]) for r in load("flood")
            if r["rate"] <= 1000 and r["delivered"] < 0.95 * r["sent"]]
    bad += [("traffic analysis", r["config"], r["matched"]) for r in load("traffic_analysis") if r["matched"] < 0.95 * r["sent"]]
    for n in ("wire", "rtt_loss", "storm", "storm_emu", "arrival_emu", "flood"):     # the design itself
        rows = load(n)
        if missing := set(FLOOD if n == "flood" else CONFIGS) - {r["config"] for r in rows}:
            bad.append((n, "missing", sorted(missing)))
        if retried := {(r["config"], r["rep"]) for r in rows if r["retried"]}:
            print(f"note: {n} repeated after a failure: {sorted(retried)}")
        cells = {}
        for r in rows:
            k = r["config"], r.get("rtt_ms"), r.get("loss_pct"), r.get("n_switches"), r.get("rate")
            cells.setdefault(k, []).append(r["rep"])
        if len({tuple(sorted(v)) for v in cells.values()}) != 1 or any(len(set(v)) != len(v) for v in cells.values()):
            bad.append((n, "unequal or repeated repetitions"))
    print("problems:", bad if bad else "none")
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pilot", action="store_true")
    ap.add_argument("--dry", action="store_true")
    ap.add_argument("--check")
    ap.add_argument("--reps", type=int, default=10)
    a = ap.parse_args()
    if a.check:
        sys.exit(bool(check(a.check)))
    if a.dry:
        return dry()
    if os.geteuid() != 0:
        sys.exit("run as root through run_native_bench.sh")
    p, reps = a.pilot, 2 if a.pilot else a.reps
    mb.RESULTS = HERE / "results" / ("main_v2_pilot" if p else "main_v2")
    mb.RESULTS.mkdir(parents=True, exist_ok=True)
    mb.WORK.mkdir(parents=True, exist_ok=True)
    grid = ([(0, 0), (50, 0), (50, 1)] if p else
            [(0, 0), (2, 0), (10, 0), (50, 0), (100, 0), (10, 1), (10, 2), (50, 1), (50, 2)])
    sizes = [20, 80] if p else [20, 45, 80, 125]
    n_conn, rates = (5, [10, 90]) if p else (20, [10, 30, 60, 90])
    loads = [300, 1000] if p else [300, 1000, 2000]
    exps = {
        "wire": lambda: blocks(reps, CONFIGS, lambda c, r: mb.exp_wire([c], 1), 1, "wire"),
        "rtt_loss": lambda: blocks(reps, CONFIGS, lambda c, r: mb.exp_rtt_emu([c], 1, n_conn, grid), 2, "rtt_loss"),
        "storm": lambda: [x for n in sizes for x in blocks(reps, CONFIGS, lambda c, r: mb.exp_storm([c], 1, [n], 2), n, f"storm_{n}")],
        # Twice the repetitions: a lost connection request costs a whole second here.
        "storm_emu": lambda: [x for n in sizes for x in blocks(2 * reps, CONFIGS, lambda c, r: mb.exp_storm_emu([c], 1, [n], 2), n, f"storm_emu_{n}")],
        "arrival_emu": lambda: blocks(reps, CONFIGS, lambda c, r: mb.exp_arrival_emu([c], 1, 60, rates, 2, r), 3, "arrival_emu"),
        "flood": lambda: blocks(reps, FLOOD, lambda c, r: mb.exp_flood(1, loads, 5 if p else 10, [False], configs=[c]), 4, "flood"),
        "traffic_analysis": lambda: mb.exp_ta(TA, 300 if p else 1500, 0.02),
    }
    meta_path = mb.RESULTS / "meta.json"
    meta = json.loads(meta_path.read_text()) if meta_path.exists() else {"pilot": p, "reps": reps, "minutes": {}}
    sha = mb.sh(f"sha256sum {BIN}").stdout.split()[0]
    if meta.setdefault("proxy_sha256", sha) != sha:
        sys.exit(f"{mb.RESULTS} comes from another build of the proxy, move it aside first")
    meta["cpu_flags"] = sorted(f for f in {"aes", "pclmulqdq", "avx2"} if f in Path("/proc/cpuinfo").read_text().split())
    meta_path.write_text(json.dumps(meta, indent=1))     # binds partial results to this build
    failed = []
    remove_orphans()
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
                stop_leftovers()
                mb.set_wan(0, 0)
            meta["failed"] = failed
            meta_path.write_text(json.dumps(meta, indent=1))
    finally:
        mb.set_wan(0, 0)
        mb.wan_teardown()
        mb.sh("mn -c", check=False)
    print("FAILED: " + ", ".join(failed) if failed else "ALL EXPERIMENTS FINISHED", flush=True)
    sys.exit(bool(failed))


if __name__ == "__main__":
    main()
