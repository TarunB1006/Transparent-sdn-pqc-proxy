"""DPID binding experiment (ANALYSIS_PLAN.md, "DPID binding experiment"), loopback, no root.

Real Ryu (simple_switch_13 + DPSet, evaluation/ryu_apps/dpid_probe.py). A victim switch and
an attacker switch, each behind its own switch-side proxy with its own key; the
controller-side proxy trusts both keys. The attacker is authorized but compromised: it
announces the victim's datapath ID. Fresh processes and keys for every trial, modes and
with/without --bind in a new random order per trial.

usage: python3 bench_dpid.py [--trials 20]       -> results/dpid/dpid.json
"""
import argparse
import asyncio
import hashlib
import json
import os
import random
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
from evaluation import mininet_bench as mb          # noqa: E402
from evaluation.channel_bench import EmuSwitch      # noqa: E402

BIN = HERE / "build" / "pqcproxy"
VICTIM, OWN = 0x1, 0x2          # victim's datapath ID, the attacker's own one
MODES = ["native-kem", "tls-psk", "tls-rpk"]


def ossl(*a):
    return subprocess.run([str(mb.OPENSSL), *map(str, a)], check=True, capture_output=True,
                          env={**os.environ, "LD_LIBRARY_PATH": str(mb.OPENSSL_LIB)}).stdout


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, t=20):
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open")


def material(w, mode):
    """Keys for controller, victim (a) and attacker (b); returns per-role options and key IDs."""
    if mode == "tls-psk":
        k = {n: os.urandom(48).hex() for n in ("a", "b")}
        (w / "ctrl.trust").write_text("".join(f"{n} {k[n]}\n" for n in k))
        for n in k:
            (w / f"{n}.trust").write_text(f"{n} {k[n]}\n")
        opts = {r: ["--trust", w / f"{r}.trust"] for r in ("ctrl", "a", "b")}
        return opts, {"a": "a", "b": "b"}
    alg, raw = ("ML-KEM-1024", 1568) if mode == "native-kem" else ("ML-DSA-87", 2592)
    ids = {}
    for n in ("ctrl", "a", "b"):
        ossl("genpkey", "-algorithm", alg, "-out", w / f"{n}.key")
        ossl("pkey", "-pubout", "-in", w / f"{n}.key", "-out", w / f"{n}.pub")
        der = ossl("pkey", "-pubin", "-in", w / f"{n}.pub", "-outform", "DER")
        ids[n] = hashlib.sha256(der[-raw:]).hexdigest()
    (w / "ctrl.trust").write_text((w / "a.pub").read_text() + (w / "b.pub").read_text())
    opts = {"ctrl": ["--key", w / "ctrl.key", "--trust", w / "ctrl.trust"]}
    for n in ("a", "b"):
        opts[n] = ["--key", w / f"{n}.key", "--trust", w / "ctrl.pub"]
    return opts, ids


def trial(mode, bind):
    w = Path(tempfile.mkdtemp(prefix="dpid_"))
    procs = []
    try:
        opts, ids = material(w, mode)
        p_ryu, p_ctrl, p_a, p_b = (free_port() for _ in range(4))
        env = {**os.environ, "PQC_TARGET_DPID": str(VICTIM), "PATH": f"{mb.VENV_BIN}:{os.environ['PATH']}"}
        procs.append(subprocess.Popen([str(mb.VENV_BIN / "ryu-manager"), "--ofp-tcp-listen-port", str(p_ryu),
                                       str(ROOT / "evaluation" / "ryu_apps" / "dpid_probe.py")],
                                      stdout=open(w / "ryu.log", "w"), stderr=subprocess.STDOUT, env=env))
        wait_port(p_ryu)
        extra = []
        if bind:
            (w / "bind").write_text(f"{ids['a']} {VICTIM:016x}\n{ids['b']} {OWN:016x}\n")
            extra = ["--bind", w / "bind"]

        def proxy(role, name, lis, con, more=()):
            cmd = [BIN, "--role", role, "--mode", mode, "--listen", f"127.0.0.1:{lis}",
                   "--connect", f"127.0.0.1:{con}", *opts[name], *more]
            procs.append(subprocess.Popen(list(map(str, cmd)), stdout=open(w / f"{name}.log", "w"),
                                          stderr=subprocess.STDOUT))
            wait_port(lis)
        proxy("ctrl", "ctrl", p_ctrl, p_ryu, extra)
        proxy("sw", "a", p_a, p_ctrl)
        proxy("sw", "b", p_b, p_ctrl)

        async def run():
            victim = EmuSwitch(VICTIM, p_a)
            await asyncio.wait_for(victim.connect(), 15)
            await asyncio.sleep(1.0)
            before = victim.packet_outs
            attacker = EmuSwitch(VICTIM, p_b)         # announces the victim's datapath ID
            try:
                await asyncio.wait_for(attacker.connect(), 4)
                registered = True
            except (asyncio.TimeoutError, ConnectionError, OSError):
                registered = False
            v0 = victim.packet_outs
            await asyncio.sleep(2.0)
            r = {"victim_ready": True, "victim_commands_before": before,
                 "attacker_registered": registered,
                 "victim_disconnected": victim._task.done(),
                 "victim_commands_after": victim.packet_outs - v0,
                 "attacker_commands": attacker.packet_outs}
            victim.close()
            attacker.close()
            await asyncio.sleep(0.1)
            return r
        r = asyncio.run(run())
        logs = (w / "ctrl.log").read_text()
        r.update(mode=mode, bind=bind, proxy_refused="not bound to this key" in logs,
                 ryu_multiple_connections="Multiple connections" in (w / "ryu.log").read_text())
        return r
    finally:
        for p in procs[::-1]:
            p.terminate()
        for p in procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=20)
    ap.add_argument("--out", default="dpid")
    a = ap.parse_args()
    out = HERE / "results" / a.out
    out.mkdir(parents=True, exist_ok=True)
    if (out / "dpid.json").exists():
        sys.exit(f"{out}/dpid.json exists, move it aside first")
    sha = subprocess.run(["sha256sum", str(BIN)], capture_output=True, text=True).stdout.split()[0]
    rows = []
    cells = [(m, b) for m in MODES for b in (False, True)]
    for t in range(a.trials):
        for i, (m, b) in enumerate(random.Random(7000 + t).sample(cells, len(cells))):
            for attempt in (0, 1):
                try:
                    r = trial(m, b)
                    break
                except Exception as e:
                    print(f"error {m} bind={b} trial={t}: {e}", flush=True)
                    if attempt:
                        raise
            rows.append({**r, "trial": t, "order": i, "retried": bool(attempt)})
            print(f"[dpid] {m:10s} bind={b!s:5s} trial={t:2d} attacker_registered={r['attacker_registered']!s:5s} "
                  f"victim_disconnected={r['victim_disconnected']!s:5s} attacker_cmds={r['attacker_commands']:3d} "
                  f"victim_cmds_after={r['victim_commands_after']:3d} refused={r['proxy_refused']}", flush=True)
    (out / "dpid.json").write_text(json.dumps(rows, indent=1))
    (out / "meta.json").write_text(json.dumps({"proxy_sha256": sha, "trials": a.trials}, indent=1))
    print("\nsummary (trials with outcome / trials):")
    for m, b in cells:
        g = [r for r in rows if r["mode"] == m and r["bind"] == b]
        f = lambda k: sum(bool(r[k]) for r in g)
        print(f"  {m:10s} bind={b!s:5s} attacker registered {f('attacker_registered')}/{len(g)}, "
              f"victim disconnected {f('victim_disconnected')}/{len(g)}, attacker got victim's commands "
              f"{sum(r['attacker_commands'] > 0 for r in g)}/{len(g)}, victim still served "
              f"{sum(r['victim_commands_after'] > 0 for r in g)}/{len(g)}")


if __name__ == "__main__":
    main()
