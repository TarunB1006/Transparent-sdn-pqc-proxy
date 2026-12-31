"""Key-theft experiment (ANALYSIS_PLAN.md, "Key-theft experiment"), loopback, no root.

The attacker holds every file of the controller-side proxy (private key, trust file, for
tls-psk the file with all switch keys) but nothing of any switch. Two goals:
  A. impersonate switch "a" to the real controller (Ryu registers datapath VICTIM through it);
  B. impersonate the controller to switch "a" (the switch proxy accepts the attacker).
Modes: native-kem (attacker: test build, claims switch a's identity with the stolen controller
key and ignores failed checks), tls-psk (stock build with the stolen key line), tls-rpk (stock
build with the stolen controller key; it cannot claim another raw key, so goal A is only the
best attempt with stock tools). A legitimate switch a connects in every trial as a control.
Fresh processes and keys per trial, new random order per trial.

usage: python3 bench_keytheft.py [--trials 20]       -> results/keytheft/keytheft.json
"""
import argparse
import asyncio
import json
import random
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import bench_dpid as bd
from bench_dpid import mb, EmuSwitch, HERE, ROOT

TEST_BIN = HERE / "build" / "pqcproxy-test"
VICTIM = 0x1
MODES = ["native-kem", "tls-psk", "tls-rpk"]


def stolen_switch_side(w, mode):
    """Options for an attacker switch proxy built only from the controller's files."""
    if mode == "tls-psk":
        line = next(l for l in (w / "ctrl.trust").read_text().splitlines() if l.startswith("a "))
        (w / "x.trust").write_text(line + "\n")
        return bd.BIN, ["--trust", w / "x.trust"]
    if mode == "native-kem":
        return TEST_BIN, ["--key", w / "ctrl.key", "--trust", w / "ctrl.pub", "--attack-claim-id", w / "a.pub"]
    return bd.BIN, ["--key", w / "ctrl.key", "--trust", w / "ctrl.pub"]


def stolen_controller_side(w, mode):
    if mode == "tls-psk":
        return ["--trust", w / "ctrl.trust"]
    return ["--key", w / "ctrl.key", "--trust", w / "ctrl.trust"]


def trial(mode):
    w = Path(tempfile.mkdtemp(prefix="theft_"))
    procs = []

    def start(binary, role, name, lis, con, opts):
        cmd = [binary, "--role", role, "--mode", mode, "--listen", f"127.0.0.1:{lis}",
               "--connect", f"127.0.0.1:{con}", *opts]
        procs.append(subprocess.Popen(list(map(str, cmd)), stdout=open(w / f"{name}.log", "w"),
                                      stderr=subprocess.STDOUT))
        bd.wait_port(lis)
    try:
        opts, _ = bd.material(w, mode)
        p_ryu, p_ctrl, p_a, p_x, p_fake, p_a2 = (bd.free_port() for _ in range(6))
        env = {**__import__("os").environ, "PQC_READY_LOG": str(w / "ready.log"),
               "PATH": f"{mb.VENV_BIN}:{__import__('os').environ['PATH']}"}
        procs.append(subprocess.Popen([str(mb.VENV_BIN / "ryu-manager"), "--ofp-tcp-listen-port", str(p_ryu),
                                       str(ROOT / "evaluation" / "ryu_apps" / "ready_probe.py")],
                                      stdout=open(w / "ryu.log", "w"), stderr=subprocess.STDOUT, env=env))
        bd.wait_port(p_ryu)
        start(bd.BIN, "ctrl", "ctrl", p_ctrl, p_ryu, opts["ctrl"])          # the real controller side
        start(bd.BIN, "sw", "a", p_a, p_ctrl, opts["a"])                    # the real switch a
        xb, xo = stolen_switch_side(w, mode)
        start(xb, "sw", "attacker_sw", p_x, p_ctrl, xo)                     # goal A
        fake_ctrl = socket.create_server(("127.0.0.1", 0))                  # the attacker's controller
        start(bd.BIN, "ctrl", "attacker_ctrl", p_fake, fake_ctrl.getsockname()[1], stolen_controller_side(w, mode))
        start(bd.BIN, "sw", "a_to_fake", p_a2, p_fake, opts["a"])           # goal B: switch a, misdirected

        async def connect(port):
            s = EmuSwitch(VICTIM, port)
            try:
                await asyncio.wait_for(s.connect(), 6)
                return True, s
            except (asyncio.TimeoutError, ConnectionError, OSError):
                return False, s

        async def run():
            legit, s1 = await connect(p_a)
            s1.close()
            await asyncio.sleep(0.3)
            imp, s2 = await connect(p_x)
            s2.close()
            return legit, imp
        legit, impersonated_switch = asyncio.run(run())
        # goal B: does switch a's proxy hand a connection through to the attacker's controller?
        c = socket.create_connection(("127.0.0.1", p_a2))
        c.sendall(b"\x04\x00\x00\x08\x00\x00\x00\x01")                     # OpenFlow HELLO from switch a
        # The port probe of start() also opened a channel through to the attacker's controller;
        # it carries no data. Look for the connection that carries switch a's HELLO.
        impersonated_ctrl, end = False, time.time() + 6
        while not impersonated_ctrl and time.time() < end:
            fake_ctrl.settimeout(max(0.1, end - time.time()))
            try:
                got, _ = fake_ctrl.accept()
            except OSError:
                break
            got.settimeout(3)
            try:
                impersonated_ctrl = got.recv(8) == b"\x04\x00\x00\x08\x00\x00\x00\x01"
            except OSError:
                pass
            got.close()
        c.close()
        fake_ctrl.close()
        return {"mode": mode, "legit_switch_ok": legit, "attacker_as_switch": impersonated_switch,
                "attacker_as_controller": impersonated_ctrl,
                "ctrl_log_refusal": "closed:" in (w / "ctrl.log").read_text()}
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
    ap.add_argument("--out", default="keytheft")
    a = ap.parse_args()
    out = HERE / "results" / a.out
    out.mkdir(parents=True, exist_ok=True)
    if (out / "keytheft.json").exists():
        sys.exit(f"{out}/keytheft.json exists, move it aside first")
    sha = {b.name: subprocess.run(["sha256sum", str(b)], capture_output=True, text=True).stdout.split()[0]
           for b in (bd.BIN, TEST_BIN)}
    rows = []
    for t in range(a.trials):
        for i, m in enumerate(random.Random(9000 + t).sample(MODES, len(MODES))):
            for attempt in (0, 1):
                try:
                    r = trial(m)
                    break
                except Exception as e:
                    print(f"error {m} trial={t}: {e}", flush=True)
                    if attempt:
                        raise
            rows.append({**r, "trial": t, "order": i, "retried": bool(attempt)})
            print(f"[theft] {m:10s} trial={t:2d} legit={r['legit_switch_ok']!s:5s} "
                  f"attacker_as_switch={r['attacker_as_switch']!s:5s} attacker_as_controller={r['attacker_as_controller']}",
                  flush=True)
    (out / "keytheft.json").write_text(json.dumps(rows, indent=1))
    (out / "meta.json").write_text(json.dumps({"sha256": sha, "trials": a.trials}, indent=1))
    print("\nsummary:")
    for m in MODES:
        g = [r for r in rows if r["mode"] == m]
        f = lambda k: sum(bool(r[k]) for r in g)
        print(f"  {m:10s} legit switch ok {f('legit_switch_ok')}/{len(g)}, attacker accepted as switch a by the "
              f"real controller {f('attacker_as_switch')}/{len(g)}, attacker accepted as controller by switch a "
              f"{f('attacker_as_controller')}/{len(g)}")


if __name__ == "__main__":
    main()
