"""Loopback check of the controller accept queue during a mass reconnection (no root).

Starts Ryu (ready_probe app), a controller-side and a switch-side pqcproxy on 127.0.0.1,
connects N emulated switches at once, and reads the kernel counters ListenOverflows and
ListenDrops (/proc/net/netstat) before and after each storm. A rise means the kernel dropped
connection requests because a listen queue was full; TCP then retries after about 1 s.

Diagnostic only, not a paper experiment: no netem, no Mininet, shared host namespace.
usage: python3 burst_check.py [--mode native-kem|tls-psk|tls-rpk|plain] [--n 125] [--reps 10]
                              [--proxy-args "--upstream-window 32"]
"""
import argparse
import asyncio
import os
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
from evaluation import mininet_bench as mb          # noqa: E402  (paths, Ryu venv)
from evaluation.channel_bench import _connect_one   # noqa: E402

BIN = HERE / "build" / "pqcproxy"
P_RYU, P_CTRL, P_SW = 16653, 16652, 16634


def counters():
    lines = Path("/proc/net/netstat").read_text().splitlines()
    for h, v in zip(lines[::2], lines[1::2]):
        if h.startswith("TcpExt:"):
            d = dict(zip(h.split()[1:], map(int, v.split()[1:])))
            return d["ListenOverflows"], d["ListenDrops"]
    raise RuntimeError("TcpExt not found")


def wait_port(port, t=30):
    import socket
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.5).close()
            return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} did not open")


def keys(work, mode):
    ossl = lambda *a: subprocess.run([str(mb.OPENSSL), *map(str, a)], check=True, capture_output=True,
                                     env={**os.environ, "LD_LIBRARY_PATH": str(mb.OPENSSL_LIB)})
    if mode == "tls-psk":
        k = os.urandom(48).hex()
        for r in ("ctrl", "sw"):
            (work / f"{r}.psk").write_text(f"sw {k}\n")
        return {r: ["--trust", work / f"{r}.psk"] for r in ("ctrl", "sw")}
    if mode == "tls-rpk":
        alg = "ML-DSA-87"
    else:
        alg = "ML-KEM-1024"
    for r in ("ctrl", "sw"):
        ossl("genpkey", "-algorithm", alg, "-out", work / f"{r}.key")
        ossl("pkey", "-pubout", "-in", work / f"{r}.key", "-out", work / f"{r}.pub")
    return {r: ["--key", work / f"{r}.key", "--trust", work / f"{p}.pub"]
            for r, p in (("ctrl", "sw"), ("sw", "ctrl"))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", default="native-kem")
    ap.add_argument("--n", type=int, default=125)
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--proxy-args", default="", help="extra controller-side proxy options")
    a = ap.parse_args()
    work = Path(tempfile.mkdtemp(prefix="burst_"))
    procs = []
    try:
        env = {**os.environ, "PQC_READY_LOG": str(work / "ready.log"),
               "PATH": f"{mb.VENV_BIN}:{os.environ['PATH']}"}
        procs.append(subprocess.Popen(
            [str(mb.VENV_BIN / "ryu-manager"), "--ofp-tcp-listen-port", str(P_RYU),
             str(ROOT / "evaluation" / "ryu_apps" / "ready_probe.py")],
            stdout=open(work / "ryu.log", "w"), stderr=subprocess.STDOUT, env=env))
        wait_port(P_RYU)
        port = P_RYU
        if a.mode != "plain":
            ex = keys(work, a.mode)
            cmd = lambda role, lis, con, extra: [str(x) for x in (
                BIN, "--role", role, "--mode", a.mode, "--listen", f"127.0.0.1:{lis}",
                "--connect", f"127.0.0.1:{con}", "--pad", 256, *ex[role], *extra)]
            procs.append(subprocess.Popen(cmd("ctrl", P_CTRL, P_RYU, shlex.split(a.proxy_args)),
                                          stdout=open(work / "ctrl.log", "w"), stderr=subprocess.STDOUT))
            wait_port(P_CTRL)
            procs.append(subprocess.Popen(cmd("sw", P_SW, P_CTRL, []),
                                          stdout=open(work / "sw.log", "w"), stderr=subprocess.STDOUT))
            wait_port(P_SW)
            port = P_SW

        async def storm(n):
            res = await asyncio.gather(*[_connect_one(port, 60) for _ in range(n)])
            for _, s in res:
                s.close()
            await asyncio.sleep(0.3)
            return [t for t, _ in res]

        asyncio.run(storm(20))      # warm-up
        print(f"mode={a.mode} n={a.n} proxy_args='{a.proxy_args}'")
        slow = 0
        for rep in range(a.reps):
            o0, d0 = counters()
            t = asyncio.run(storm(a.n))
            o1, d1 = counters()
            ok = [x for x in t if x is not None]
            mx = max(ok) if ok else float("nan")
            late = sum(1 for x in ok if x > 900)
            slow += mx > 900
            print(f"rep={rep} all_ready={mx:7.1f} ms  switches>900ms={late:3d}  failed={a.n - len(ok)}  "
                  f"ListenOverflows +{o1 - o0}  ListenDrops +{d1 - d0}", flush=True)
            time.sleep(0.5)
        print(f"SUMMARY reps_over_900ms={slow}/{a.reps}")
    finally:
        for p in procs[::-1]:
            p.terminate()
        for p in procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()


if __name__ == "__main__":
    main()
