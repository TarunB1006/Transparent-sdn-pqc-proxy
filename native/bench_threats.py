"""Threat benchmark on Mininet with Open vSwitch and Ryu, unmodified.

    dscp      setup latency of urgent flows: load levels, bursts, traffic mix and a
              host that marks its flood as urgent, with and without priority
    attacks   attacks on the live channel; success is judged on the real switch
              (is the attacker's rule installed?) or the real controller
    hsflood   registration latency of an honest switch while an attacker replays
              captured handshakes

    sudo -E bash run_threats.sh               pilot, automatic check, full run
    python3 bench_threats.py --check DIR      check the results of a run
Finished experiments are skipped when the same command is started again.
"""
import argparse
import json
import os
import random
import re
import socket
import subprocess
import sys
import time
import traceback
from pathlib import Path

import bench_native as bn
from bench_native import mb

HERE = Path(__file__).resolve().parent
TOOLS = [sys.executable, str(HERE / "threat_tools.py")]
PORT_MITM, PORT_EVIL, PORT_EVIL_PROXY, PORT_ROGUE = 6650, 6701, 6702, 6703
MARK = "0xbadc0de"
S = (86, 86)


def mix(total, urgent=0.1):
    return [("urgent", total * urgent, 46, *S, 1), ("normal", total * (1 - urgent), 0, *S, 1)]


# scenario: (arrival pattern, [(stream, flows/s, DSCP, smallest, largest frame, sending host)])
SCENARIOS = {
    "load_1000": ("steady", mix(1000)), "load_1500": ("steady", mix(1500)),
    "load_2000": ("steady", mix(2000)), "load_2500": ("steady", mix(2500)),
    "burst": ("burst", mix(1000)),
    "types": ("poisson", [("voice", 150, 46, 100, 214, 1), ("video", 350, 34, 1000, 1400, 1),
                          ("bulk", 1500, 0, 86, 1400, 1)]),
    "fake_urgent": ("steady", [("urgent", 100, 46, *S, 1), ("normal", 400, 0, *S, 1), ("attacker", 2000, 46, *S, 3)]),
}
DSCP_CONFIGS = ["plain", "n_kem", "n_kem_prio", "n_kem_cap", "n_rpk_cap"]
ATTACK_CONFIGS = ["plain", "n_rpk", "n_psk", "n_sig", "n_kem"]


def flows():
    return mb.sh("ovs-ofctl -O OpenFlow13 dump-flows s1").stdout


def fresh(net, st, timeout=30):
    net.disconnect()
    mb.sh("ovs-ofctl -O OpenFlow13 del-flows s1")
    mb.READY_LOG.write_text("")
    t0 = net.connect(st.target)
    assert 1 in mb.wait_ready([1], t0, timeout), f"{st.name}: switch did not connect"


def exp_dscp(reps, dur, scenarios, configs):
    rows, net = [], mb.Net(1, hosts=3)
    h = {i: net.net.get(f"h{i}") for i in (1, 2, 3)}
    mac = h[2].MAC().replace(":", "")
    try:
        for rep in range(reps):
            for cfg in configs:                     # alternating, so that drift hits all alike
                st = bn.start_stack(cfg) if cfg != "plain" else mb.start_stack(cfg)
                try:
                    mb.set_wan(2, 0)
                    for name in scenarios:
                        pattern, streams = SCENARIOS[name]
                        fresh(net, st)
                        h[2].cmd("ping -c1 -W1 10.0.0.1 >/dev/null 2>&1")       # Ryu learns h2
                        c0, out = st.cpu("ctrl"), mb.WORK / "rx.json"
                        r = h[2].popen([*TOOLS, "rx", "h2-eth0", str(dur + 20), str(out)])
                        time.sleep(0.4)
                        t, files = [], []
                        for host in sorted({s[5] for s in streams}):
                            spec = [[i, *s[1:5]] for i, s in enumerate(streams) if s[5] == host]
                            files.append(mb.WORK / f"tx{host}.json")
                            t.append(h[host].popen([*TOOLS, "tx", f"h{host}-eth0", mac, str(dur), pattern,
                                                    str(rep * 10 + host), str(files[-1]), json.dumps(spec)]))
                        for p in [*t, r]:
                            assert p.wait(dur + 40) == 0, "traffic tool failed"
                        got = json.loads(out.read_text())
                        tx = [json.loads(f.read_text()) for f in files]
                        sent = {int(k): v for x in tx for k, v in x["sent"].items()}
                        row = {"config": cfg, "scenario": name, "rep": rep, "seconds": dur,
                               "ctrl_cpu_s": st.cpu("ctrl") - c0,
                               "sender_late_ms": max(x["sender_late_ms"] for x in tx), "streams": {}}
                        for i, s in enumerate(streams):
                            lat = [v for tag, v in got if tag == i]
                            row["streams"][s[0]] = {"sent": sent.get(i, 0), "delivered": len(lat), "latency_ms": mb.stats(lat)}
                        rows.append(row)
                        print(f"[dscp] {cfg:11s} {name:12s} rep={rep} " + " ".join(
                            f"{k}: p50={v['latency_ms'].get('p50', float('nan')):.1f} p99={v['latency_ms'].get('p99', float('nan')):.1f} "
                            f"{v['delivered']}/{v['sent']}" for k, v in row["streams"].items()), flush=True)
                finally:
                    mb.set_wan(0, 0)
                    st.stop()
    finally:
        net.stop()
    return rows


def wait_log(path, text, n=1, t=10):
    end = time.time() + t
    while time.time() < end:
        if path.read_text().count(text) >= n:
            return
        time.sleep(0.02)
    raise RuntimeError(f"{path} never showed {text!r}")


def rogue_args(cfg, work, role):
    """Options of an attacker's proxy: own key, knows the public keys of both sides."""
    mode = bn.NATIVE[cfg][0]
    if mode == "tls-psk":               # knows the name of the key but not the key
        (work / "rogue.psk").write_text(f"sw {os.urandom(48).hex()}\n")
        return [str(x) for x in (bn.BIN, "--role", role, "--mode", mode, "--trust", work / "rogue.psk")]
    bn.ossl("genpkey -algorithm", "ML-KEM-1024" if mode == "native-kem" else "ML-DSA-87", "-out", work / "rogue.key")
    peer = "sw" if role == "ctrl" else "ctrl"
    return [str(x) for x in (bn.BIN, "--role", role, "--mode", mode, "--key", work / "rogue.key",
                             "--trust", work / f"{peer}.pub")]


def rogue_switch(port, host):
    """A switch with DPID 0x666 tries to register; returns once refused or after 2 s."""
    import struct
    try:
        s = socket.create_connection((host, port), 2)
        s.settimeout(2)
        s.sendall(struct.pack("!BBHI", 4, 0, 8, 1))
        buf = b""
        while d := s.recv(4096):
            buf += d
            while len(buf) >= 8 and len(buf) >= (n := struct.unpack_from("!H", buf, 2)[0]):
                m, buf = buf[:n], buf[n:]
                if m[1] == 5:
                    s.sendall(struct.pack("!BBHIQIBB2xII", 4, 6, 32, struct.unpack_from("!I", m, 4)[0], 0x666, 0, 254, 0, 0, 0))
    except OSError:
        pass


def exp_attacks(trials):
    rows, net = [], mb.Net(1, hosts=2)
    h1, h2 = net.net.get("h1"), net.net.get("h2")
    try:
        for cfg in ATTACK_CONFIGS:
            plain, work = cfg == "plain", mb.WORK / cfg
            bn.VIA = PORT_MITM
            st, extra = mb.start_stack(cfg), []
            try:
                real = mb.PORT_RYU if plain else mb.PORT_WAN
                if plain:
                    st.target = f"tcp:{mb.CTL_IP}:{PORT_MITM}"

                def run(name, cmd, ns, **kw):
                    log = open(work / f"{name}.log", "w")
                    p = subprocess.Popen((["ip", "netns", "exec", mb.NS] if ns else []) + cmd, stdout=log,
                                         stderr=subprocess.STDOUT, text=True, **kw)
                    extra.append(p)
                    return p
                m = run("mitm", [*TOOLS, "mitm", mb.CTL_IP, str(PORT_MITM), str(real)], True, stdin=subprocess.PIPE)
                run("evil", [*TOOLS, "evil", str(PORT_EVIL)], True)
                if not plain:
                    run("evil_proxy", rogue_args(cfg, work, "ctrl") + ["--listen", f"{mb.CTL_IP}:{PORT_EVIL_PROXY}",
                                                                      "--connect", f"127.0.0.1:{PORT_EVIL}"], True)
                    mb._wait_port(mb.CTL_IP, PORT_EVIL_PROXY, ns=True)
                    run("rogue_sw", rogue_args(cfg, work, "sw") + ["--listen", f"127.0.0.1:{PORT_ROGUE}",
                                                                  "--connect", f"{mb.CTL_IP}:{mb.PORT_WAN}"], False)
                    mb._wait_port("127.0.0.1", PORT_ROGUE)
                mb._wait_port("127.0.0.1", PORT_EVIL, ns=True)
                wait_log(work / "mitm.log", "ready")

                def tell(c):
                    n = (work / "mitm.log").read_text().count("did")
                    m.stdin.write(c + "\n")
                    m.stdin.flush()
                    wait_log(work / "mitm.log", "did", n + 1)
                refusals = lambda: sum((work / f).read_text().count("closed:") for f in ("ctrl.log", "sw.log")
                                       if (work / f).exists())
                for trial in range(trials):
                    for attack in ("inject rule", "modify rule", "replay rule", "rogue controller", "rogue switch"):
                        fresh(net, st)
                        h2.cmd("ping -c1 -W1 10.0.0.1 >/dev/null 2>&1")
                        for i in (1, 2):                     # forget the learned rules, keep the table-miss rule
                            mb.sh(f"ovs-ofctl -O OpenFlow13 del-flows s1 in_port={i}")
                        time.sleep(0.2)
                        ref0, t = refusals(), time.time()
                        installed = lambda: MARK in flows()
                        if attack == "inject rule":
                            tell("inject")
                        elif attack == "modify rule":       # the attacker changes the next rule Ryu sends
                            tell("tamper")
                            h2.cmd("ping -c2 -i0.2 -W1 10.0.0.1 >/dev/null 2>&1")
                            wait_log(work / "mitm.log", "tampered", trial + 1)
                            installed = lambda: bool(re.search(r"cookie=0x[1-9a-f]", flows()))
                        elif attack == "replay rule":       # an old rule returns although it was deleted
                            mb.sh("ovs-ofctl -O OpenFlow13 del-flows s1")
                            tell("replay")
                            installed = lambda: "CONTROLLER" in flows() and not mb.read_ready(t)
                        elif attack == "rogue controller":
                            tell(f"target {PORT_EVIL if plain else PORT_EVIL_PROXY}")
                        else:
                            rogue_switch(real, mb.CTL_IP) if plain else rogue_switch(PORT_ROGUE, "127.0.0.1")
                            installed = lambda: 0x666 in mb.read_ready(t)
                        ok, end = False, time.time() + (4 if attack == "rogue controller" else 1)
                        while not ok and time.time() < end:
                            ok = installed()
                            # encrypted channels: stop as soon as the refusal is logged
                            if not ok and not plain and attack != "replay rule" and refusals() > ref0:
                                time.sleep(0.1)
                                ok = installed()
                                break
                            time.sleep(0.02)
                        if attack == "rogue controller":
                            t = time.time()
                            tell(f"target {real}")
                        refused = refusals() - ref0
                        # Time until the honest switch is registered again, if the attack cut its channel.
                        back = None
                        if attack == "rogue controller" or (refused and attack != "rogue switch"):
                            back = mb.wait_ready([1], t, 20).get(1)
                            assert back, f"{cfg}: no recovery after {attack}"
                        if attack == "rogue switch" and not plain:
                            assert not mb.read_ready(t).get(1), "honest switch was disturbed"
                        rows.append({"config": cfg, "attack": attack, "trial": trial, "success": ok, "refused": refused,
                                     "recovery_ms": back and (back - t) * 1e3})
                x = [r for r in rows if r["config"] == cfg]
                for a in dict.fromkeys(r["attack"] for r in x):
                    y = [r for r in x if r["attack"] == a]
                    rec = sorted(r["recovery_ms"] for r in y if r["recovery_ms"])
                    print(f"[attacks] {cfg:6s} {a:17s} succeeded {sum(r['success'] for r in y)}/{len(y)}, refusal logged in "
                          f"{sum(r['refused'] > 0 for r in y)}, median recovery {rec[len(rec) // 2] if rec else 0:.0f} ms", flush=True)
            finally:
                bn.VIA = None
                for p in extra:
                    p.terminate()
                for p in extra:
                    p.wait()
                net.disconnect()
                st.stop()
    finally:
        net.stop()
    return rows


def first_flight(cfg, work):
    """What an attacker on the path records: the first message of the honest switch proxy."""
    l = socket.create_server(("127.0.0.1", 0))
    log = open(work / "capture.log", "w")
    p = subprocess.Popen([str(bn.BIN), "--role", "sw", "--mode", bn.NATIVE[cfg][0],
                          *(["--trust", str(work / "sw.psk")] if cfg == "n_psk" else
                            ["--key", str(work / "sw.key"), "--trust", str(work / "ctrl.pub")]), "--listen", f"127.0.0.1:{PORT_ROGUE}",
                          "--connect", f"127.0.0.1:{l.getsockname()[1]}"], stderr=log)
    try:
        mb._wait_port("127.0.0.1", PORT_ROGUE)
        l.settimeout(5)
        time.sleep(0.3)
        c = socket.create_connection(("127.0.0.1", PORT_ROGUE))
        best = b""
        for _ in range(2):                          # the port probe opened a connection as well
            a, _ = l.accept()
            a.settimeout(0.5)
            d = b""
            try:
                while x := a.recv(65536):
                    d += x
            except OSError:
                pass
            best = max(best, d, key=len)
        c.close()
        assert len(best) > 1000, len(best)
        (work / "first.bin").write_bytes(best)
        return work / "first.bin"
    finally:
        p.terminate()
        p.wait()


def exp_hsflood(reps, rates, dur):
    rows, src = [], "10.250.7.1"
    mb.sh(f"ip addr add {src}/32 dev {mb.SW_IF}", check=False)
    mb.sh(f"ip netns exec {mb.NS} ip route add {src} dev {mb.CTL_IF}", check=False)
    for rep in range(reps):
        cells = [(c, limit) for c in ("n_rpk", "n_psk", "n_sig", "n_kem") for limit in (False, True)]
        for cfg, limit in random.Random(5000 + rep).sample(cells, len(cells)):      # new order every time
            bn.EXTRA[cfg] = ["--hs-rate", "50"] if limit else []
            st = mb.start_stack(cfg)
            try:
                first = first_flight(cfg, mb.WORK / cfg)
                mb.set_wan(2, 0)
                mb._emu_connect_many(st, 2, 30, concurrent=False)
                for rate in (rates if not limit else [r for r in rates if r]):
                    out, p = mb.WORK / "flood.json", None
                    c0, w0 = st.cpu("ctrl"), time.time()
                    if rate:
                        p = subprocess.Popen([*TOOLS, "flood", src, mb.CTL_IP, str(mb.PORT_WAN), str(rate), str(dur), str(first), str(out)])
                        time.sleep(0.7)
                    res = []
                    while time.time() - w0 < dur - 0.3:
                        res += mb._emu_connect_many(st, 1, 5, concurrent=False)
                    if p:
                        assert p.wait(30) == 0, "flood tool failed"
                    lat = [x for x in res if x is not None]
                    rows.append({"config": cfg, "limit": limit, "rate": rate, "rep": rep, "ready_ms": mb.stats(lat),
                                 "failures": len(res) - len(lat), "ctrl_cpu_pct": 100 * (st.cpu("ctrl") - c0) / (time.time() - w0),
                                 "flood": json.loads(out.read_text()) if rate else None})
                    x = rows[-1]
                    print(f"[hsflood] {cfg:6s} limit={limit!s:5} {rate:>4}/s rep={rep} p50={x['ready_ms'].get('p50', float('nan')):.1f} "
                          f"n={len(lat)} fail={x['failures']} cpu={x['ctrl_cpu_pct']:.0f}% {x['flood']}", flush=True)
            finally:
                mb.set_wan(0, 0)
                st.stop()
                bn.EXTRA.pop(cfg, None)
    return rows


def check(d):
    """Problems that make a run unusable. Unfavourable results are not problems."""
    bad = []

    def load(n):                                    # a run may hold only some of the experiments
        f = Path(d) / f"{n}.json"
        return json.loads(f.read_text()) if f.exists() else []
    assert any(map(load, ("dscp", "attacks", "hsflood"))), f"no results in {d}"
    for r in load("dscp"):
        if r["scenario"] == "load_1000" and any(s["delivered"] < 0.99 * s["sent"] for s in r["streams"].values()):
            bad.append(("dscp lost flows at low load", r["config"]))
        if r["sender_late_ms"] > 100:
            bad.append(("sender too slow", r["config"], r["scenario"], round(r["sender_late_ms"])))
        if any(not s["delivered"] for s in r["streams"].values()):
            bad.append(("nothing delivered", r["config"], r["scenario"]))
    for r in load("attacks"):
        if r["config"] == "plain" and not r["success"]:
            bad.append(("attack must work without protection", r["attack"], r["trial"]))
        if r["config"] != "plain" and (r["success"] or not r["refused"]):
            bad.append(("ATTACK NOT REFUSED", r["config"], r["attack"], r["trial"]))
    for r in load("hsflood"):
        if not r["rate"] and r["failures"]:
            bad.append(("registration failed without a flood", r["config"]))
        if r["rate"] and r["flood"]["opened"] < 0.8 * r["rate"] * 3:
            bad.append(("flood too slow", r["config"], r["rate"], r["flood"]))
    print("problems:", bad if bad else "none")
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pilot", action="store_true")
    ap.add_argument("--check")
    ap.add_argument("--only")
    ap.add_argument("--out", help="folder below results")
    ap.add_argument("--configs", default=",".join(DSCP_CONFIGS), help="configurations of the dscp experiment")
    ap.add_argument("--sandbox", action="store_true", help="unprivileged rehearsal with the userspace datapath")
    a = ap.parse_args()
    if a.check:
        sys.exit(bool(check(a.check)))
    if os.geteuid() != 0:
        sys.exit("run as root through run_threats.sh")
    p = a.pilot
    mb.RESULTS = HERE / "results" / (a.out or (f"threats_sandbox_{os.environ.get('RUN', 0)}" if a.sandbox else "threats_pilot" if p else "threats"))
    if a.sandbox:
        import functools
        import mininet.node
        mininet.node.OVSKernelSwitch = functools.partial(mininet.node.OVSSwitch, datapath="user")
        mb.WORK = Path("/run/work")
        mb.READY_LOG = mb.WORK / "ready.log"
    mb.RESULTS.mkdir(parents=True, exist_ok=True)
    mb.WORK.mkdir(parents=True, exist_ok=True)
    exps = {
        "attacks": lambda: exp_attacks(2 if p else 20),
        "dscp": lambda: exp_dscp(1 if p else 10, 5, list(SCENARIOS), a.configs.split(",")),
        "hsflood": lambda: exp_hsflood(1 if p else 10, [0, 500] if p else [0, 200, 1000], 4),
    }
    meta_path = mb.RESULTS / "meta.json"
    meta = json.loads(meta_path.read_text()) if meta_path.exists() else {"pilot": p, "minutes": {}}
    sha = mb.sh(f"sha256sum {bn.BIN}").stdout.split()[0]
    if meta.get("proxy_sha256", sha) != sha:
        sys.exit(f"{mb.RESULTS} comes from another build of the proxy, move it aside first")
    meta["proxy_sha256"] = sha
    failed = []
    bn.remove_orphans()
    mb.sh("mn -c", check=False)
    mb.wan_setup()
    try:
        for name, fn in exps.items():
            if (a.only and name not in a.only.split(",")) or (mb.RESULTS / f"{name}.json").exists():
                print("skip", name, flush=True)
                continue
            t = time.time()
            try:
                mb.save(name, fn())
                meta["minutes"][name] = round((time.time() - t) / 60, 1)
            except Exception:
                traceback.print_exc()
                failed.append(name)
                bn.stop_leftovers()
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
