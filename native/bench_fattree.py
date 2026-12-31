"""Fat-tree validation: does the protected control channel leave the network as it is?

k-ary fat trees of 20 to 125 Open vSwitch switches run the project's routing
application on Ryu (topology discovery with LLDP, shortest paths, one rule per switch).
For every channel: round-trip time of installed flows between pods, TCP throughput, and
CPU time of connection and discovery. Registration and flow setup time are measured by
bench_native.py. Run through run_dscp_fattree.sh.
"""
import argparse
import faulthandler
import json
import os
import random
import re
import signal
import statistics
import subprocess
import sys
import time
import traceback
from pathlib import Path

import bench_native as bn
from bench_native import mb

HERE = Path(__file__).resolve().parent
CONFIGS = ["plain", "n_rpk", "n_sig", "n_kem", "n_kem_cap"]
APP = mb.ROOT / "src" / "pqc_sdn" / "controller" / "controller.py"


def start_ryu(work):
    env = {"PYTHONPATH": str(mb.ROOT / "src"), "PQC_SDN_CONFIG": str(mb.ROOT / "config" / "eval.yaml"),
           "PATH": f"{mb.VENV_BIN}:{os.environ['PATH']}"}
    p = mb._spawn([str(mb.VENV_BIN / "ryu-manager"), "--observe-links", "--ofp-tcp-listen-port", str(mb.PORT_RYU), str(APP)],
                  work / "ryu.log", env, ns=True)
    mb._wait_port("127.0.0.1", mb.PORT_RYU, ns=True)
    return p


def fat_tree(k):
    from mininet.link import TCLink
    from mininet.net import Mininet
    from mininet.log import setLogLevel
    setLogLevel("critical")                            # silences harmless tc quantum warnings
    sys.path.insert(0, str(mb.ROOT / "scripts"))
    from run_mininet import Fattree
    topo = Fattree(k, 2)
    topo.createTopo()
    topo.createLink(bw_c2a=1000, bw_a2e=1000, bw_h2a=100)
    net = Mininet(topo=topo, link=TCLink, controller=None, autoSetMacs=True)
    net.start()
    for s in net.switches:
        mb.sh(f"ovs-vsctl set bridge {s.name} protocols=OpenFlow13 -- set-fail-mode {s.name} secure")
    for h in net.hosts:
        h.cmd("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1")
    return net


def connected():
    return mb.sh("ovs-vsctl --bare --columns=is_connected find controller is_connected=true").stdout.count("true")


def ping(h, ip, n, gap=0.2, wait=2):
    out = h.cmd(f"ping -c {n} -i {gap} -W {wait} {ip}")
    return [float(x) for x in re.findall(r"time=([\d.]+) ms", out)]


def measure(net, st, settle, iperf_s):
    sw, hosts = [s.name for s in net.switches], net.hosts
    for s in sw:
        mb.sh(f"ovs-ofctl -O OpenFlow13 del-flows {s}")
    for h in hosts:
        h.cmd("ip neigh flush all")
    c0, s0, t0 = st.cpu("ctrl"), st.cpu("sw"), time.time()
    mb.sh("ovs-vsctl --no-wait " + " ".join(f"-- set-controller {s} {st.target}" for s in sw))
    while connected() < len(sw):
        assert time.time() - t0 < 90, f"only {connected()} of {len(sw)} switches connected"
        time.sleep(0.2)
    # Hosts stay silent until discovery is complete, otherwise the application takes links
    # between switches for host ports. CPU time covers connection and discovery.
    time.sleep(settle)
    row = {"ctrl_cpu_s": st.cpu("ctrl") - c0, "sw_cpu_s": st.cpu("sw") - s0, "still_connected": connected()}
    src, dst = hosts[0], hosts[-1]
    while not ping(src, dst.IP(), 1, wait=1):
        assert time.time() - t0 < 150, "hosts never reached each other"
    ping(src, dst.IP(), 3)
    rtt = ping(src, dst.IP(), 20)
    row["rtt_ms"], row["lost"] = statistics.median(rtt) if rtt else None, 20 - len(rtt)
    server = dst.popen(["iperf", "-s"])
    try:
        time.sleep(0.5)
        m = re.findall(r"([\d.]+) Mbits/sec", src.cmd(f"timeout -k 1 {iperf_s + 5} iperf -c {dst.IP()} -t {iperf_s} -f m"))
        row["iperf_mbps"] = float(m[-1]) if m else None
    finally:
        server.kill()
        server.wait()
    return row


def check(path):
    """Problems that make a run unusable. Unfavourable results are not problems."""
    bad = []
    for r in json.loads(Path(path).read_text()):
        who = (r["k"], r["config"], r["rep"])
        if r["still_connected"] < r["switches"]:
            bad.append((*who, "switches lost"))
        if None in (r["rtt_ms"], r["iperf_mbps"]) or r["lost"] > 2:
            bad.append((*who, "no connectivity", r["lost"], r["iperf_mbps"]))
    print("problems:", bad if bad else "none")
    return bad


def main():
    faulthandler.register(signal.SIGUSR1)
    ap = argparse.ArgumentParser()
    ap.add_argument("--k", default="4,6,8,10")
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--configs", default=",".join(CONFIGS))
    ap.add_argument("--iperf", type=int, default=5)
    ap.add_argument("--out", default="fattree")
    ap.add_argument("--sandbox", action="store_true", help="unprivileged rehearsal with the userspace datapath")
    ap.add_argument("--check")
    a = ap.parse_args()
    if a.check:
        sys.exit(bool(check(a.check)))
    if a.sandbox:
        import functools
        import mininet.net
        import mininet.node
        mininet.net.OVSKernelSwitch = mininet.net.DefaultSwitch = None
        mininet.net.Mininet.__init__.__defaults__ = tuple(
            functools.partial(mininet.node.OVSSwitch, datapath="user") if d is mininet.node.OVSKernelSwitch else d
            for d in mininet.net.Mininet.__init__.__defaults__)
        mb.WORK = Path("/run/work")
        mb.READY_LOG = mb.WORK / "ready.log"
    mb.start_ryu = start_ryu
    out = HERE / "results" / a.out
    out.mkdir(parents=True, exist_ok=True)
    mb.WORK.mkdir(parents=True, exist_ok=True)
    f = out / "fattree.json"
    rows = json.loads(f.read_text()) if f.exists() else []
    done = {(r["k"], r["config"], r["rep"]) for r in rows}
    sha, meta = mb.sh(f"sha256sum {bn.BIN}").stdout.split()[0], out / "fattree_meta.json"
    if rows and json.loads(meta.read_text())["proxy_sha256"] != sha:
        sys.exit(f"{f} comes from another build of the proxy, move it aside first")
    meta.write_text(json.dumps({"proxy_sha256": sha}))
    failed = []
    bn.remove_orphans()
    mb.sh("mn -c", check=False)
    mb.wan_setup()
    try:
        for k in map(int, a.k.split(",")):
            net = fat_tree(k)
            try:
                for rep in range(a.reps):
                    for cfg in random.Random(1000 * k + rep).sample(a.configs.split(","), len(a.configs.split(","))):   # new order every time
                        if (k, cfg, rep) in done:
                            continue
                        try:
                            st = bn.start_stack(cfg)
                            try:
                                got = measure(net, st, 10 + k, a.iperf)
                            finally:
                                mb.sh("ovs-vsctl " + " ".join(f"-- del-controller {s.name}" for s in net.switches), check=False)
                                st.stop()
                            row = {"k": k, "switches": len(net.switches), "config": cfg, "rep": rep, **got}
                            rows.append(row)
                            f.write_text(json.dumps(rows, indent=1))
                            print("[fattree]", " ".join(f"{x}={v:.2f}" if isinstance(v, float) else f"{x}={v}" for x, v in row.items()), flush=True)
                        except Exception:
                            traceback.print_exc()
                            failed.append((k, cfg, rep))
            finally:
                net.stop()
    finally:
        mb.wan_teardown()
        mb.sh("mn -c", check=False)
    print(f"FAILED: {failed}" if failed else "FAT TREE FINISHED", flush=True)
    sys.exit(bool(failed))


if __name__ == "__main__":
    main()
