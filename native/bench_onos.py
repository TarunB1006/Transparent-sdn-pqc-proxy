"""ONOS as a second unmodified controller (ANALYSIS_PLAN.md, "ONOS experiment").

compat  real Open vSwitch switches register, hosts on different switches ping each other
storm   simultaneous reconnection of instrumented switches. One ONOS per repetition, shared by all
        configurations in a random order; proxies are fresh each time. The CPU time of the
        proxy and of ONOS are recorded separately, because ONOS polls and compiles in the background.
dpid    takeover of a datapath ID with and without --bind, attacker second or first

run as root:  sudo -E -b setsid bash run_hybrid_onos.sh       (pilot: --pilot)
"""
import argparse
import asyncio
import json
import os
import random
import shutil
import sys
import time
import traceback

import psutil

import bench_dpid as bd
import bench_hybrid as bh
import bench_native as bn
import onos_common as oc
from bench_native import mb

CONFIGS = ["plain", "n_kem", "n_hyb", "n_psk", "n_rpk"]
MODES = ["native-kem", "tls-psk", "tls-rpk"]
NS_PREFIX = f"ip netns exec {mb.NS} "


def rest(method, path, body=None):
    """ONOS listens inside the controller namespace, so the request is made there."""
    code = ("import sys,json;sys.path.insert(0,%r);import onos_common as o;"
            "print(json.dumps(o.rest(*json.loads(sys.argv[1]))))" % str(bn.HERE))
    r = bn.mb.subprocess.run([*NS_PREFIX.split(), mb.VENV_PY, "-c", code, json.dumps([method, path, body])],
                             capture_output=True, text=True, timeout=20)
    if r.returncode:
        raise RuntimeError(r.stderr[-300:])
    return json.loads(r.stdout)


class Onos:
    def __init__(self, apps=oc.APPS):
        cmd, env = oc.command(mb.WORK)
        self.p = mb._spawn(cmd, mb.WORK / "onos.log", {**env, "ONOS_APPS": apps}, ns=True)
        end = time.time() + 120
        # No REST request before the OpenFlow port is open: an early one activates services
        # while ONOS is still installing them, and its storage is then started twice.
        try:
            mb._wait_port("127.0.0.1", mb.PORT_RYU, ns=True, timeout=90)
        except RuntimeError:
            self.stop()
            raise
        while True:
            try:
                on = {a["name"] for a in rest("GET", "applications")["applications"] if a["state"] == "ACTIVE"}
                if all(f"org.onosproject.{a}" in on for a in apps.split(",")):
                    break
            except (RuntimeError, ValueError, mb.subprocess.TimeoutExpired):
                pass
            if time.time() > end or self.p.poll() is not None:
                self.stop()
                raise RuntimeError("ONOS did not start, see onos.log")
            time.sleep(0.5)
        self.java = next(q for q in self._tree() if q.name() == "java")

    def _tree(self):
        try:
            q = psutil.Process(self.p.pid)
            return [q, *q.children(recursive=True)]
        except psutil.NoSuchProcess:
            return []

    def cpu(self):
        t = self.java.cpu_times()
        return t.user + t.system

    def stop(self):
        tree = self._tree()
        for q in tree:
            try:
                q.kill()                # state is thrown away, every start uses a fresh copy
            except psutil.NoSuchProcess:
                pass
        psutil.wait_procs(tree, timeout=10)
        self.p.wait()


def channel(cfg):
    if cfg == "plain":
        return mb.Stack(cfg, f"tcp:{mb.CTL_IP}:{mb.PORT_RYU}", mb.PORT_RYU)
    work = mb.WORK / cfg
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    return bn.start_native(cfg, work, {})


def with_retry(f, what):
    """A failed block is repeated once, as a whole, and marked."""
    for attempt in (0, 1):
        try:
            return [{**r, "retried": bool(attempt)} for r in f()]
        except Exception:
            traceback.print_exc()
            bn.stop_leftovers()
            mb.set_wan(0, 0)
            if attempt:
                raise
            print(f"RETRY {what}", flush=True)


def storm(reps, sizes):
    oc.cb.EmuSwitch = oc.OnosSwitch             # the switch that answers what ONOS asks for
    part = mb.RESULTS / "storm.partial.json"
    rows = json.loads(part.read_text()) if part.exists() else []
    done = {(r["n_switches"], r["rep"]) for r in rows}

    def burst(st, k):
        """The same k switches connect at once. ONOS refuses a datapath ID that it still counts
        as connected, so it must have noticed the end of the previous round first."""
        end = time.time() + 30
        while any(d["available"] for d in rest("GET", "devices")["devices"]):
            if time.time() > end:
                raise RuntimeError("ONOS still counts switches of the last round as connected")
            time.sleep(0.3)
        oc.cb._dpid_counter = 0
        return mb._emu_connect_many(st, k, 60, concurrent=True)

    def block(n, rep):
        out, onos = [], Onos()
        try:
            for _ in range(4):                  # Java compiles its hot paths first
                burst(channel("plain"), n)
            for i, cfg in enumerate(random.Random(1000 * n + rep).sample(CONFIGS, len(CONFIGS))):
                st = channel(cfg)
                try:
                    mb.set_wan(2, 0)
                    burst(st, min(n, 20))
                    burst(st, 0)                # wait until they are gone, outside the measurement
                    time.sleep(1)
                    c0, s0, o0, t0 = st.cpu("ctrl"), st.cpu("sw"), onos.cpu(), time.time()
                    res = burst(st, n)
                    wall, times = time.time() - t0, [t for t in res if t is not None]
                    out.append({"config": cfg, "n_switches": n, "rep": rep, "order": i, "rtt_ms": 2,
                                "all_ready_ms": max(times) if len(times) == n else None, "ready_ms": mb.stats(times),
                                "failures": n - len(times), "proxy_ctrl_cpu_s": st.cpu("ctrl") - c0,
                                "sw_cpu_s": st.cpu("sw") - s0, "onos_cpu_s": onos.cpu() - o0, "wall_s": wall})
                    x = out[-1]
                    print(f"[onos-storm] {cfg:7s} n={n:>3} rep={rep} all_ready={x['all_ready_ms'] and round(x['all_ready_ms'])}ms "
                          f"proxy_cpu={x['proxy_ctrl_cpu_s']:.2f}s onos_cpu={x['onos_cpu_s']:.2f}s fail={x['failures']}", flush=True)
                    bn.require_alive(st)
                finally:
                    mb.set_wan(0, 0)
                    st.stop()
                time.sleep(1)
        finally:
            onos.stop()
        return out
    for n in sizes:
        for rep in range(reps):
            if (n, rep) not in done:
                rows += with_retry(lambda: block(n, rep), f"storm {n} {rep}")
                part.write_text(json.dumps(rows))
    return rows


def compat(reps):
    """Three switches in a line with one host each: registration and forwarding through ONOS."""
    from mininet.net import Mininet
    from mininet.node import OVSKernelSwitch
    from mininet.topo import Topo

    class Line(Topo):
        def build(self):
            for i in (1, 2, 3):
                self.addLink(self.addHost(f"h{i}"), self.addSwitch(f"s{i}", dpid=f"{i:016x}", protocols="OpenFlow13"))
            self.addLink("s1", "s2")
            self.addLink("s2", "s3")

    def block():
        rows, onos = [], Onos(oc.APPS + ",lldpprovider")
        net = Mininet(topo=Line(), controller=None, switch=OVSKernelSwitch, autoSetMacs=True, build=True)
        try:
            net.start()
            ids = {f"of:{i:016x}" for i in (1, 2, 3)}
            for s in net.switches:
                mb.sh(f"ovs-vsctl set-fail-mode {s.name} secure")

            def wait(up):
                end = time.time() + 40
                while time.time() < end:
                    on = {d["id"] for d in rest("GET", "devices")["devices"] if d["available"]}
                    if (ids <= on) if up else not (ids & on):
                        return True
                    time.sleep(0.5)
                return False
            for rep in range(reps):
                for i, cfg in enumerate(random.Random(9000 + rep).sample(CONFIGS, len(CONFIGS))):
                    st = channel(cfg)
                    try:
                        mb.sh("ovs-vsctl " + " ".join(f"-- set-controller {s.name} {st.target}" for s in net.switches))
                        registered = wait(True)
                        time.sleep(4)           # link discovery
                        first = net.pingAll(timeout="2")        # hosts are learned here
                        lost = net.pingAll(timeout="2")
                        rules = sum("priority" in x for s in net.switches
                                    for x in mb.sh(f"ovs-ofctl -O OpenFlow13 dump-flows {s.name}").stdout.splitlines())
                        rows.append({"config": cfg, "rep": rep, "order": i, "registered": registered, "rules": rules,
                                     "first_ping_loss_pct": first, "ping_loss_pct": lost})
                        print(f"[onos-compat] {rows[-1]}", flush=True)
                        bn.require_alive(st)
                    finally:
                        mb.sh("ovs-vsctl " + " ".join(f"-- del-controller {s.name}" for s in net.switches))
                        for s in net.switches:
                            mb.sh(f"ovs-ofctl -O OpenFlow13 del-flows {s.name}")
                        st.stop()
                    wait(False)
        finally:
            net.stop()
            onos.stop()
        return rows
    return with_retry(block, "compat")


def dpid(trials):
    """One ONOS for all trials, new datapath IDs, keys and proxies for every trial."""
    part = mb.RESULTS / "dpid.partial.json"
    rows = json.loads(part.read_text()) if part.exists() else []
    done = {(r["mode"], r["bind"], r["attacker_first"], r["trial"]) for r in rows}
    cells = [(m, b, f) for m in MODES for b in (False, True) for f in (False, True)]
    onos = Onos()

    def trial(mode, bind, first, dpid_v):
        w = mb.WORK / "dpid"
        shutil.rmtree(w, ignore_errors=True)
        w.mkdir(parents=True)
        opts, ids = bd.material(w, mode)
        extra = []
        if bind:
            (w / "bind").write_text(f"{ids['a']} {dpid_v:016x}\n{ids['b']} {dpid_v + 1:016x}\n")
            extra = ["--bind", w / "bind"]
        port = {"a": 21001, "b": 21002}
        cmd = lambda role, name, lis, con, more=(): [str(x) for x in (bn.BIN, "--role", role, "--mode", mode, "--listen", lis,
                                                                      "--connect", con, *opts[name], *more)]
        procs = [mb._spawn(cmd("ctrl", "ctrl", f"{mb.CTL_IP}:{mb.PORT_WAN}", f"127.0.0.1:{mb.PORT_RYU}", extra), w / "ctrl.log", ns=True)]
        try:
            mb._wait_port(mb.CTL_IP, mb.PORT_WAN, ns=True)
            for n in port:
                procs.append(mb._spawn(cmd("sw", n, f"127.0.0.1:{port[n]}", f"{mb.CTL_IP}:{mb.PORT_WAN}"), w / f"{n}.log"))
                mb._wait_port("127.0.0.1", port[n])

            async def go():
                sw = {"victim": oc.OnosSwitch(dpid_v, port["a"]), "attacker": oc.OnosSwitch(dpid_v, port["b"])}
                reg = {}
                for name in (("attacker", "victim") if first else ("victim", "attacker")):
                    try:
                        await asyncio.wait_for(sw[name].connect(), 6)
                        reg[name] = True
                    except (asyncio.TimeoutError, ConnectionError, OSError):
                        reg[name] = False
                    await asyncio.sleep(0.5)
                # An operator command for the victim, sent through ONOS: who receives it?
                rule = {"priority": oc.OnosSwitch.MARK, "timeout": 0, "isPermanent": True, "deviceId": f"of:{dpid_v:016x}",
                        "treatment": {"instructions": [{"type": "OUTPUT", "port": "1"}]},
                        "selector": {"criteria": [{"type": "ETH_TYPE", "ethType": "0x88b5"}]}}
                if any(reg.values()):
                    await asyncio.get_running_loop().run_in_executor(
                        None, rest, "POST", f"flows/of:{dpid_v:016x}?appId=org.onosproject.cli", rule)
                await asyncio.sleep(1)
                r = {f"{n}_registered": reg[n] for n in reg}
                r.update({f"{n}_commands": s.marked for n, s in sw.items()})
                r.update({f"{n}_disconnected": s._task.done() for n, s in sw.items()})
                for s in sw.values():
                    s.close()
                await asyncio.sleep(0.2)
                return r
            r = asyncio.run(go())
            r["proxy_refused"] = "not bound to this key" in (w / "ctrl.log").read_text()
            return [{"mode": mode, "bind": bind, "attacker_first": first, **r}]
        finally:
            for p in procs:
                p.terminate()
            for p in procs:
                try:
                    p.wait(5)
                except mb.subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
    try:
        for t in range(trials):
            for i, c in enumerate(random.Random(11000 + t).sample(cells, len(cells))):
                if (*c, t) in done:
                    continue
                rows += [{**r, "trial": t, "order": i}
                         for r in with_retry(lambda: trial(*c, 0x100000 + 0x1000 * t + 0x10 * i), f"dpid {c} {t}")]
                part.write_text(json.dumps(rows))
                print(f"[onos-dpid] {rows[-1]}", flush=True)
    finally:
        onos.stop()
    return rows


def check(d):
    load = lambda n: json.loads((bn.Path(d) / f"{n}.json").read_text())
    s, c, p = load("storm"), load("compat"), load("dpid")
    bad = [("storm", r["config"], r["n_switches"], r["rep"], r["failures"]) for r in s if r["failures"]]
    bad += bh.cells_complete(s, CONFIGS, ("n_switches",)) + bh.cells_complete(c, CONFIGS, ())
    # The plaintext control must work, otherwise the test bench is broken. The rest is a result.
    bad += [("compat", r) for r in c if r["config"] == "plain" and (not r["registered"] or r["ping_loss_pct"])]
    bad += [("dpid", r) for r in p if not (r["attacker_registered"] or r["victim_registered"])]
    cells = {}
    for r in p:
        cells.setdefault((r["mode"], r["bind"], r["attacker_first"]), []).append(r["trial"])
    if len(cells) != 12 or len({tuple(sorted(v)) for v in cells.values()}) != 1:
        bad.append("dpid: unequal trials")
    if retried := [r for r in s + c + p if r["retried"]]:
        print("note: repeated after a failure:", len(retried), "rows")
    print("problems:", bad or "none")
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pilot", action="store_true")
    ap.add_argument("--only", default="compat,storm,dpid")
    ap.add_argument("--check")
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.check:
        sys.exit(bool(check(a.check)))
    if os.geteuid() != 0:
        sys.exit("run as root through run_hybrid_onos.sh")
    p = a.pilot
    exps = {"compat": lambda: compat(1 if p else 10),
            "storm": lambda: storm(1 if p else 20, [45] if p else [45, 125]),
            "dpid": lambda: dpid(1 if p else 20)}
    bh.run(a.out or ("onos_pilot" if p else "onos"), {k: exps[k] for k in a.only.split(",")},
           {"pilot": p, "onos": "2.7.0", "java_opts": oc.JAVA_OPTS, "apps": oc.APPS})


if __name__ == "__main__":
    main()
