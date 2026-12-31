"""
run_mininet.py — PQC-SDN Fat-Tree Topology & Proxy Launcher

Builds a k=4 fat-tree topology and connects it to the PQC-SDN controller.
For each Mininet switch, a background pqc-proxy process is spawned on port 6633+dpid.

Usage:
    sudo python scripts/run_mininet.py
"""

import logging
import os
import signal
import subprocess
import sys
import time

from mininet.link import TCLink
from mininet.log import setLogLevel, info
from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.topo import Topo

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class Fattree(Topo):
    """k-ary fat-tree topology."""

    def __init__(self, k: int, density: int):
        self.pod = k
        self.density = density
        self.CoreSwitchList = []
        self.AggSwitchList = []
        self.EdgeSwitchList = []
        self.HostList = []

        self.iCoreLayerSwitch = (k // 2) ** 2
        self.iAggLayerSwitch = k * k // 2
        self.iEdgeLayerSwitch = k * k // 2
        self.iHost = self.iEdgeLayerSwitch * density

        Topo.__init__(self)

    def createTopo(self):
        self.createCoreLayerSwitch(self.iCoreLayerSwitch)
        self.createAggLayerSwitch(self.iAggLayerSwitch)
        self.createEdgeLayerSwitch(self.iEdgeLayerSwitch)
        self.createHost(self.iHost)

    def _addSwitch(self, number: int, level: int, switch_list: list):
        for x in range(1, number + 1):
            prefix = f"{level}00" if x < 10 else f"{level}0"
            switch_list.append(self.addSwitch(f"s{prefix}{x}"))

    def createCoreLayerSwitch(self, n: int):
        self._addSwitch(n, 1, self.CoreSwitchList)

    def createAggLayerSwitch(self, n: int):
        self._addSwitch(n, 2, self.AggSwitchList)

    def createEdgeLayerSwitch(self, n: int):
        self._addSwitch(n, 3, self.EdgeSwitchList)

    def createHost(self, n: int):
        for x in range(1, n + 1):
            prefix = "h00" if x < 10 else ("h0" if x < 100 else "h")
            self.HostList.append(self.addHost(f"{prefix}{x}"))

    def createLink(self, bw_c2a=100, bw_a2e=50, bw_h2a=10):
        end = self.pod // 2
        # Core -> Agg
        for x in range(0, self.iAggLayerSwitch, end):
            for i in range(end):
                for j in range(end):
                    self.addLink(self.CoreSwitchList[i * end + j], self.AggSwitchList[x + i], bw=bw_c2a)

        # Agg -> Edge
        for x in range(0, self.iAggLayerSwitch, end):
            for i in range(end):
                for j in range(end):
                    self.addLink(self.AggSwitchList[x + i], self.EdgeSwitchList[x + j], bw=bw_a2e)

        # Edge -> Host
        for x in range(self.iEdgeLayerSwitch):
            for i in range(self.density):
                self.addLink(self.EdgeSwitchList[x], self.HostList[self.density * x + i], bw=bw_h2a)


def createTopo(pod: int = 4, density: int = 2, interactive: bool = False):
    topo = Fattree(pod, density)
    topo.createTopo()
    topo.createLink()

    net = Mininet(
        topo=topo,
        link=TCLink,
        controller=None,
        autoSetMacs=True,
    )
    
    net.start()

    # We must ensure the PYTHONPATH has our package
    env = os.environ.copy()
    src_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
    env["PYTHONPATH"] = src_dir
    
    # Import settings locally so we can match proxy/controller configs dynamically
    sys.path.insert(0, src_dir)
    from pqc_sdn.settings import get_settings
    settings = get_settings()
    
    base_port = settings.proxy.base_data_port
    proxy_processes = []

    # Use the project venv python (portable — works on any machine)
    _root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    venv_python = os.path.join(_root_dir, 'venv', 'bin', 'python3')
    python_bin = venv_python if os.path.exists(venv_python) else sys.executable

    try:
        # Start a SINGLE sw_proxy_async process that handles ALL switches.
        # It listens on base_data_port and multiplexes per-dpid sessions.
        sw_proxy_log = open('/tmp/sw_proxy_async.log', 'w')
        sw_proxy_proc = subprocess.Popen(
            [python_bin, '-m', 'pqc_sdn.apps.sw_proxy_async'],
            env=env,
            stdout=sw_proxy_log,
            stderr=subprocess.STDOUT,
            preexec_fn=os.setsid,
        )
        proxy_processes.append(sw_proxy_proc)
        logger.info(f'sw_proxy_async started (pid={sw_proxy_proc.pid}) on port {base_port}')

        import time as _time
        _time.sleep(1.0)  # give proxy time to bind the port

        for sw in net.switches:
            dpid = int(sw.dpid, 16)
            # All switches connect to the single sw_proxy_async listener
            os.system(f'ovs-vsctl set bridge {sw.name} protocols=OpenFlow13')
            os.system(f'ovs-vsctl set-controller {sw.name} tcp:127.0.0.1:{base_port}')
            logger.info(f'  switch {sw.name} (dpid={dpid}) → tcp:127.0.0.1:{base_port}')

            # Create OVSDB QoS queues so OFPActionSetQueue(queue_id=0/1) works.
            # Queue 0 = strict priority (latency-sensitive), Queue 1 = bulk.
            for port in sw.intfList():
                if port.name == "lo":
                    continue
                os.system(
                    f"ovs-vsctl set port {port.name} "
                    f"qos=@qos -- "
                    f"--id=@qos create QoS type=linux-htb "
                    f"queues:0=@q0 queues:1=@q1 -- "
                    f"--id=@q0 create Queue other-config:min-rate=1000000 other-config:max-rate=10000000 other-config:priority=100 -- "
                    f"--id=@q1 create Queue other-config:min-rate=1000000 other-config:max-rate=10000000 other-config:priority=10"
                    f" >/dev/null 2>&1"
                )

        time.sleep(2) # let proxies boot

        # Wait until all switches have connected (up to 60s)
        info("*** Waiting for all switches to connect to controller...\n")
        import urllib.request as _ur
        deadline = time.time() + 60
        while time.time() < deadline:
            try:
                raw = _ur.urlopen('http://127.0.0.1:9101/metrics', timeout=2).read().decode()
                for line in raw.splitlines():
                    if line.startswith('pqc_active_sessions '):
                        sessions = float(line.split()[1])
                        info(f"*** pqc_active_sessions={sessions:.0f}/20\n")
                        if sessions >= 20:
                            break
                else:
                    time.sleep(1)
                    continue
                break
            except Exception:
                time.sleep(1)
        else:
            info("*** Warning: not all switches connected after 60s, proceeding anyway\n")

        # Give LLDP topology discovery a moment to settle
        info("*** Waiting 5s for topology discovery to settle...\n")
        time.sleep(5)

        # ── Automated QoS + connectivity test ────────────────────────────────
        h001 = net.get('h001')
        h002 = net.get('h002')
        h003 = net.get('h003')
        h004 = net.get('h004')

        h001_ip = h001.IP()
        h002_ip = h002.IP()
        h004_ip = h004.IP()

        # Basic connectivity
        info(f"*** Ping h001({h001_ip}) -> h002({h002_ip}): ")
        result = h001.cmd(f'ping -c 3 -W 2 {h002_ip}')
        loss_line = [l for l in result.splitlines() if 'packet loss' in l]
        info(loss_line[0] if loss_line else "no result")

        # Bulk traffic (DSCP 0 → Queue 1)
        info(f"*** Starting bulk iperf h001->h002 (DSCP 0, Queue 1, 9 Mbit/s)...\n")
        h002.cmd('iperf -s -D')
        time.sleep(0.5)
        h001.cmd(f'iperf -c {h002_ip} -t 15 -b 9M &')

        # Latency-sensitive ping under congestion (DSCP EF=46 → Queue 0)
        time.sleep(1)
        info(f"*** Ping h003->h004 with DSCP EF (Queue 0) under congestion:\n")
        ping_result = h003.cmd(f'ping -Q 0xb8 -c 10 -W 2 {h004_ip}')
        for line in ping_result.splitlines():
            if 'rtt' in line or 'packet loss' in line:
                info(f"    {line}\n")

        # Check metrics are live
        info("*** Checking Prometheus metrics...\n")
        import urllib.request as _ur
        try:
            raw = _ur.urlopen('http://127.0.0.1:9101/metrics', timeout=2).read().decode()
            for line in raw.splitlines():
                if any(k in line for k in ['pqc_throughput', 'pqc_overhead', 'pqc_active_sessions', 'pqc_handshake']):
                    if not line.startswith('#'):
                        info(f"    {line}\n")
        except Exception as e:
            info(f"    metrics check failed: {e}\n")

        info("*** Automated tests done.\n")

        # Start real DSCP-marked traffic flows to generate live Prometheus data.
        # Flows run in background threads; control returns immediately for CLI.
        try:
            from traffic_gen import run_traffic
            import threading
            info("*** Starting DSCP-marked traffic flows (BE/EF/CS6)...\n")
            threading.Thread(
                target=run_traffic, args=(net,),
                kwargs={'duration': 300, 'bandwidth': '10M'},
                daemon=True, name='traffic-gen',
            ).start()
        except Exception as e:
            info(f"*** traffic_gen skipped: {e}\n")

        if interactive:
            from mininet.cli import CLI
            info("*** Entering interactive CLI (Ctrl-D or 'exit' to quit)...\n")
            CLI(net)

    finally:
        # SIN 4 FIXED: Reliable cleanup block guarantees zombies are purged
        info("*** Stopping Mininet and tearing down proxies...\n")
        net.stop()
        for p in proxy_processes:
            try:
                os.killpg(os.getpgid(p.pid), signal.SIGKILL)
            except Exception as e:
                logger.debug(f"Process kill error: {e}")


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--interactive', action='store_true', help='Drop into Mininet CLI after tests')
    args = parser.parse_args()
    setLogLevel('info')
    if os.getuid() != 0:
        logger.error("Must run as root (sudo python scripts/run_mininet.py)")
    else:
        createTopo(pod=4, density=2, interactive=args.interactive)
