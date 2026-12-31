"""
traffic_gen.py — Real iperf3 traffic flows between Mininet hosts.

Starts three simultaneous iperf3 flows, each with a distinct DSCP class
so the PQC-SDN PolicyEngine applies different ciphers to each:

  DSCP  0 (BE)  h1 → h9   → AES-128-GCM
  DSCP 46 (EF)  h2 → h10  → ChaCha20-Poly1305
  DSCP 48 (CS6) h3 → h11  → AES-256-GCM

These generate real OFPPortStatsReply events in Ryu → real THROUGHPUT_BPS
and LINK_UTILIZATION values in Prometheus → live line graphs in Grafana
and the management dashboard.

Requires: iperf3 installed on Mininet hosts (install with `apt install iperf3`)

Usage (inside run_mininet.py CLI or standalone):
    python3 scripts/traffic_gen.py [--duration 300] [--bandwidth 10M]
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import threading
import time


def _iperf3_server(host, kill_existing: bool = True):
    """Start iperf3 server on host (Mininet host object or hostname string)."""
    if kill_existing:
        _run_host(host, 'pkill iperf3 2>/dev/null; true')
        time.sleep(0.2)
    _run_host(host, 'iperf3 -s -D --logfile /tmp/iperf3_server.log')
    time.sleep(0.3)


def _run_host(host, cmd: str) -> str:
    """Run a shell command on a Mininet host (or local shell as fallback)."""
    if hasattr(host, 'cmd'):
        return host.cmd(cmd)
    return subprocess.getoutput(cmd)


def run_traffic(net, duration: int = 300, bandwidth: str = '10M') -> None:
    """
    Launch three parallel iperf3 flows with different DSCP markings.

    net: Mininet network object (must have get() method)
    duration: seconds each flow runs
    bandwidth: iperf3 target bandwidth (e.g. '10M', '100M')
    """
    flows = [
        ('h1',  'h9',  0,  'BE',  'AES-128-GCM'),
        ('h2',  'h10', 46, 'EF',  'ChaCha20-Poly1305'),
        ('h3',  'h11', 48, 'CS6', 'AES-256-GCM'),
    ]

    active_threads: list[threading.Thread] = []

    for src_name, dst_name, dscp, dscp_label, cipher in flows:
        try:
            src_host = net.get(src_name)
            dst_host = net.get(dst_name)
        except Exception:
            print(f'  [traffic_gen] WARNING: hosts {src_name}/{dst_name} not found — skipping flow')
            continue

        # Start server on dst
        _iperf3_server(dst_host)
        dst_ip = dst_host.IP() if hasattr(dst_host, 'IP') else _run_host(dst_host, 'hostname -I').split()[0]

        def _run_flow(src=src_host, dst_ip=dst_ip, dscp=dscp,
                      label=dscp_label, cipher=cipher):
            cmd = (
                f'iperf3 -c {dst_ip} '
                f'--dscp {dscp} '
                f'-t {duration} '
                f'-b {bandwidth} '
                f'--logfile /tmp/iperf3_{label}.log '
                f'-Z'  # zero-copy mode
            )
            print(f'  [traffic_gen] {src.name if hasattr(src, "name") else src} '
                  f'→ {dst_ip}  DSCP={dscp} ({label}) → {cipher}  {bandwidth} for {duration}s')
            _run_host(src, cmd)
            print(f'  [traffic_gen] Flow DSCP={dscp} ({label}) complete')

        t = threading.Thread(target=_run_flow, daemon=True,
                              name=f'flow-dscp{dscp}')
        t.start()
        active_threads.append(t)

    if not active_threads:
        print('[traffic_gen] No flows started — check that hosts h1-h11 exist in the topology')
        return

    print(f'[traffic_gen] {len(active_threads)} flows running for {duration}s...')
    for t in active_threads:
        t.join()
    print('[traffic_gen] All flows complete')


def main() -> int:
    parser = argparse.ArgumentParser(description='Generate real Mininet iperf3 traffic')
    parser.add_argument('--duration', type=int, default=300,
                        help='Flow duration in seconds (default 300)')
    parser.add_argument('--bandwidth', default='10M',
                        help='Target bandwidth per flow (default 10M)')
    args = parser.parse_args()

    # Try to connect to a running Mininet via its Python API
    try:
        from mininet.net import Mininet
        from mininet.cli import CLI
        # If Mininet is running, we can interact via its REST API or a shared reference.
        # In practice, run this script from inside run_mininet.py's net.interact() shell.
        print('[traffic_gen] Run this script from inside the Mininet CLI:')
        print('  mininet> py exec(open("scripts/traffic_gen.py").read()); run_traffic(net)')
        return 1
    except ImportError:
        pass

    # Standalone fallback: use local iperf3 between localhost pairs
    print('[traffic_gen] Standalone mode — running local iperf3 flows')
    print(f'  Duration: {args.duration}s  Bandwidth: {args.bandwidth}')

    flows = [
        (0,  'BE',  'AES-128-GCM'),
        (46, 'EF',  'ChaCha20-Poly1305'),
        (48, 'CS6', 'AES-256-GCM'),
    ]

    # Start iperf3 servers
    servers = []
    base_port = 5201
    for i, (dscp, label, cipher) in enumerate(flows):
        port = base_port + i
        srv = subprocess.Popen(
            ['iperf3', '-s', '-p', str(port), '--logfile', f'/tmp/iperf3_srv_{label}.log'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        servers.append(srv)

    time.sleep(0.5)

    threads = []
    for i, (dscp, label, cipher) in enumerate(flows):
        port = base_port + i

        def _client(port=port, dscp=dscp, label=label, cipher=cipher):
            cmd = ['iperf3', '-c', '127.0.0.1', '-p', str(port),
                   '-t', str(args.duration), '-b', args.bandwidth,
                   '--dscp', str(dscp),
                   '--logfile', f'/tmp/iperf3_{label}.log']
            print(f'  localhost:{port}  DSCP={dscp} ({label}) → {cipher}  {args.bandwidth}')
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        t = threading.Thread(target=_client, daemon=True)
        t.start()
        threads.append(t)

    for t in threads:
        t.join()

    for srv in servers:
        srv.terminate()

    print('[traffic_gen] Done')
    return 0


if __name__ == '__main__':
    sys.exit(main())
