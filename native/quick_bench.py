"""Loopback comparison of the channel modes: 125 simultaneous connections.
A quick indication only; the paper's numbers come from the Mininet runs."""
import os, random, statistics as st, time
import test_native as T
HZ = os.sysconf("SC_CLK_TCK")
def cpu(p):
    f = open(f"/proc/{p.pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / HZ
T.material()
res = {}
plan = [m for m in ("native-kem", "native", "tls-psk", "tls-rpk", "tls-x509") for _ in range(10)]
random.Random(1).shuffle(plan)
for m in plan:
    with T.Pair(m, binary=T.FAST) as pr:
        w = pr.switch(); w.sendall(b"x"); T.rx(pr.controller(), 1)
        c0 = [cpu(p) for p in pr.procs]; t = time.perf_counter()
        ss = [pr.switch() for _ in range(125)]
        for s in ss: s.sendall(b"x")
        for _ in ss: T.rx(pr.controller(), 1)
        dt = time.perf_counter() - t
        res.setdefault(m, []).append((dt * 1e3, *[(cpu(p) - c) * 1e3 for p, c in zip(pr.procs, c0)]))
print(f"{'mode':10s} {'all ready ms':>16s} {'ctrl CPU ms':>14s} {'switch CPU ms':>14s}   mean (sd), n=10")
for m, r in sorted(res.items()):
    print(f"{m:10s} " + " ".join(f"{st.mean(c):8.1f} ({st.stdev(c):4.1f})" for c in zip(*r)))
