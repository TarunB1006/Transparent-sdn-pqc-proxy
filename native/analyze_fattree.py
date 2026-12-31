"""Fat-tree data plane results: means, 95% intervals, Welch/Holm against
plaintext and TOST equivalence. Margins were taken over from the earlier
version of the paper before these data were looked at: 0.05 ms and 1 Mb/s."""
import json, os, sys
import numpy as np
from scipy import stats
H = os.path.dirname(os.path.abspath(__file__))
D = json.load(open(os.path.join(H, "results", sys.argv[1] if len(sys.argv) > 1 else "fattree", "fattree.json")))
CFG = ["plain", "n_rpk", "n_sig", "n_kem", "n_kem_cap"]
MARGIN = {"rtt_ms": 0.05, "iperf_mbps": 1.0}
def vals(k, c, f): return np.array([r[f] for r in D if r["k"] == k and r["config"] == c], float)
def ci(x): return stats.t.ppf(.975, len(x)-1) * x.std(ddof=1) / len(x)**.5
def holm(ps):
    o = np.argsort(ps); out = [0]*len(ps); m = 0
    for i, j in enumerate(o):
        m = max(m, min(1, ps[j]*(len(ps)-i))); out[j] = m
    return out
def tost(a, b, d):
    va, vb = a.var(ddof=1)/len(a), b.var(ddof=1)/len(b); se = (va+vb)**.5
    if se == 0: return 0.0 if abs(a.mean()-b.mean()) < d else 1.0
    df = (va+vb)**2/(va**2/(len(a)-1)+vb**2/(len(b)-1)); x = a.mean()-b.mean()
    return max(stats.t.sf((x+d)/se, df), stats.t.cdf((x-d)/se, df))
KS = sorted({r["k"] for r in D})
print("rows", len(D), "lost pings", sum(r["lost"] for r in D),
      "runs with a missing switch", sum(r["still_connected"] != r["switches"] for r in D))
for f in ["rtt_ms", "iperf_mbps", "ctrl_cpu_s", "sw_cpu_s"]:
    print("\n==", f, "mean ± 95% interval"); print("k".ljust(5) + "".join(c.rjust(18) for c in CFG))
    for k in KS:
        print(str(k).ljust(5) + "".join(f"{vals(k,c,f).mean():.3f}±{ci(vals(k,c,f)):.3f}".rjust(18) for c in CFG))
    if f in MARGIN:
        t = [(k, c) for k in KS for c in CFG[1:]]
        w = holm([stats.ttest_ind(vals(k,c,f), vals(k,"plain",f), equal_var=False).pvalue for k, c in t])
        e = holm([tost(vals(k,c,f), vals(k,"plain",f), MARGIN[f]) for k, c in t])
        for (k, c), p, q in zip(t, w, e):
            print(f"  k={k:<3}{c:<10} diff {vals(k,c,f).mean()-vals(k,'plain',f).mean():+.3f}  Welch pHolm={p:.2g}  TOST pHolm={q:.2g} {'equivalent' if q<.05 else 'NOT SHOWN'}")
