"""Statistics of the threat benchmark (results/threats). One value per repetition,
95% t-intervals, Welch tests with Holm correction within each family."""
import collections, json, math, sys
from pathlib import Path
import numpy as np
from scipy import stats

D = Path(__file__).parent / "results" / (sys.argv[1] if len(sys.argv) > 1 else "threats")
load = lambda n: json.loads((D / f"{n}.json").read_text())


def show(x):
    x = np.asarray(x, float)
    return f"{x.mean():.1f}±{stats.t.ppf(.975, len(x) - 1) * x.std(ddof=1) / math.sqrt(len(x)):.1f}"


def holm(title, tests):
    """tests: (label, values a, values b)"""
    p = [stats.ttest_ind(a, b, equal_var=False).pvalue for _, a, b in tests]
    adj, run = [0] * len(p), 0
    for i, j in enumerate(np.argsort(p)):
        run = max(run, min(1, (len(p) - i) * p[j]))
        adj[j] = run
    print(f"-- {title} (family of {len(p)})")
    for (l, a, b), q in zip(tests, adj):
        print(f"   {l:42s} {np.mean(a):8.1f} against {np.mean(b):8.1f}  {100 * (np.mean(a) / np.mean(b) - 1):+7.1f}%  pHolm={q:.2g}{'' if q < .05 else '  n.s.'}")


A = load("attacks")
print("== attacks: successes / trials, refusals logged, recovery ms median (min to max)")
for c, a in dict.fromkeys((r["config"], r["attack"]) for r in A):
    x = [r for r in A if (r["config"], r["attack"]) == (c, a)]
    rec = [r["recovery_ms"] for r in x if r["recovery_ms"]]
    print(f"{c:7s}{a:18s}{sum(r['success'] for r in x):3d}/{len(x)}  refused {sum(r['refused'] > 0 for r in x):3d}  " +
          (f"{np.median(rec):.0f} ({min(rec):.0f} to {max(rec):.0f})" if rec else "channel not cut"))
V2 = D.parent / "dscp_v2" / "dscp.json"       # repeated after the window was corrected
R = json.loads(V2.read_text()) if V2.exists() else load("dscp")
print("\nDSCP data from", V2 if V2.exists() else "threats (first build, window not corrected)")
g, dl, p99 = (collections.defaultdict(list) for _ in range(3))
cfgs, scen = (list(dict.fromkeys(r[k] for r in R)) for k in ("config", "scenario"))
for r in R:
    for s, v in r["streams"].items():
        k = r["scenario"], s, r["config"]
        g[k].append(v["latency_ms"]["p50"]); p99[k].append(v["latency_ms"]["p99"]); dl[k].append(100 * v["delivered"] / v["sent"])
for t, d in (("median setup latency ms", g), ("99th percentile ms", p99), ("delivered %", dl)):
    print(f"\n== dscp: {t}, mean of repetitions\n{'':24s}" + "".join(f"{c:>16s}" for c in cfgs))
    for sc, s in dict.fromkeys(k[:2] for k in d):
        print(f"{sc:13s}{s:11s}" + "".join(f"{show(d[sc, s, c]):>16s}" for c in cfgs))
print("repetitions", len(R) // len(cfgs) // len(scen), "max sender delay ms", round(max(r["sender_late_ms"] for r in R), 1))
U = {s: "voice" if s == "types" else "urgent" for s in scen}
holm("urgent: limited priority against none", [(s, g[s, U[s], "n_kem_cap"], g[s, U[s], "n_kem"]) for s in scen])
holm("urgent: priority without limit against none", [(s, g[s, U[s], "n_kem_prio"], g[s, U[s], "n_kem"]) for s in scen])
holm("urgent: n_kem_cap against n_rpk_cap", [(s, g[s, U[s], "n_kem_cap"], g[s, U[s], "n_rpk_cap"]) for s in scen])
N = {s: "bulk" if s == "types" else "normal" for s in scen}
holm("ordinary: limited priority against none", [(s, g[s, N[s], "n_kem_cap"], g[s, N[s], "n_kem"]) for s in scen])
H = load("hsflood")
h = collections.defaultdict(list)
for r in H:
    h[r["config"], r["limit"], r["rate"]].append(r)
print("\n== connection flood: registration p50 ms, p95 ms, ctrl CPU %, failures/attempts")
for (c, l, rate), x in h.items():
    print(f"{c:6s} limit={l!s:5} {rate:5d}/s  " + "  ".join(f"{show(v):>12s}" for v in (
        [r["ready_ms"]["p50"] for r in x], [r["ready_ms"]["p95"] for r in x], [r["ctrl_cpu_pct"] for r in x])) +
        f"  {sum(r['failures'] for r in x)}/{sum(r['failures'] + r['ready_ms']['n'] for r in x)}  opened/s {np.mean([r['flood']['opened'] for r in x]) / 4 if rate else 0:.0f}")
P = lambda c, l, r, k="p50": [y["ready_ms"][k] for y in h[c, l, r]]
C = lambda c, l, r: [y["ctrl_cpu_pct"] for y in h[c, l, r]]
cs = [c for c in ("n_rpk", "n_psk", "n_sig", "n_kem") if (c, False, 0) in h]
holm("registration at 1000/s against no flood", [(f"{c} limit={l}", P(c, l, 1000), P(c, False, 0)) for c in cs for l in (False, True)])
holm("CPU at 1000/s against n_rpk, no rate limit", [(c, C(c, False, 1000), C("n_rpk", False, 1000)) for c in cs[1:]] +
     ([("n_kem against n_psk", C("n_kem", False, 1000), C("n_psk", False, 1000))] if "n_psk" in cs else []))
