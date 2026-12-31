"""Statistics of results/hybrid and results/onos as planned in ANALYSIS_PLAN.md (last two sections).
Two-sided, 5%, one Holm family per measure across pairs and sizes. Every repetition is one value.
    python3 analyze_hybrid_onos.py > results/analysis_v2/analysis_hybrid_onos.txt"""
import collections
import json
import math
from pathlib import Path

import numpy as np
from scipy import stats

R = Path(__file__).parent / "results"
load = lambda f: json.loads((R / f).read_text())


def ci(x):
    x = np.asarray(x, float)
    return x.mean(), stats.t.ppf(.975, len(x) - 1) * x.std(ddof=1) / math.sqrt(len(x))


def group(rows, keys, val):
    g = collections.defaultdict(dict)
    for r in rows:
        g[tuple(r[k] for k in keys)][r["rep"]] = val(r)
    return {k: [v[i] for i in sorted(v)] for k, v in g.items()}


def holm(ps):
    out, run = [0] * len(ps), 0
    for i, j in enumerate(np.argsort(ps)):
        run = max(run, min(1, (len(ps) - i) * ps[j]))
        out[j] = run
    return out


def tests(title, g, pairs, xs, fn, mid=np.mean):
    rows = [(a, b, x, mid(g[a, x]), mid(g[b, x]), fn(g[a, x], g[b, x])) for x in xs for a, b in pairs]
    print(f"\n-- {title} (Holm family of {len(rows)})")
    for (a, b, x, ma, mb, p), ph in zip(rows, holm([r[5] for r in rows])):
        print(f"   {x:>4} {a:6s} vs {b:11s} {ma:9.4g} vs {mb:9.4g}  {100 * (ma / mb - 1):+6.1f}%  p={p:.2g} pHolm={ph:.2g}{'' if ph < .05 else '  n.s.'}")


def table(title, g, cfgs, xs, k=1):
    print(f"\n-- {title}: mean ± 95% CI [median]")
    for c in cfgs:
        print(f"   {c:11s}" + "  ".join(f"{x}: {ci(np.array(g[c, x]) * k)[0]:.1f}±{ci(np.array(g[c, x]) * k)[1]:.1f} [{np.median(g[c, x]) * k:.1f}]" for x in xs))


welch = lambda a, b: stats.ttest_ind(a, b, equal_var=False).pvalue
paired = lambda a, b: stats.ttest_rel(a, b).pvalue
inf = lambda v: [np.inf if x is None else x for x in v]
mwu = lambda a, b: stats.mannwhitneyu(inf(a), inf(b), alternative="two-sided").pvalue

print("=" * 30, "HYBRID (Ryu)", json.dumps(load("hybrid/meta.json")))
C = load("hybrid/meta.json")["configs"]
P = [("n_hyb", b) for b in ("n_kem", "n_psk_h", "n_psk_h768", "n_rpk_h")]
N = [20, 45, 80, 125]
print("\n-- bytes both ways: values over repetitions")
w = collections.defaultdict(collections.Counter)
for r in load("hybrid/wire.json"):
    w[r["config"]][r["bytes_up"] + r["bytes_down"]] += 1
for c in C:
    print(f"   {c:11s} {dict(w[c])}")
S = load("hybrid/storm.json")
for k, t in (("ctrl_cpu_s", "controller side CPU"), ("sw_cpu_s", "switch-side proxy CPU")):
    g = group(S, ("config", "n_switches"), lambda r: r[k])
    table(f"storm {t} (ms)", g, [c for c in C if (c, 20) in g], N, 1000)
    tests(f"1. {t}, Welch", g, P, N, welch)
E_ = load("hybrid/storm_emu.json")
g = group(E_, ("config", "n_switches"), lambda r: r["all_ready_ms"])
print("\nnever completed:", sum(v is None for x in g.values() for v in x))
table("storm_emu time until all are back (ms)", g, C, N)
tests("2. time until all are back, Mann-Whitney, medians shown", g, P, N, mwu, np.median)
print("   runs above 900 ms at 125:", {c: sum(v > 900 for v in g[c, 125]) for c in C})
q = load("hybrid/rtt_loss.json")
g = group([r for r in q if r["loss_pct"] == 0], ("config", "rtt_ms"), lambda r: r["ready_ms"]["p50"])
X = [0, 2, 10, 50, 100]
table("registration, median per repetition (ms), no loss", g, C, X)
tests("3. registration without loss, Welch", g, P, X, welch)
ps = []
for x in X:
    a, b = np.array(g["n_hyb", x]), np.array(g["n_kem", x])
    va, vb = a.var(ddof=1) / len(a), b.var(ddof=1) / len(b)
    se, d = math.sqrt(va + vb), a.mean() - b.mean()
    df = (va + vb) ** 2 / (va ** 2 / (len(a) - 1) + vb ** 2 / (len(b) - 1))
    ps.append((x, d, max(stats.t.sf((d + 5) / se, df), stats.t.cdf((d - 5) / se, df))))
print("\n-- 3b. TOST n_hyb = n_kem within 5 ms")
for (x, d, p), ph in zip(ps, holm([p[2] for p in ps])):
    print(f"   {x:>4} difference {d:+.3f} ms pHolm={ph:.2g}")
g = group([r for r in q if r["loss_pct"]], ("config", "rtt_ms", "loss_pct"), lambda r: r["ready_ms"]["p50"])
g95 = group([r for r in q if r["loss_pct"]], ("config", "rtt_ms", "loss_pct"), lambda r: r["ready_ms"]["p95"])
print("\n-- with loss (descriptive): mean of p50 / mean of p95")
for c in C:
    print(f"   {c:11s}" + "  ".join(f"{a}ms,{l}%: {np.mean(g[c, a, l]):.1f}/{np.mean(g95[c, a, l]):.1f}" for a in (10, 50) for l in (1, 2)))
# Files were copied on the VM between 08:13:27 and 08:13:46 (storm_emu, 20 switches, rows 34 to 42)
g = group(E_, ("config", "n_switches"), lambda r: r["all_ready_ms"])
sub = [r for i, r in enumerate(x for x in E_ if x["n_switches"] == 20) if not 34 <= i < 45]
s = group(sub, ("config", "n_switches"), lambda r: r["all_ready_ms"])
print("\n-- sensitivity: 20 switches without the rows measured during light file copying")
for a, b in P:
    print(f"   {a} vs {b}: median {np.median(s[a, 20]):.1f} vs {np.median(s[b, 20]):.1f} p={mwu(s[a, 20], s[b, 20]):.2g} (all rows p={mwu(g[a, 20], g[b, 20]):.2g})")

print("\n" + "=" * 30, "ONOS", json.dumps(load("onos/meta.json")))
C, N = ["plain", "n_kem", "n_hyb", "n_psk", "n_rpk"], [45, 125]
P = [(a, b) for a in ("n_kem", "n_hyb") for b in ("n_psk", "n_rpk")]


def exact(k, n):
    c = stats.binomtest(k, n).proportion_ci(.95, "exact")
    return f"{k}/{n} [{100 * c.low:.0f}, {100 * c.high:.0f}]%"


c = load("onos/compat.json")
print("\n-- compat")
for x in C:
    r = [y for y in c if y["config"] == x]
    print(f"   {x:6s} registered {exact(sum(y['registered'] for y in r), len(r))}  no ping lost {exact(sum(not y['ping_loss_pct'] for y in r), len(r))}"
          f"  first ping round without loss {sum(not y['first_ping_loss_pct'] for y in r)}/{len(r)}")
s = load("onos/storm.json")
for k, t in (("proxy_ctrl_cpu_s", "controller-side proxy CPU"), ("sw_cpu_s", "switch-side proxy CPU")):
    g = group(s, ("config", "n_switches"), lambda r: r[k])
    table(f"{t} (ms)", g, [x for x in C if x != "plain"], N, 1000)
    tests(f"{t}, paired t", g, P, N, paired)
table("ONOS CPU (ms, descriptive)", group(s, ("config", "n_switches"), lambda r: r["onos_cpu_s"]), C, N, 1000)
table("time until all are back (ms, descriptive)", group(s, ("config", "n_switches"), lambda r: r["all_ready_ms"]), C, N)
print("\n-- dpid takeover, counts of trials with exact 95% intervals")
g = collections.defaultdict(list)
for r in load("onos/dpid.json"):
    g[r["mode"], r["bind"], r["attacker_first"]].append(r)
for k in sorted(g):
    r = g[k]
    f = lambda key: exact(sum(bool(x[key]) for x in r), len(r))
    print(f"   {k[0]:10s} bind={k[1]!s:5} attacker first={k[2]!s:5} attacker registered {f('attacker_registered')}  gets commands {f('attacker_commands')}"
          f"  victim registered {f('victim_registered')} gets commands {f('victim_commands')}  victim cut {sum(x['victim_disconnected'] for x in r)}  refused by proxy {sum(x['proxy_refused'] for x in r)}")
