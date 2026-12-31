"""Statistics of the full Mininet run. Prints every number used in the paper and
writes results/summary.json (summary_NAME.json for another folder: analyze.py main_v2). Each repetition contributes one value; intervals are
95% t-intervals; tests are Welch's with Holm correction within each family."""
import collections
import json
import math
import sys
from pathlib import Path

import numpy as np
from scipy import stats

D = Path(__file__).parent / "results" / (sys.argv[1] if len(sys.argv) > 1 else "mininet")
load = lambda n: json.loads((D / f"{n}.json").read_text())
ORDER = ["plain", "n_classical", "n_hybrid", "n_x509", "n_x509_chain", "n_rpk", "n_psk", "n_sig", "n_kem", "stunnel_l5"]
ORDER = [c for c in ORDER if any(r["config"] == c for r in load("wire"))]
PSK = "n_psk" in ORDER
S = {}


def ci(x):
    x = np.asarray(x, float)
    return x.mean(), (stats.t.ppf(.975, len(x) - 1) * x.std(ddof=1) / math.sqrt(len(x)) if len(x) > 1 else 0.0)


def group(rows, keys, val):
    g = collections.defaultdict(list)
    for r in rows:
        v = val(r)
        if v is not None:
            g[tuple(r[k] for k in keys)].append(v)
    return g


def family(title, g, pairs, show=True):
    """pairs: (key a, key b). Holm-corrected Welch tests of a against b."""
    res = []
    for a, b in pairs:
        x, y = g[a], g[b]
        same = np.std(x) == 0 and np.std(y) == 0
        p = (0.0 if np.mean(x) != np.mean(y) else 1.0) if same else stats.ttest_ind(x, y, equal_var=False).pvalue
        res.append([a, b, 100 * (np.mean(x) / np.mean(y) - 1), p])
    run = 0
    for i, j in enumerate(np.argsort([r[3] for r in res])):
        run = max(run, min(1, (len(res) - i) * res[j][3]))
        res[j].append(run)
    if show:
        print(f"-- {title} (family of {len(res)})")
        for a, b, d, _, ph in res:
            print(f"   {str(a):38s} vs {str(b[0]):13s} {d:+7.1f}%  pHolm={ph:.2g}{'' if ph < .05 else '  n.s.'}")
    S[title] = [[list(a), list(b), round(d, 2), float(ph)] for a, b, d, _, ph in res]
    RAW[title] = [(a, b, d, p) for a, b, d, p, _ in res]


RAW = {}


def tost(title, g, pairs, margin):
    """Equivalence of the means within the margin, Holm-corrected."""
    ps = []
    for a, b in pairs:
        x, y = np.asarray(g[a], float), np.asarray(g[b], float)
        va, vb = x.var(ddof=1) / len(x), y.var(ddof=1) / len(y)
        se, d = math.sqrt(va + vb), x.mean() - y.mean()
        df = (va + vb) ** 2 / (va ** 2 / (len(x) - 1) + vb ** 2 / (len(y) - 1))
        ps.append((a, b, d, max(stats.t.sf((d + margin) / se, df), stats.t.cdf((d - margin) / se, df))))
    print(f"-- {title}: equivalence within {margin} (family of {len(ps)})")
    run = 0
    for i, (a, b, d, p) in enumerate(sorted(ps, key=lambda r: r[3])):
        run = max(run, min(1, (len(ps) - i) * p))
        print(f"   {str(a):38s} vs {str(b[0]):13s} {d:+.3f}  pHolm={run:.2g} {'equivalent' if run < .05 else 'NOT SHOWN'}")
        S[f"tost {title}|{a}|{b}"] = [float(d), float(run)]


def table(title, rows, xs, xkey, val, fmt="{:.1f}±{:.1f}"):
    print(f"\n== {title}\n{'':14s}" + "".join(f"{x!s:>16}" for x in xs))
    g = group(rows, ["config", xkey], val)
    for c in ORDER:
        if any((c, x) in g for x in xs):
            print(f"{c:14s}" + "".join(f"{fmt.format(*ci(g[c, x])):>16}" if (c, x) in g else f"{'':>16}" for x in xs))
    S[title] = {f"{c}|{x}": [*map(float, ci(v)), len(v)] for (c, x), v in g.items()}
    return g


NEW, BASE = ("n_kem", "n_sig"), ("n_rpk", "n_psk", "n_x509") if PSK else ("n_rpk", "n_x509")
w = load("wire")
print("== wire: median bytes up, down, segments, range")
for c in ORDER:
    r = [x for x in w if x["config"] == c]
    u, d = [x["bytes_up"] for x in r], [x["bytes_down"] for x in r]
    S[f"wire|{c}"] = [float(np.median(u)), float(np.median(d))]
    print(f"{c:14s}{np.median(u):8.0f}{np.median(d):8.0f}  total {np.median(u)+np.median(d):7.0f}  segs "
          f"{np.median([x['segs_up'] for x in r]):.0f}/{np.median([x['segs_down'] for x in r]):.0f}  range {max(np.ptp(u), np.ptp(d))}  n={len(r)}")

R = load("rtt_loss")
print("\nfailures:", {n: sum(x["failures"] for x in load(n)) for n in ("rtt_loss", "storm", "storm_emu", "arrival_emu")},
      "connections:", sum(x["ready_ms"]["n"] for n in ("rtt_loss", "storm", "storm_emu", "arrival_emu") for x in load(n)))
noloss = [r for r in R if not r["loss_pct"]]
xs = [0, 2, 10, 50, 100]
g = table("registration p50 ms, no loss, by RTT", noloss, xs, "rtt_ms", lambda r: r["ready_ms"]["p50"])
family("registration", g, [((a, x), (b, x)) for a in NEW for b in BASE for x in xs])
print("slope = round trips:", {c: round(float(np.polyfit(xs[1:], [np.mean(g[c, x]) for x in xs[1:]], 1)[0]), 2) for c in ORDER})
for rtt in (10, 50):
    for q in ("p50", "p95"):
        h = table(f"registration {q} ms at {rtt} ms RTT by loss %", [r for r in R if r["rtt_ms"] == rtt], [0, 1, 2], "loss_pct",
                  lambda r: r["ready_ms"][q])
N = [20, 45, 80, 125]
g = table("storm: all registered ms (instrumented)", load("storm_emu"), N, "n_switches", lambda r: r["all_ready_ms"])
family("storm time" + (", means, EXPLORATORY, the planned test is Mann-Whitney below" if PSK else ""), g, [((a, x), (b, x)) for a in NEW for b in BASE for x in N])
st = load("storm")
for side in ("ctrl", "sw"):
    g = table(f"storm: {side} CPU ms (real OVS)", st, N, "n_switches", lambda r: 1e3 * r[f"{side}_cpu_s"], "{:.0f}±{:.0f}")
    family(f"storm {side} CPU", g, [((a, x), (b, x)) for a in NEW for b in BASE for x in N])
    table(f"storm: {side} RSS MB", st, N, "n_switches", lambda r: r[f"{side}_rss_mb"])
A = load("arrival_emu")
rates = [10, 30, 60, 90]
for q in ("p50", "p95"):
    g = table(f"arrival {q} ms", A, rates, "rate", lambda r: r["ready_ms"][q])
    if q == "p50":
        family("arrival p50", g, [((a, x), (b, x)) for a in NEW for b in BASE for x in rates])
table("arrival ctrl CPU %", A, rates, "rate", lambda r: r["ctrl_cpu_pct"])
F = load("flood")
fr = [300, 1000, 2000]
g = table("flood p50 ms", F, fr, "rate", lambda r: r["latency_ms"]["p50"], "{:.2f}±{:.2f}")
family("flood p50", g, [((a, x), (b, x)) for a in NEW for b in (("plain", "n_rpk", "n_psk") if PSK else ("plain", "n_rpk")) for x in fr[:2]])
if PSK:
    tost("flood p50", g, [(("n_kem", x), (b, x)) for b in ("n_rpk", "n_psk") for x in fr[:2]], 0.1)
table("flood delivered %", F, fr, "rate", lambda r: 100 * r["delivered"] / r["sent"], "{:.2f}±{:.2f}")
table("flood ctrl CPU %", F, fr, "rate", lambda r: r["ctrl_cpu_pct"])
print("\n== traffic analysis")
for r in load("traffic_analysis"):
    print(f"{r['config']:16s} acc {r['accuracy']:.3f} MI {r['mutual_info_bits']:.2f}/{r['label_entropy_bits']:.2f} sizes {r['distinct_sizes']:4d} bytes {r['mean_wire_bytes']:.0f} matched {r['matched']}/{r['sent']}")
(D.parent / ("summary.json" if D.name == "mininet" else f"summary_{D.name}.json")).write_text(json.dumps(S, indent=1))

print("\n== storm: median of the repetitions, and repetitions above 900 ms (lost SYN, 1 s TCP timer)")
e = load("storm_emu")
lost = [(r["config"], r["n_switches"], r["rep"]) for r in e if r["all_ready_ms"] is None]
print("mass reconnections that never completed (ranked last):", lost or "none")
for r in e:
    r["all_ready_ms"] = math.inf if r["all_ready_ms"] is None else r["all_ready_ms"]
for c in ORDER:
    print(f"{c:14s}" + "".join(f"{np.median(v):9.1f} ({sum(x > 900 for x in v)})" for v in
          ([r["all_ready_ms"] for r in e if r["config"] == c and r["n_switches"] == n] for n in N)))
med = {(c, n): [r["all_ready_ms"] for r in e if r["config"] == c and r["n_switches"] == n] for c in ORDER for n in N}
if PSK:                 # the planned test of main_v2, see ANALYSIS_PLAN.md
    mw = sorted((stats.mannwhitneyu(med["n_kem", n], med[b, n]).pvalue, b, n) for b in ("n_rpk", "n_psk") for n in N)
    run = 0
    print(f"-- storm time, Mann-Whitney, n_kem (family of {len(mw)})")
    for i, (p, b, n) in enumerate(mw):
        run = max(run, min(1, (len(mw) - i) * p))
        x, y = np.median(med["n_kem", n]), np.median(med[b, n])
        print(f"   {n:4d} switches vs {b:6s} {x:7.1f} against {y:7.1f} ms  {100 * (x / y - 1):+6.1f}%  pHolm={run:.2g}{'' if run < .05 else '  n.s.'}")
else:
    print("Mann-Whitney, n_kem against n_rpk:", {n: float(f"{stats.mannwhitneyu(med['n_kem', n], med['n_rpk', n]).pvalue:.2g}") for n in N})
    print("Mann-Whitney, n_sig against n_rpk:", {n: float(f"{stats.mannwhitneyu(med['n_sig', n], med['n_rpk', n]).pvalue:.2g}") for n in N})


# ANALYSIS_PLAN.md, bullet 1, as recorded on 2026-12-22: ONE Holm family over registration,
# controller and switch CPU of a mass reconnection, and registration during arrivals.
if PSK:
    one = [(t, *r) for t in ("registration", "storm ctrl CPU", "storm sw CPU", "arrival p50") for r in RAW[t]]
    adj, run = [0.0] * len(one), 0.0
    for i, j in enumerate(np.argsort([r[4] for r in one])):
        run = max(run, min(1, (len(one) - i) * one[j][4]))
        adj[j] = run
    print(f"\n-- PLAN BULLET 1 AS ONE FAMILY (family of {len(one)}), n_kem and n_sig against n_psk and n_rpk")
    for (t, a, b, d, p), q in sorted(zip(one, adj), key=lambda z: (z[0][0], str(z[0][1]), str(z[0][2]))):
        if b[0] in ("n_psk", "n_rpk"):
            print(f"   {t:15s} {str(a):24s} vs {b[0]:6s} {d:+7.1f}%  p={p:.2g}  pHolm={q:.2g}{'' if q < .05 else '  n.s.'}")
    S["plan bullet 1, one family"] = [[t, list(a), list(b), round(d, 2), float(q)] for (t, a, b, d, p), q in zip(one, adj)]
    (D.parent / f"summary_{D.name}_onefamily.json").write_text(json.dumps(S["plan bullet 1, one family"], indent=1))

