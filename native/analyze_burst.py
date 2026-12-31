"""Analysis of results/burst/burst.json as planned in ANALYSIS_PLAN.md ("Burst experiment").
One Holm family per measure over 3 sizes x 3 pairs (X against X_gate). Run with --sensitivity
to leave out repetition 0 at 45 switches (overlap with another experiment, see the plan)."""
import json
import math
import sys
from pathlib import Path

import numpy as np
from scipy import stats

D = Path(__file__).parent / "results" / "burst"
rows = json.loads((D / "burst.json").read_text())
SENS = "--sensitivity" in sys.argv
if SENS:
    rows = [r for r in rows if not (r["n_switches"] == 45 and r["rep"] == 0)]
SIZES = sorted({r["n_switches"] for r in rows})
PAIRS = [("n_kem", "n_kem_gate"), ("n_psk", "n_psk_gate"), ("n_classical", "n_classical_gate")]
STALL = 900.0
cell = lambda c, n: [r for r in rows if r["config"] == c and r["n_switches"] == n]
allr = lambda r: r["all_ready_ms"] if r["all_ready_ms"] is not None else math.inf


def holm(ps):
    order = sorted(range(len(ps)), key=lambda i: ps[i])
    adj, run = [0.0] * len(ps), 0.0
    for k, i in enumerate(order):
        run = max(run, min(1.0, (len(ps) - k) * ps[i]))
        adj[i] = run
    return adj


def tost(x, y, m):
    """Welch TOST that mean(y) - mean(x) lies within +-m."""
    x, y = np.asarray(x, float), np.asarray(y, float)
    vx, vy = x.var(ddof=1) / len(x), y.var(ddof=1) / len(y)
    se = math.sqrt(vx + vy)
    df = (vx + vy) ** 2 / (vx ** 2 / (len(x) - 1) + vy ** 2 / (len(y) - 1)) if se > 0 else 1e9
    d = y.mean() - x.mean()
    if se == 0:
        return d, 0.0 if abs(d) < m else 1.0
    p1 = 1 - stats.t.cdf((d + m) / se, df)
    p2 = stats.t.cdf((d - m) / se, df)
    return d, max(p1, p2)


print(f"burst experiment, {len(rows)} rows{' (sensitivity: without rep 0 at 45 switches)' if SENS else ''}")
print("\nper cell: reps, stalled reps (>900 ms), reps with ListenOverflows, median all-ready ms, "
      "median of per-rep p50 registration ms, mean ctrl CPU ms")
for n in SIZES:
    for c in ["plain", "n_rpk", "n_kem", "n_kem_gate", "n_psk", "n_psk_gate", "n_classical", "n_classical_gate"]:
        g = cell(c, n)
        a = [allr(r) for r in g]
        print(f"  n={n:3d} {c:17s} {len(g):2d}  stalled {sum(x > STALL for x in a):2d}  overflow {sum(r['listen_overflows'] > 0 for r in g):2d}"
              f"  all_ready {np.median(a):7.1f}  p50 {np.median([r['ready_ms']['p50'] for r in g]):6.1f}"
              f"  cpu {1000 * np.mean([r['ctrl_cpu_s'] for r in g]):6.0f}")

fam = {k: [] for k in ("fisher", "mw", "tost", "cpu")}
for n in SIZES:
    for a, b in PAIRS:
        x, y = cell(a, n), cell(b, n)
        sx, sy = sum(allr(r) > STALL for r in x), sum(allr(r) > STALL for r in y)
        fam["fisher"].append((n, a, f"{sx}/{len(x)} vs {sy}/{len(y)}", stats.fisher_exact([[sx, len(x) - sx], [sy, len(y) - sy]])[1]))
        u = stats.mannwhitneyu([allr(r) for r in x], [allr(r) for r in y], alternative="two-sided")
        fam["mw"].append((n, a, f"median {np.median([allr(r) for r in x]):.1f} vs {np.median([allr(r) for r in y]):.1f} ms, U={u.statistic:.0f}", u.pvalue))
        d, p = tost([r["ready_ms"]["p50"] for r in x], [r["ready_ms"]["p50"] for r in y], 5.0)
        fam["tost"].append((n, a, f"gate - none = {d:+.2f} ms (margin 5 ms)", p))
        cx, cy = [1000 * r["ctrl_cpu_s"] for r in x], [1000 * r["ctrl_cpu_s"] for r in y]
        t = stats.ttest_ind(cy, cx, equal_var=False)
        fam["cpu"].append((n, a, f"{np.mean(cx):.0f} vs {np.mean(cy):.0f} ms ({100 * (np.mean(cy) / np.mean(cx) - 1):+.1f}%)", t.pvalue))

titles = {"fisher": "1. stalled repetitions, Fisher exact (X vs X_gate)",
          "mw": "2. time until all switches are back, Mann-Whitney",
          "tost": "3. median registration time, equivalence within 5 ms (TOST; small p = equivalent)",
          "cpu": "4. controller CPU (10 ms resolution), Welch"}
for k, t in titles.items():
    print(f"\n{t}")
    adj = holm([p for *_, p in fam[k]])
    for (n, a, txt, p), q in zip(fam[k], adj):
        print(f"  n={n:3d} {a:12s} {txt:52s} p={p:.2g}  Holm={q:.2g}")

print("\nfor the record (planned Mann-Whitney of the main plan, not a new test): n_kem_gate against n_rpk and n_psk")
for n in SIZES:
    for ref in ("n_rpk", "n_psk"):
        x, y = [allr(r) for r in cell("n_kem_gate", n)], [allr(r) for r in cell(ref, n)]
        u = stats.mannwhitneyu(x, y, alternative="two-sided")
        print(f"  n={n:3d} n_kem_gate vs {ref:6s} median {np.median(x):6.1f} vs {np.median(y):6.1f} ms  p={u.pvalue:.2g}")
