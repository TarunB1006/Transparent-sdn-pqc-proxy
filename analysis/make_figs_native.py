"""Figures of the IEEE Access revision, from native/results. Writes paper_figs/access/.

    nice python3 paper_tools/make_figs_v27.py [wire storm load priority flood]

Drawn at print size. Intervals are 95% t-intervals over repetitions. Each configuration
has one colour and one marker everywhere, so identity never depends on colour alone.
"""
import json
import sys
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as mt
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
from analysis import ROOT, ci  # noqa: E402

N = ROOT / "native" / "results"
OUT = ROOT / "paper_figs" / "access"
W, CW = 505.12 / 72.27, 242.67 / 72.27
INK = "#191919"
plt.rcParams.update({
    "font.family": "serif", "font.size": 9, "text.color": INK, "axes.labelcolor": INK,
    "axes.labelsize": 9, "axes.labelweight": "bold", "axes.titlesize": 9, "axes.titleweight": "bold",
    "xtick.labelsize": 8, "ytick.labelsize": 8, "legend.fontsize": 8,
    "axes.spines.top": False, "axes.spines.right": False, "axes.linewidth": 0.7,
    "axes.grid": True, "axes.axisbelow": True, "grid.color": "#e4e4e4", "grid.linewidth": 0.6,
    "savefig.dpi": 600, "savefig.bbox": "tight", "savefig.pad_inches": 0.02,
})
S = {  # label, colour, marker
    "plain": ("Plaintext", "#757575", "o"),
    "n_kem": ("Proposed, signature-free", "#257de0", "*"),
    "n_rpk": ("TLS, raw public keys", "#f47230", "D"),
    "n_psk": ("TLS, pre-shared key", "#8c2d04", "X"),
    "n_sig": ("Proposed, signatures", "#00b894", "P"),
    "n_x509": ("TLS, certificates", "#f2a600", "s"),
    "n_classical": ("TLS, classical", "#ee7fac", "v"),
}
load = lambda f: json.loads((N / f).read_text())


def group(rows, key, val):
    g = defaultdict(list)
    for r in rows:
        g[key(r)].append(val(r))
    return g


def line(ax, xs, vals, c, styles=None, **kw):
    label, col, mk = (styles or S)[c]
    m, h = zip(*[ci(v)[:2] for v in vals])
    ax.errorbar(xs, m, yerr=h, color=col, marker=mk, ms=7.5 if mk == "*" else 4.6, mec="white", mew=0.4,
                lw=1.5, elinewidth=0.9, capsize=2, label=label, **kw)


def legend(fig, ax, n=6):
    h, l = ax.get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", bbox_to_anchor=(0.5, 0.97), ncol=n, frameon=False, columnspacing=0.9, handletextpad=0.3, handlelength=1.5, fontsize=7.6)


def save(fig, name):
    fig.savefig(OUT / f"{name}.png")
    plt.close(fig)


def wire():
    fig, (a, b, c) = plt.subplots(1, 3, figsize=(W, 2.5), gridspec_kw={"width_ratios": [1.25, 1, 1]})
    g = group(load("main_v2/wire.json"), lambda r: r["config"], lambda r: (r["bytes_up"], r["bytes_down"]))
    rows = [("n_psk", "TLS pre-shared key"), ("n_kem", "Signature-free"), ("n_sig", "Signatures"), ("n_rpk", "TLS raw keys"), ("n_hybrid", "TLS hybrid"),
            ("stunnel_l5", "stunnel"), ("n_x509", "TLS certificates"), ("n_x509_chain", "TLS with chain"), ("n_classical", "TLS classical"), ("plain", "Plaintext")]
    for y, (k, name) in enumerate(rows):
        u, d = np.array(min(g[k], key=sum)) / 1e3   # repetitions without the extra 277-byte OpenFlow record (the mode of every config)
        a.barh(y, u, 0.66, color="#2370cd", edgecolor="white", lw=0.8, label="Switch to controller" if not y else None)
        a.barh(y, d, 0.66, left=u, color="#9dc8f7", edgecolor="white", lw=0.8, label="Controller to switch" if not y else None)
        a.text(u + d + 0.6, y, f"{u + d:.1f}", va="center", fontsize=7.5)
    a.set_yticks(range(len(rows)), [n for _, n in rows])
    a.invert_yaxis()
    a.grid(axis="y", visible=False)
    a.set(xlabel="Bytes per Connection (kB)", xlim=(0, 53))
    a.set_title("(a) Size", loc="left")
    a.legend(loc="lower right", frameon=False, fontsize=7, handlelength=1, bbox_to_anchor=(1.04, 0.0))
    L = load("main_v2/rtt_loss.json")
    p50 = group([r for r in L if r["loss_pct"] == 0], lambda r: (r["config"], r["rtt_ms"]), lambda r: r["ready_ms"]["p50"])
    xs = [0, 2, 10, 50, 100]
    for k in list(S)[1:]:
        base = [ci(p50["plain", x])[0] for x in xs]
        line(b, range(5), [[v - m for v in p50[k, x]] for x, m in zip(xs, base)], k)
    b.set_xticks(range(5), xs)
    b.set_yscale("log")
    b.set_yticks([5, 10, 20, 50, 100, 200], [5, 10, 20, 50, 100, 200])
    b.yaxis.set_minor_formatter(mt.NullFormatter())
    b.set(xlabel="Round-Trip Time (ms)", ylabel="Time beyond Plaintext (ms)")
    b.set_title("(b) Registration", loc="left")
    p95 = group([r for r in L if r["rtt_ms"] == 50], lambda r: (r["config"], r["loss_pct"]), lambda r: r["ready_ms"]["p95"])
    for i, k in enumerate(S):
        line(c, [x + (i - 3) * 0.05 for x in (0, 1, 2)], [p95[k, x] for x in (0, 1, 2)], k)
    c.set_xticks([0, 1, 2])
    c.set(xlabel="Loss per Direction (%)", ylabel="95th Percentile (ms)", ylim=(0, None))
    c.set_title("(c) With loss", loc="left")
    fig.tight_layout(w_pad=0.8)
    legend(fig, c, n=7)
    save(fig, "fig_rtt_loss")


def storm():
    fig, ax = plt.subplots(1, 3, figsize=(W, 2.3))
    xs = [20, 45, 80, 125]
    R = load("main_v2/storm.json")
    for a, f, t in ((ax[0], "ctrl_cpu_s", "(a) Controller side"), (ax[1], "sw_cpu_s", "(b) Switch side")):
        g = group(R, lambda r: (r["config"], r["n_switches"]), lambda r: r[f] * 1e3)
        for k in S:
            if not (k == "plain" and f == "sw_cpu_s"):
                line(a, xs, [g[k, x] for x in xs], k)
        a.set(xlabel="Reconnecting Switches", ylabel="CPU Time (ms)", ylim=(0, None), xticks=xs)
        a.set_title(t, loc="left")
    g = group(load("main_v2/storm_emu.json"), lambda r: (r["config"], r["n_switches"]), lambda r: r["all_ready_ms"])
    for k in S:
        label, col, mk = S[k]
        ax[2].plot(xs, [np.median(g[k, x]) for x in xs], color=col, marker=mk, ms=7.5 if mk == "*" else 4.6, mec="white", mew=0.4, lw=1.5)
    ax[2].set(xlabel="Reconnecting Switches", ylabel="Median Time (ms)", ylim=(0, None), xticks=xs)
    ax[2].set_title("(c) Until all are registered", loc="left")
    fig.tight_layout(w_pad=1)
    legend(fig, ax[0], n=7)
    save(fig, "fig_storm")


def steady():
    fig, (a, b, c) = plt.subplots(1, 3, figsize=(W, 2.3))
    g = group(load("main_v2/arrival_emu.json"), lambda r: (r["config"], r["rate"]), lambda r: r["ctrl_cpu_pct"])
    xs = [10, 30, 60, 90]
    for k in S:
        line(a, xs, [g[k, x] for x in xs], k)
    a.set(xlabel="Switch Arrivals (per second)", ylabel="Controller CPU (%)", ylim=(0, None), xticks=xs)
    a.set_title("(a) Continuous arrival", loc="left")
    g = group(load("main_v2/flood.json"), lambda r: (r["config"], r["rate"]), lambda r: r["latency_ms"]["p50"])
    ks = ["plain", "n_kem", "n_psk", "n_rpk", "n_sig"]
    for i, k in enumerate(ks):
        m, h = zip(*[ci(g[k, x])[:2] for x in (300, 1000)])
        b.bar([x + (i - 2) * 0.17 for x in (0, 1)], m, 0.15, yerr=h, color=S[k][1], error_kw={"elinewidth": 0.9, "capsize": 2})
        b.text((i - 2) * 0.17, m[0] + 0.18, f"{m[0]:.2f}", ha="center", fontsize=6.5, rotation=90)
        b.text(1 + (i - 2) * 0.17, m[1] + 0.18, f"{m[1]:.2f}", ha="center", fontsize=6.5, rotation=90)
    b.set_xticks([0, 1], ["300", "1000"])
    b.grid(axis="x", visible=False)
    b.set(xlabel="New Flows (per second)", ylabel="Setup Latency (ms)", ylim=(0, 5))
    b.set_title("(b) Flow setup", loc="left")
    T = {r["config"]: r for r in load("main_v2/traffic_analysis.json")}
    pads = [0, 256, 1024, 2048]
    for k, off in (("n_rpk", -0.05), ("n_sig", 0.05)):
        label, col, mk = S[k]
        c.plot([i + off for i in range(4)], [T[f"{k}_pad{p}"]["mutual_info_bits"] for p in pads], color=col, marker=mk, ms=5, lw=1.5, mec="white", mew=0.4)
    for i, p in enumerate(pads):
        c.text(i + 0.12, T[f"n_sig_pad{p}"]["mutual_info_bits"] + 0.1, f"{T[f'n_sig_pad{p}']['mean_wire_bytes']:.0f} B", fontsize=7.5)
    c.axhline(T["plain"]["label_entropy_bits"], color="#757575", lw=0.9, ls="--")
    c.text(3.4, T["plain"]["label_entropy_bits"] + 0.05, "class entropy", fontsize=7.5, ha="right")
    c.set_xticks(range(4), ["none", "256", "1024", "2048"])
    c.set(xlabel="Padding Block (bytes)", ylabel="Leakage (bits)", ylim=(-0.1, 2.75), xlim=(-0.3, 3.6))
    c.set_title("(c) Size leakage", loc="left")
    fig.tight_layout(w_pad=1)
    legend(fig, a, n=7)
    save(fig, "fig_load")


def priority():
    f = N / "dscp_v2" / "dscp.json"
    R = json.loads((f if f.exists() else N / "threats" / "dscp.json").read_text())
    print("priority figure from", f if f.exists() else "OLD BUILD, placeholder only")
    C = {"n_kem": ("No priority", "#757575", "o"), "n_kem_prio": ("Priority without limit", "#f47230", "D"), "n_kem_cap": ("Priority with limit", "#257de0", "*")}
    SC = [("load_1000", "1000/s"), ("load_1500", "1500/s"), ("load_2000", "2000/s"), ("load_2500", "2500/s"), ("burst", "Bursts"), ("types", "Voice in mix"), ("fake_urgent", "False marking")]
    fig, axes = plt.subplots(1, 2, figsize=(W, 2.6), sharey=True)
    for ax, q, t in zip(axes, ("p50", "p99"), ("(a) Median", "(b) 99th percentile")):
        for i, (sc, _) in enumerate(SC):
            for j, (c, (lab, col, mk)) in enumerate(C.items()):
                v = [r["streams"]["voice" if sc == "types" else "urgent"]["latency_ms"][q] for r in R if r["config"] == c and r["scenario"] == sc]
                x = i + (j - 1) * 0.26
                ax.scatter(np.linspace(x - 0.07, x + 0.07, len(v)), v, s=24 if mk == "*" else 9, color=col, marker=mk, alpha=0.75, lw=0, label=lab if not i else None)
                ax.plot([x - 0.11, x + 0.11], [np.mean(v)] * 2, color=INK, lw=1.3)
        ax.set_yscale("log")
        ax.set_xticks(range(len(SC)), [s for _, s in SC], rotation=28, ha="right")
        ax.grid(axis="x", visible=False)
        ax.set_title(t, loc="left")
        ax.set_xlabel("Traffic Scenario")
    axes[0].set_ylabel("Setup Latency (ms)")
    axes[0].yaxis.set_major_formatter(mt.FuncFormatter(lambda v, _: f"{v:g}"))
    fig.tight_layout(w_pad=1)
    legend(fig, axes[0])
    save(fig, "fig_priority")


def flood():
    R = [r for r in load("threats_v2/hsflood.json")]
    fig, ax = plt.subplots(1, 2, figsize=(CW, 2.05))
    ks = ["n_kem", "n_psk", "n_rpk", "n_sig"]
    for a, f, t, yl in ((ax[0], lambda r: r["ctrl_cpu_pct"], "(a) Load", "Controller CPU (%)"), (ax[1], lambda r: r["ready_ms"]["p50"], "(b) Honest switch", "Registration (ms)")):
        g = group([r for r in R if not r["limit"]], lambda r: (r["config"], r["rate"]), f)
        for k in ks:
            line(a, [0, 1, 2], [g[k, x] for x in (0, 200, 1000)], k)
        a.set_xticks([0, 1, 2], ["0", "200", "1000"])
        a.set(xlabel="Flood (attempts/s)", ylim=(0, None))
        a.set_ylabel(yl, fontsize=8.5)
        a.set_title(t, loc="left")
    fig.tight_layout(w_pad=0.6)
    h, l = ax[0].get_legend_handles_labels()
    fig.legend(h, ["Signature-free", "TLS pre-shared key", "TLS raw keys", "Signatures"], loc="lower center", bbox_to_anchor=(0.5, 0.98), ncol=2, frameon=False, columnspacing=0.8, handletextpad=0.3, fontsize=7.5)
    save(fig, "fig_flood")


def fattree():
    R = load("fattree_v2/fattree.json")
    S_FT = dict(S, n_kem_cap=("Signature-free, priority", "#7a4fc4", "^"))   # local: S is shared
    fig, ax = plt.subplots(1, 2, figsize=(CW, 2.15))
    ks = ["plain", "n_rpk", "n_sig", "n_kem"]   # n_kem_cap (DSCP scheduler) is not part of the paper any more
    for a, f, t, yl, top in ((ax[0], "rtt_ms", "(a) Latency", "Round-Trip Time (ms)", 0.15), (ax[1], "iperf_mbps", "(b) Throughput", "Throughput (Mb/s)", 110)):
        g = group(R, lambda r: (r["config"], r["k"]), lambda r: r[f])
        for j, c in enumerate(ks):
            line(a, [i + (j - 1.5) * 0.15 for i in range(4)], [g[c, k] for k in (4, 6, 8, 10)], c, ls="none", styles=S_FT)
        a.set_xticks(range(4), ["20", "45", "80", "125"])
        a.set(ylim=(0, top))
        a.set_xlabel("Switches", fontsize=8.5)
        a.set_ylabel(yl, fontsize=8.5)
        a.set_title(t, loc="left")
    fig.tight_layout(w_pad=0.6)
    h, _ = ax[0].get_legend_handles_labels()
    fig.legend(h, ["Plaintext", "TLS raw keys", "Signatures", "Signature-free"], loc="lower center", bbox_to_anchor=(0.5, 0.98), ncol=2, frameon=False, columnspacing=0.8, handletextpad=0.3, fontsize=7.5)
    save(fig, "fig_fattree")


def burst():
    """Mass reconnection of 125 switches with and without the upstream window (results/burst)."""
    R = [r for r in load("burst/burst.json") if r["n_switches"] == 125]
    C = [("plain", "Plaintext"), ("n_kem", "Signature-free"), ("n_psk", "TLS pre-shared key"), ("n_classical", "TLS classical")]
    fig, ax = plt.subplots(1, 2, figsize=(W, 2.0), gridspec_kw={"width_ratios": [1, 1.25]})
    for i, (k, _) in enumerate(C):
        for j, sfx in enumerate(("", "_gate")):
            if k == "plain" and sfx:
                continue
            g = [r for r in R if r["config"] == k + sfx]
            n = sum((r["all_ready_ms"] or 1e9) > 900 for r in g)
            ax[0].bar(i + (j - 0.5) * 0.36 * (k != "plain"), n, 0.33, color=S[k][1], alpha=1 if not sfx else 0.45,
                      edgecolor=S[k][1], hatch="//" if sfx else None, lw=0.8)
            ax[0].text(i + (j - 0.5) * 0.36 * (k != "plain"), n + 0.15, str(n), ha="center", fontsize=7)
    ax[0].set_xticks(range(len(C)), ["Plain", "Signature-\nfree", "TLS\nPSK", "TLS\nclassical"], fontsize=7.5)
    from matplotlib.patches import Patch
    ax[0].legend(handles=[Patch(facecolor="0.35", label="No window"), Patch(facecolor="0.8", edgecolor="0.35", hatch="//", label="Window 32")],
                 loc="upper right", fontsize=6.5, frameon=False, handlelength=1.2)
    ax[0].grid(axis="x", visible=False)
    ax[0].set(ylim=(0, 5))
    ax[0].set_ylabel("Stalled Runs (of 20)", fontsize=8.5)
    ax[0].set_title("(a) Stalls", loc="left")
    for i, k in enumerate(("n_kem", "n_kem_gate", "n_psk", "n_psk_gate")):
        v = [r["all_ready_ms"] for r in R if r["config"] == k]
        base = k.replace("_gate", "")
        ax[1].scatter(np.full(len(v), i) + np.linspace(-0.15, 0.15, len(v)), v, s=10, color=S[base][1],
                      marker=S[base][2], alpha=0.45 if k.endswith("_gate") else 0.9, lw=0)
    ax[1].set_yscale("log")
    ax[1].set_yticks([50, 100, 200, 500, 1000], ["50", "100", "200", "500", "1000"])
    ax[1].yaxis.set_minor_formatter(mt.NullFormatter())
    ax[1].set_xticks(range(4), ["Signature-\nfree", "Signature-\nfree, window", "TLS\nPSK", "TLS PSK,\nwindow"], fontsize=7.5)
    ax[1].grid(axis="x", visible=False)
    ax[1].set_ylabel("Until All Registered (ms)", fontsize=8.5)
    ax[1].set_title("(b) Every run", loc="left")
    fig.tight_layout(w_pad=0.6)
    save(fig, "fig_burst")


def hybrid():
    """Hybrid key exchange on Ryu (results/hybrid) and proxy cost with ONOS (results/onos)."""
    H = {"n_kem": S["n_kem"], "n_hyb": ("Proposed, hybrid", "#5b2a86", "h"),
         "n_psk_h768": ("TLS PSK, X25519", S["n_psk"][1], "X"),
         "n_psk_h": ("TLS PSK, P-384", "#d19a66", "<"),
         "n_rpk_h": ("TLS raw keys, P-384", S["n_rpk"][1], "D")}
    fig, ax = plt.subplots(1, 3, figsize=(W, 2.4), gridspec_kw={"width_ratios": [1, 1, 1.25]})
    xs = [20, 45, 80, 125]
    g = group(load("hybrid/storm.json"), lambda r: (r["config"], r["n_switches"]), lambda r: r["ctrl_cpu_s"] * 1e3)
    for k in H:
        line(ax[0], xs, [g[k, x] for x in xs], k, H)
    ax[0].set(xlabel="Reconnecting Switches", ylabel="CPU Time (ms)", ylim=(0, None), xticks=xs)
    ax[0].set_title("(a) Controller side, Ryu", loc="left")
    g = group(load("hybrid/storm_emu.json"), lambda r: (r["config"], r["n_switches"]), lambda r: r["all_ready_ms"])
    for k, (label, col, mk) in H.items():
        ax[1].plot(xs, [np.median(g[k, x]) for x in xs], color=col, marker=mk, ms=7.5 if mk == "*" else 4.6, mec="white", mew=0.4, lw=1.5)
    ax[1].set(xlabel="Reconnecting Switches", ylabel="Median Time (ms)", ylim=(0, None), xticks=xs)
    ax[1].set_title("(b) All registered, Ryu", loc="left")
    g = group(load("onos/storm.json"), lambda r: (r["config"], r["n_switches"]), lambda r: r["proxy_ctrl_cpu_s"] * 1e3)
    rows = [("n_kem", "Sig.-\nfree"), ("n_hyb", "Hybrid"), ("n_psk", "TLS\nPSK"), ("n_rpk", "TLS\nraw keys")]
    for j, (n, face) in enumerate(((45, "#9dc8f7"), (125, "#2370cd"))):
        m, h = zip(*[ci(g[k, n])[:2] for k, _ in rows])
        ax[2].bar(np.arange(4) + (j - 0.5) * 0.38, m, 0.36, yerr=h, color=face, error_kw=dict(elinewidth=0.9, capsize=2, ecolor=INK), label=f"{n} switches")
        for i, v in enumerate(m):
            ax[2].text(i + (j - 0.5) * 0.38, v + h[i] + 18, f"{v:.0f}", ha="center", fontsize=6.8)
    ax[2].set_xticks(range(4), [t for _, t in rows], fontsize=7.5)
    ax[2].grid(axis="x", visible=False)
    ax[2].set(ylabel="Proxy CPU Time (ms)", ylim=(0, 1200))
    ax[2].set_title("(c) Proxy only, ONOS", loc="left")
    ax[2].legend(loc="upper left", frameon=False, fontsize=7.5, handlelength=1)
    fig.tight_layout(w_pad=1)
    legend(fig, ax[0], n=5)
    save(fig, "fig_hybrid")


ALL = {"hybrid": hybrid, "burst": burst, "fattree": fattree, "wire": wire, "storm": storm, "load": steady, "priority": priority, "flood": flood}
for n in sys.argv[1:] or ALL:
    ALL[n]()
