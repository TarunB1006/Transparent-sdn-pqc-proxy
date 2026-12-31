# Transparent SDN PQC Proxy

A transparent post-quantum proxy pair for the OpenFlow control channel between
unmodified switches and an unmodified controller.

```
Open vSwitch --plain OpenFlow--> switch-side proxy == protected channel ==> controller-side proxy --plain OpenFlow--> controller
   (local)                                           untrusted network                              (local)
```

**The current version is the C++ proxy in [`native/`](native/)**. Its protocol is described in
[native/PROTOCOL.md](native/PROTOCOL.md).

| Path | Contents |
|---|---|
| `native/pqcproxy.cpp` | The proxy: signature-free, hybrid, signature-based and TLS 1.3 modes |
| `native/test_native.py`, `native/campaign.py` | Tests and randomized attack campaign |
| `native/formal/` | Tamarin models and `prove.sh` |
| `native/bench_*.py`, `native/run_*.sh` | Experiments |
| `native/ANALYSIS_PLAN.md` | Analysis plans, with changes and interruptions noted |
| `native/results/` | Raw results and analysis output |
| `analysis/make_figs_native.py` | Figures from `native/results/` |
| `evaluation/`, `scripts/` | Shared harness (Mininet, Ryu, emulated switches) |

See [REPRODUCING.md](REPRODUCING.md) for the commands. `pqcproxy.cpp` and `bench_threats.py` also
contain a DSCP-based scheduler that is not part of the paper; its results are not included.

## Earlier Python prototype

`src/`, `tests/`, `benchmarks/`, `evaluation/results/`, `analysis/analysis.py` and
`analysis/make_figs.py` belong to an earlier Python implementation. They are kept for reference.
The numbers in the current paper do not come from them. The shared harness still uses parts of `src/`.

## License

MIT, see [LICENSE](LICENSE).
