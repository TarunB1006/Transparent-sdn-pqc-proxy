"""Attack campaign: every attack against every native mode, N trials each, with
fresh processes and connections per trial. Writes results/campaign.json.

    python3 campaign.py [trials]              all modes and the negative controls
    python3 campaign.py trials PART           one part only: a mode or "controls", for
                                              running the parts side by side; writes
                                              results/campaign_PART.json
"""
import concurrent.futures as cf
import json
import sys
import time
from pathlib import Path

import test_native as T

N = int(sys.argv[1]) if len(sys.argv) > 1 else 100
PARTS = [*T.M1, "controls"]
PART = sys.argv[2] if len(sys.argv) > 2 else None
if PART:                                    # separate ports, so that parts never collide
    k = PARTS.index(PART)
    T._ports = T.itertools.cycle(range(11000 + 5000 * k, 16000 + 5000 * k, 10))


def control(side):
    """Negative controls: with authentication disabled the attack must succeed."""
    kw = (dict(sw_key="rogue", ctrl_args=("--insecure-skip-peer-auth",)) if side == "switch"
          else dict(ctrl_key="rogue", sw_args=("--insecure-skip-peer-auth",)))
    with T.Pair(binary=T.TEST, **kw) as pr:
        pr.switch().sendall(b"x" * 60)
        assert T.rx(pr.controller(), 60) == b"x" * 60


def trial(job):
    mode, name, f = job
    try:
        f()
        return mode, name, "expected", ""
    except T.SetupError as e:
        return mode, name, "setup", str(e)[:400]
    except AssertionError as e:
        return mode, name, "UNEXPECTED", str(e)[:400]
    except Exception as e:                       # harness trouble, never counted as blocked
        return mode, name, "error", repr(e)[:400]


T.material()
jobs = [(m, n, lambda f=f, m=m: f(m, T.FAST)) for _ in range(N) for m in T.M1 if PART in (None, m)
        for n, (_, f) in T.ATTACKS.items()]
jobs += [("native", f"control: rogue {s}, authentication off", lambda s=s: control(s))
         for _ in range(N if PART in (None, "controls") else 0) for s in ("switch", "controller")]
t0, res, notes = time.time(), {}, []
with cf.ThreadPoolExecutor(5 if PART else 12) as ex:
    for m, n, r, note in ex.map(trial, jobs):
        res.setdefault(f"{m}: {n}", {"expected": 0, "UNEXPECTED": 0, "error": 0, "setup": 0})[r] += 1
        if note:
            notes.append([m, n, r, note])
for k, v in res.items():
    print(f"{k:58s} {v}")
out = Path(__file__).parent / "results" / (f"campaign_{PART}.json" if PART else "campaign.json")
out.parent.mkdir(exist_ok=True)
out.write_text(json.dumps({"trials": N, "results": res, "notes": notes}, indent=1))
bad = sum(N - v["expected"] for v in res.values())
print(f"{len(jobs)} trials in {time.time() - t0:.0f} s, {bad} not as expected")
sys.exit(bad > 0)
