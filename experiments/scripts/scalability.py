"""Scalability probe for the Semantics v2 engine.

Generates synthetic anchored cases with separated mandatory intervals.
All-pairs ordering is attempted only up to ``ALL_PAIRS_MAX`` events because
the engine currently evaluates O(n^2) ordering propositions; larger sizes
measure build + existence classification and report the all-pairs count that
would be required.  This is a resource probe, not an accuracy experiment.
"""
from __future__ import annotations

import argparse
import csv
import gc
import json
import time
import tracemalloc
from pathlib import Path

from lfire.models import (
    CapabilityProfile,
    Case,
    EventHypothesis,
    EventType,
    IntegrityAnchor,
    Observation,
    Provenance,
    RelClass,
    SourceType,
    TimeInterval,
)
from lfire.reconstruction.engine import ReconstructionEngine

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "experiments" / "results"
ALL_PAIRS_MAX = 50


def build(n: int) -> Case:
    observations = []
    events = []
    for i in range(n):
        lo = i * 10 * 1_000_000_000
        hi = lo + 5 * 1_000_000_000
        oid = f"o{i:04d}"
        eid = f"e{i:04d}"
        observations.append(Observation(
            observation_id=oid,
            source_type=SourceType.AUTH_LOG,
            provenance=Provenance(
                evidence_source=f"anchor-{i % 8}",
                artifact_path=f"/var/log/remote/auth-{i}.log",
                authenticity_group=f"anchor-{i % 8}",
                source_hash=f"hash-{i}",
                parser_name="synthetic",
            ),
            raw=f"Accepted publickey for alice [{i}]",
            normalized={"hint_event_type": "authentication", "user": "alice"},
            timestamp=TimeInterval(lower_ns=lo, upper_ns=hi, clock_domain="utc"),
            integrity_anchor=IntegrityAnchor.EXTERNAL_REMOTE,
            user="alice",
        ))
        events.append(EventHypothesis(
            event_id=eid,
            event_type=EventType.AUTHENTICATION,
            label=f"authentication {i}",
            supporting_observations=[oid],
            attributes={"user": "alice"},
        ))
    return Case(case_id=f"scale-{n}", profile=CapabilityProfile.A2_ROOT,
                observations=observations, events=events, constraints=[])


def measure(n: int, timeout_ms: int) -> dict:
    case = build(n)
    gc.collect()
    tracemalloc.start()
    t0 = time.perf_counter()
    engine = ReconstructionEngine(case, timeout_ms=timeout_ms)
    engine.build_model()
    t_build = time.perf_counter()
    all_pairs = n <= ALL_PAIRS_MAX
    result = engine.run(include_all_orders=all_pairs)
    t1 = time.perf_counter()
    _cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    counts: dict[str, int] = {}
    for p in result.propositions:
        counts[p.classification.value] = counts.get(p.classification.value, 0) + 1
    return {
        "events": n,
        "all_pairs": all_pairs,
        "all_pairs_propositions": n * (n - 1) // 2,
        "evaluated_propositions": len(result.propositions),
        "build_s": round(t_build - t0, 6),
        "classify_s": round(t1 - t_build, 6),
        "total_s": round(t1 - t0, 6),
        "peak_python_alloc_kb": round(peak / 1024, 2),
        "base_consistent": result.base_consistent,
        "classification_counts": counts,
        "unresolved": counts.get(RelClass.UNRESOLVED.value, 0),
        "timeout_ms_per_query": timeout_ms,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sizes", default="10,25,50,100,250,500,1000")
    ap.add_argument("--timeout-ms", type=int, default=2000)
    args = ap.parse_args()
    sizes = [int(x) for x in args.sizes.split(",") if x.strip()]
    rows = []
    for n in sizes:
        row = measure(n, args.timeout_ms)
        rows.append(row)
        print(row, flush=True)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "scalability.json").write_text(json.dumps(rows, indent=2))
    fields = [k for k in rows[0] if k != "classification_counts"]
    with open(OUT / "scalability.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for r in rows:
            w.writerow({k: r[k] for k in fields})
    print(f"wrote {OUT / 'scalability.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
