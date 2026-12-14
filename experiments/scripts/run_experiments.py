"""Run comparative and ablation experiments over the controlled scenarios.

Outputs machine-readable CSV/JSON.  Metrics are computed against independent
ground truth that is never given to L-FIRE.  Scenarios are synthetic and this is
documented as an interim evaluation vehicle.
"""
from __future__ import annotations

import csv
import gc
import json
import statistics
import time
import tracemalloc
from pathlib import Path

from lfire.evidence.correlation import HINT_TO_EVENT, STATE_HINTS
from lfire.models import (
    CapabilityProfile,
    Case,
    EventHypothesis,
    RelClass,
)
from lfire.pipeline import PipelineOptions, parsed_case, reconstruct_case

ROOT = Path(__file__).resolve().parents[2]
SCEN = ROOT / "datasets" / "scenarios"
GT = ROOT / "datasets" / "ground_truth"
RESULTS = ROOT / "experiments" / "results"
RESULTS.mkdir(parents=True, exist_ok=True)

SCENARIOS = [
    "scenario1_ssh_initial_access",
    "scenario2_privilege_transition",
    "scenario3_persistence",
    "scenario4_telemetry_manipulation",
    "scenario5_conflicting_evidence",
]
CONFIGS = ["local", "anchored"]
PROFILES = [CapabilityProfile.A0_UNPRIVILEGED, CapabilityProfile.A2_ROOT]
METHODS = [
    "timestamp_timeline",
    "flat_trust",
    "lfire_no_provenance",
    "lfire_no_causal",
    "lfire_no_temporal",
    "lfire_full",
]
REPEATS = 3


# ------------------------------------------------------------------ cases
def load_gt(name: str) -> dict:
    return json.loads((GT / f"{name}.json").read_text())


def build_case(name: str, config: str, profile: CapabilityProfile,
               method: str) -> Case:
    if name.startswith("scenario5"):
        case = Case.model_validate_json((SCEN / name / "case.json").read_text())
        case.profile = profile
        return case
    options = PipelineOptions(profile=profile, include_all_orders=True)
    return parsed_case(SCEN / name / config, options)


def timeline_case(case: Case) -> Case:
    c = case.model_copy(deep=True)
    events: list[EventHypothesis] = []
    for obs in c.observations:
        hint = (obs.normalized or {}).get("hint_event_type")
        if not hint or hint in STATE_HINTS:
            continue
        et = HINT_TO_EVENT.get(hint)
        if et is None:
            continue
        events.append(EventHypothesis(
            event_id=f"tl-{len(events):03d}",
            event_type=et,
            label=hint,
            supporting_observations=[obs.observation_id],
            attributes={
                "user": obs.user,
                "command": (obs.normalized or {}).get("command"),
            },
        ))
    c.events = events
    c.constraints = []
    return c


# -------------------------------------------------------------- mapping
def spec_matches(spec: dict, ev: EventHypothesis) -> bool:
    if ev.event_type.value != spec["type"]:
        return False
    attrs = ev.attributes or {}
    if spec.get("user") and attrs.get("user") != spec["user"]:
        return False
    cmd = attrs.get("command") or ""
    if spec.get("command_contains") and spec["command_contains"] not in cmd:
        return False
    return True


def event_to_spec(ev: EventHypothesis, specs: list[dict]) -> dict | None:
    cands = [s for s in specs if spec_matches(s, ev)]
    if not cands:
        return None
    # Prefer the most specific spec (command match), then user match.
    cands.sort(key=lambda s: (
        0 if s.get("command_contains") else 1,
        0 if s.get("user") else 1,
    ))
    return cands[0]


def spec_to_event(spec: dict, events: list[EventHypothesis]) -> EventHypothesis | None:
    cands = [e for e in events if spec_matches(spec, e)]
    if not cands:
        return None
    if not spec.get("command_contains"):
        no_cmd = [e for e in cands if not (e.attributes or {}).get("command")]
        if no_cmd:
            return no_cmd[0]
    return cands[0]


# ------------------------------------------------------------ evaluation
def _gt_order(sa: dict | None, sb: dict | None):
    if sa is None or sb is None or not sa.get("true") or not sb.get("true"):
        return None
    oa, ob = sa.get("offset"), sb.get("offset")
    if oa is None or ob is None or oa == ob:
        return None
    return oa < ob


def evaluate(case: Case, result, gt: dict) -> dict:
    specs = gt["events"]
    spec_by_id = {s["id"]: s for s in specs}
    events = case.events
    ev_spec = {e.event_id: event_to_spec(e, specs) for e in events}
    obs_by_id = case.observation_index()

    true_specs = {s["id"] for s in specs if s.get("true")}
    false_specs = {s["id"] for s in specs if not s.get("true")}
    covered: set[str] = set()
    event_tp = event_fp = event_fn = 0
    negative_correct = negative_wrong = negative_unadjudicated = 0
    event_counts = {k: 0 for k in ("ENTAILED", "CONTRADICTED", "POSSIBLE", "UNSUPPORTED", "UNRESOLVED")}
    ordering_claims = 0
    order_correct = order_wrong = order_unsupported = 0
    satisfying_pairs: set[tuple[str, str]] = set()
    undefined_pairs = 0
    undefined_abstained = 0
    adjudicated_definite = 0
    traceable = 0
    all_props = len(result.propositions)

    def has_raw_hash(prop) -> bool:
        for oid in prop.supporting:
            o = obs_by_id.get(oid)
            if o and o.provenance.source_hash:
                return True
        return False

    for p in result.propositions:
        if p.kind != "existence":
            continue
        cls = p.classification
        event_counts[cls.value] = event_counts.get(cls.value, 0) + 1
        spec = ev_spec.get(p.subject[0])
        if cls == RelClass.ENTAILED:
            adjudicated_definite += 1
            if spec and spec.get("true"):
                covered.add(spec["id"])
            else:
                event_fp += 1
        elif cls == RelClass.CONTRADICTED:
            if spec and spec.get("true"):
                negative_wrong += 1
                adjudicated_definite += 1
            elif spec and spec["id"] in false_specs:
                negative_correct += 1
                adjudicated_definite += 1
            else:
                # A negative claim about an event that ground truth does not
                # adjudicate is reported separately, not counted as correct.
                negative_unadjudicated += 1
        if cls in (RelClass.ENTAILED, RelClass.CONTRADICTED) and has_raw_hash(p):
            traceable += 1

    # TP counts distinct covered true specifications, not entailed propositions,
    # so duplicate hypotheses for one true event do not inflate recall.
    event_tp = len(covered)
    event_fn = len(true_specs) - len(covered)

    # Ordering claims over every evaluated unordered pair.
    for p in result.propositions:
        if p.kind != "ordering":
            continue
        left, right = p.subject
        sa, sb = ev_spec.get(left), ev_spec.get(right)
        truth = _gt_order(sa, sb)
        definite_claim = p.classification in (RelClass.ENTAILED, RelClass.CONTRADICTED)
        if truth is None:
            undefined_pairs += 1
            if not definite_claim:
                undefined_abstained += 1
            if definite_claim:
                order_unsupported += 1
                ordering_claims += 1
                adjudicated_definite += 1
                if has_raw_hash(p):
                    traceable += 1
            continue
        if not definite_claim:
            continue
        ordering_claims += 1
        adjudicated_definite += 1
        if has_raw_hash(p):
            traceable += 1
        asserts_before = p.classification == RelClass.ENTAILED
        correct = (truth and asserts_before) or ((not truth) and (not asserts_before))
        if correct:
            order_correct += 1
            if asserts_before and sa and sb:
                satisfying_pairs.add((sa["id"], sb["id"]))
        else:
            order_wrong += 1

    # Coverage of the explicitly declared ground-truth orderings.
    gt_orderings = gt.get("orderings", [])
    satisfied = 0
    for od in gt_orderings:
        before, after = od["before"], od["after"]
        if before not in spec_by_id or after not in spec_by_id:
            continue
        eb = spec_to_event(spec_by_id[before], events)
        ea = spec_to_event(spec_by_id[after], events)
        if eb is None or ea is None:
            continue
        if (before, after) in satisfying_pairs:
            satisfied += 1
    gt_ordering_coverage = (satisfied / len(gt_orderings)) if gt_orderings else None

    precision = event_tp / (event_tp + event_fp) if (event_tp + event_fp) else None
    recall = event_tp / len(true_specs) if true_specs else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision is not None and recall is not None and (precision + recall) else None)

    wrong_neg = negative_wrong
    false_conclusions = event_fp + wrong_neg + order_wrong
    unsupported = event_fp + wrong_neg + order_wrong + order_unsupported
    order_denom = order_correct + order_wrong + order_unsupported
    order_accuracy = order_correct / order_denom if order_denom else None
    detected = (not result.base_consistent) or bool(result.contradictions)
    expected = bool(gt.get("expected_contradiction"))
    contradiction_detected = (1 if (expected and detected) else 0) if expected else None
    false_contradiction = 0 if expected else (1 if (not result.base_consistent) else 0)
    abstained = sum(1 for p in result.propositions
                    if p.classification in (RelClass.POSSIBLE, RelClass.UNSUPPORTED,
                                            RelClass.UNRESOLVED))
    return {
        "scenario": gt["scenario"],
        "tp": event_tp, "fp": event_fp, "fn": event_fn,
        "event_tp": event_tp, "event_fp": event_fp, "event_fn": event_fn,
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall, 4) if recall is not None else None,
        "f1": round(f1, 4) if f1 is not None else None,
        "true_events": len(true_specs),
        "event_counts": event_counts,
        "negative_correct": negative_correct,
        "negative_wrong": negative_wrong,
        "negative_unadjudicated": negative_unadjudicated,
        "adjudicated_definite_claims": adjudicated_definite,
        "ordering_claims": ordering_claims,
        "ordering_denominator": order_denom,
        "ordering_correct": order_correct,
        "ordering_wrong": order_wrong,
        "ordering_unsupported": order_unsupported,
        "ordering_accuracy": round(order_accuracy, 4) if order_accuracy is not None else None,
        "ordering_coverage": round(gt_ordering_coverage, 4) if gt_ordering_coverage is not None else None,
        "ordering_gt_satisfied": satisfied,
        "ordering_gt_total": len(gt_orderings),
        "unsupported_claims": unsupported,
        "false_conclusions": false_conclusions,
        "unsupported_rate": round(unsupported / adjudicated_definite, 4) if adjudicated_definite else None,
        "false_conclusion_rate": round(false_conclusions / adjudicated_definite, 4) if adjudicated_definite else None,
        "abstained_props": abstained,
        "total_props": all_props,
        "abstention_rate": round(abstained / all_props, 4) if all_props else None,
        "ambiguity_abstention": round(undefined_abstained / undefined_pairs, 4) if undefined_pairs else None,
        "contradiction_detected": contradiction_detected,
        "expected_contradiction": bool(expected),
        "false_contradiction": false_contradiction,
        "optional_conflicts": len(result.optional_conflicts),
        "base_consistent": bool(result.base_consistent),
        "traceable_claims": traceable,
        "traceability": round(traceable / adjudicated_definite, 4) if adjudicated_definite else None,
    }


# ------------------------------------------------------------- execution
def run_one(name: str, config: str, profile: CapabilityProfile, method: str,
            rep: int) -> dict:
    options = PipelineOptions(profile=profile, include_all_orders=True)
    if method in ("timestamp_timeline", "flat_trust"):
        options.capability = False
    elif method == "lfire_no_provenance":
        options.strip_provenance = True
    elif method == "lfire_no_causal":
        options.causal = False
    elif method == "lfire_no_temporal":
        options.temporal = False
    elif method == "lfire_full":
        pass

    gc.collect()
    tracemalloc.start()
    t0 = time.perf_counter()
    case = build_case(name, config, profile, method)
    if method == "timestamp_timeline":
        case = timeline_case(case)
    t_parse = time.perf_counter()
    result = reconstruct_case(case, options)
    t1 = time.perf_counter()
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    gt = load_gt(name)
    row = evaluate(case, result, gt)
    row.update({
        "config": config,
        "profile": profile.value,
        "method": method,
        "rep": rep,
        "parse_s": round(t_parse - t0, 6),
        "reconstruct_s": round(t1 - t_parse, 6),
        "runtime_s": round(t1 - t0, 6),
        # tracemalloc measures Python allocations in this process, not RSS.
        "peak_python_alloc_kb": round(peak / 1024, 2),
        "peak_mem_kb": round(peak / 1024, 2),
        "observations": len(case.observations),
        "events": len(case.events),
        "constraints": len(case.constraints),
        "solver_props": len(result.propositions),
    })
    return row


def main() -> int:
    rows: list[dict] = []
    for name in SCENARIOS:
        for config in CONFIGS:
            for profile in PROFILES:
                for method in METHODS:
                    for rep in range(REPEATS):
                        rows.append(run_one(name, config, profile, method, rep))
        print(f"done {name}", flush=True)

    all_path = RESULTS / "runs.json"
    all_path.write_text(json.dumps(rows, indent=2))

    fields = list(rows[0].keys())
    with open(RESULTS / "metrics.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)

    def pooled(rs: list[dict]) -> dict:
        # Headline event/claim metrics use reconstructible scenarios only;
        # S5 contributes only to contradiction recall/false contradictions.
        recon = [r for r in rs if not r.get("expected_contradiction")]
        claim_rs = recon
        tp = sum(r["event_tp"] for r in recon)
        fp = sum(r["event_fp"] for r in recon)
        fn = sum(r["event_fn"] for r in recon)
        neg_c = sum(r["negative_correct"] for r in claim_rs)
        neg_w = sum(r["negative_wrong"] for r in claim_rs)
        neg_u = sum(r["negative_unadjudicated"] for r in claim_rs)
        adj = sum(r["adjudicated_definite_claims"] for r in claim_rs)
        oc = sum(r["ordering_correct"] for r in claim_rs)
        ow = sum(r["ordering_wrong"] for r in claim_rs)
        ou = sum(r["ordering_unsupported"] for r in claim_rs)
        od = sum(r["ordering_denominator"] for r in claim_rs)
        unsup = sum(r["unsupported_claims"] for r in claim_rs)
        false = sum(r["false_conclusions"] for r in claim_rs)
        traced = sum(r["traceable_claims"] for r in claim_rs)
        abst = sum(r["abstained_props"] for r in claim_rs)
        props = sum(r["total_props"] for r in claim_rs)
        exp = [r for r in rs if r.get("expected_contradiction")]
        det = sum(1 for r in exp if r.get("contradiction_detected"))
        precision = tp / (tp + fp) if (tp + fp) else None
        recall = tp / (tp + fn) if (tp + fn) else None
        f1 = (2 * precision * recall / (precision + recall)
              if precision is not None and recall is not None and (precision + recall) else None)
        return {
            "runs": len(rs),
            "recon_tp": tp, "recon_fp": fp, "recon_fn": fn,
            "recon_micro_precision": round(precision, 4) if precision is not None else None,
            "recon_micro_recall": round(recall, 4) if recall is not None else None,
            "recon_micro_f1": round(f1, 4) if f1 is not None else None,
            "negative_correct": neg_c,
            "negative_wrong": neg_w,
            "negative_unadjudicated": neg_u,
            "adjudicated_definite_claims": adj,
            "ordering_claims": oc + ow + ou,
            "ordering_denominator": od,
            "ordering_correct": oc,
            "ordering_wrong": ow,
            "ordering_unsupported": ou,
            "ordering_accuracy": round(oc / od, 4) if od else None,
            "unsupported_claims": unsup,
            "unsupported_rate": round(unsup / adj, 4) if adj else None,
            "false_conclusions": false,
            "false_conclusion_rate": round(false / adj, 4) if adj else None,
            "traceable_claims": traced,
            "traceability": round(traced / adj, 4) if adj else None,
            "abstained_props": abst,
            "total_props": props,
            "abstention_rate": round(abst / props, 4) if props else None,
            "contradiction_cases": len(exp),
            "contradictions_detected": det,
            "contradiction_recall": round(det / len(exp), 4) if exp else None,
            "false_contradictions": sum(1 for r in rs if r.get("false_contradiction")),
            "optional_conflicts": sum(1 for r in rs if r.get("optional_conflicts")),
            "runtime_s_mean": round(statistics.mean([r["runtime_s"] for r in rs]), 6),
            "parse_s_mean": round(statistics.mean([r["parse_s"] for r in rs]), 6),
            "reconstruct_s_mean": round(statistics.mean([r["reconstruct_s"] for r in rs]), 6),
            "peak_mem_kb_mean": round(statistics.mean([r["peak_mem_kb"] for r in rs]), 2),
        }

    groups: dict[tuple, list[dict]] = {}
    for r in rows:
        key = (r["scenario"], r["config"], r["profile"], r["method"])
        groups.setdefault(key, []).append(r)
    summary = []
    for (scenario, config, profile, method), rs in sorted(groups.items()):
        agg = {"scenario": scenario, "config": config, "profile": profile,
               "method": method, "reps": len(rs)}
        agg.update(pooled(rs))
        summary.append(agg)
    (RESULTS / "summary.json").write_text(json.dumps(summary, indent=2))
    with open(RESULTS / "summary.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(summary[0].keys()))
        w.writeheader()
        w.writerows(summary)

    # Global view per (config, profile, method) for the paper.
    global_groups: dict[tuple, list[dict]] = {}
    for r in rows:
        key = (r["config"], r["profile"], r["method"])
        global_groups.setdefault(key, []).append(r)
    glob = []
    for (config, profile, method), rs in sorted(global_groups.items()):
        agg = {"config": config, "profile": profile, "method": method}
        agg.update(pooled(rs))
        glob.append(agg)
    (RESULTS / "global_summary.json").write_text(json.dumps(glob, indent=2))
    with open(RESULTS / "global_summary.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(glob[0].keys()))
        w.writeheader()
        w.writerows(glob)

    print(f"wrote {len(rows)} runs to {RESULTS}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
