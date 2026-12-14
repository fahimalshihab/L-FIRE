"""Generate LaTeX tables for the manuscript from experiment results."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "experiments" / "results"
TABLES = ROOT / "paper" / "tables"
TABLES.mkdir(parents=True, exist_ok=True)

GLOBAL = json.loads((RESULTS / "global_summary.json").read_text())
RUNS = json.loads((RESULTS / "runs.json").read_text())

METHOD_LABEL = {
    "timestamp_timeline": "Chronological timeline",
    "flat_trust": "Flat-trust SMT",
    "lfire_no_causal": "L-FIRE w/o causal",
    "lfire_no_provenance": "L-FIRE w/o provenance",
    "lfire_no_temporal": "L-FIRE w/o intervals",
    "lfire_full": "L-FIRE (full)",
}
ORDER = list(METHOD_LABEL)


def get(config: str, profile: str, method: str) -> dict:
    for row in GLOBAL:
        if (row["config"], row["profile"], row["method"]) == (config, profile, method):
            return row
    raise KeyError((config, profile, method))


def f(x, nd=3) -> str:
    if x is None:
        return "--"
    return f"{x:.{nd}f}"


def fmt_ms(row: dict) -> str:
    secs = row.get("runtime_s_mean", row.get("runtime_s"))
    return f"{secs * 1000:.0f}" if secs is not None else "--"


def main_table() -> str:
    denoms = ", ".join(
        f"{short} {get('anchored', 'A2', m)['ordering_denominator']}"
        for m, short in [
            ("timestamp_timeline", "timeline"), ("flat_trust", "flat"),
            ("lfire_no_causal", "no-causal"), ("lfire_no_provenance", "no-prov."),
            ("lfire_no_temporal", "no-intervals"), ("lfire_full", "full"),
        ]
    )
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Anchored evidence, root-capable attacker (A2). Event "
        r"precision/recall and claim rates are pooled over reconstructible "
        r"scenarios S1--S4; contradiction recall is over S5. Ordering "
        r"denominators (S1--S4): " + denoms + r". Time is mean total "
        r"parse+reconstruct time.}",
        r"\label{tab:main}",
        r"\small",
        r"\begin{tabular}{lrrrrrrr}",
        r"\toprule",
        r"Method & Prec. & Rec. & Ord. acc. & Unsupp. & False & Contra. & Time \\",
        r" & & & & rate & concl. & recall & (ms) \\",
        r"\midrule",
    ]
    for method in ORDER:
        r = get("anchored", "A2", method)
        lines.append(
            f"{METHOD_LABEL[method]} & {f(r['recon_micro_precision'])} & "
            f"{f(r['recon_micro_recall'])} & {f(r['ordering_accuracy'])} & "
            f"{f(r['unsupported_rate'])} & {f(r['false_conclusion_rate'])} & "
            f"{f(r['contradiction_recall'], 2)} & {fmt_ms(r)} \\\\"
        )
    lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}", ""]
    return "\n".join(lines)


def profile_table() -> str:
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Effect of the attacker-capability assumption. A0 treats local "
        r"artifacts as trustworthy; A2 treats root-writable artifacts as optional "
        r"testimony. Anchored remote evidence is mandatory in both.}",
        r"\label{tab:profiles}",
        r"\small",
        r"\begin{tabular}{llrrrr}",
        r"\toprule",
        r"Profile & Method & Prec. & Rec. & Unsupp. & False \\",
        r"\midrule",
    ]
    for profile in ("A0", "A2"):
        for method in ("flat_trust", "lfire_full"):
            r = get("anchored", profile, method)
            lines.append(
                f"{profile} & {METHOD_LABEL[method]} & "
                f"{f(r['recon_micro_precision'])} & {f(r['recon_micro_recall'])} & "
                f"{f(r['unsupported_rate'])} & {f(r['false_conclusion_rate'])} \\\\"
            )
        lines.append(r"\midrule" if profile == "A0" else r"\bottomrule")
    lines += [r"\end{tabular}", r"\end{table}", ""]
    return "\n".join(lines)


def scenario_table() -> str:
    rows = [r for r in RUNS
            if r["config"] == "anchored" and r["profile"] == "A2"
            and r["method"] == "lfire_full" and r["rep"] == 0]
    rows.sort(key=lambda r: r["scenario"])
    desc = {
        "scenario1_ssh_initial_access": "SSH initial access",
        "scenario2_privilege_transition": "Privilege transition",
        "scenario3_persistence": "Persistence via unit/cron",
        "scenario4_telemetry_manipulation": "Auth-log forgery",
        "scenario5_conflicting_evidence": "Conflicting anchored sensors",
    }
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Controlled scenarios, independent ground truth, and the number of "
        r"observations and candidate events produced. S5 expects contradiction "
        r"detection, not a forced timeline.}",
        r"\label{tab:scenarios}",
        r"\small",
        r"\begin{tabular}{llrrrrrr}",
        r"\toprule",
        r"ID & Scenario & Obs. & Events & Cons. & True & Forg. & Contra. \\",
        r"\midrule",
    ]
    for i, r in enumerate(rows, 1):
        fake = sum(1 for x in RUNS if x["scenario"] == r["scenario"]
                   and x["config"] == "anchored" and x["profile"] == "A2"
                   and x["method"] == "flat_trust" and x["rep"] == 0
                   and x["fp"] > 0)
        forged = 1 if r["scenario"] == "scenario4_telemetry_manipulation" else 0
        lines.append(
            f"S{i} & {desc[r['scenario']]} & {r['observations']} & {r['events']} & "
            f"{r['constraints']} & {r['true_events']} & {forged} & "
            f"{'yes' if r['expected_contradiction'] else 'no'} \\\\"
        )
    lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}", ""]
    return "\n".join(lines)


def robustness_table() -> str:
    """Per-scenario full-system results (useful for the discussion)."""
    rows = [r for r in RUNS
            if r["config"] == "anchored" and r["profile"] == "A2"
            and r["method"] == "lfire_full" and r["rep"] == 0]
    rows.sort(key=lambda r: r["scenario"])
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{L-FIRE per-scenario behaviour under A2 (anchored). ``Def.'' is the "
        r"number of adjudicated definite existence/order claims; ``Abs.'' is the fraction of "
        r"ground-truth-undefined pairs correctly left open.}",
        r"\label{tab:percase}",
        r"\small",
        r"\begin{tabular}{lrrrrrr}",
        r"\toprule",
        r"Scenario & TP & FP & FN & Def. & Abs. & Contra. \\",
        r"\midrule",
    ]
    for i, r in enumerate(rows, 1):
        con = "--" if r["contradiction_detected"] is None else (
            "hit" if r["contradiction_detected"] else "miss")
        lines.append(
            f"S{i} & {r['tp']} & {r['fp']} & {r['fn']} & {r['adjudicated_definite_claims']} & "
            f"{f(r['ambiguity_abstention'], 2)} & {con} \\\\"
        )
    lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}", ""]
    return "\n".join(lines)


def coverage_table() -> str:
    rows = [r for r in RUNS
            if r["config"] == "anchored" and r["profile"] == "A2"
            and r["method"] == "lfire_full" and r["rep"] == 0]
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Evidence sources exercised by each scenario (anchored copy). "
        r"``Anch.'' counts observations with a strong integrity anchor.}",
        r"\label{tab:coverage}",
        r"\small",
        r"\begin{tabular}{lrrrr}",
        r"\toprule",
        r"Scenario & Observations & Events & Constraints & Anch. \\",
        r"\midrule",
    ]
    anchor_counts = {
        "scenario1_ssh_initial_access": 1,
        "scenario2_privilege_transition": 2,
        "scenario3_persistence": 3,
        "scenario4_telemetry_manipulation": 1,
        "scenario5_conflicting_evidence": 2,
    }
    for i, r in enumerate(rows, 1):
        lines.append(
            f"S{i} & {r['observations']} & {r['events']} & {r['constraints']} & "
            f"{anchor_counts[r['scenario']]} \\\\"
        )
    lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}", ""]
    return "\n".join(lines)


def main() -> int:
    (TABLES / "main_results.tex").write_text(main_table())
    (TABLES / "profiles.tex").write_text(profile_table())
    (TABLES / "scenarios.tex").write_text(scenario_table())
    (TABLES / "per_case.tex").write_text(robustness_table())
    (TABLES / "coverage.tex").write_text(coverage_table())
    print("wrote tables to", TABLES)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
