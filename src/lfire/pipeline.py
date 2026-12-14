"""High-level L-FIRE pipeline: parse -> correlate -> reconstruct -> report."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .evidence.capabilities import CapabilityPolicy
from .evidence.correlation import CorrelationRules, build_events
from .evidence.workspace import build_case_from_directory
from .models import CapabilityProfile, Case, ConstraintKind, ReconstructionResult
from .reconstruction.engine import ReconstructionEngine
from .reporting.json_report import render_json
from .reporting.markdown import render_markdown


@dataclass
class PipelineOptions:
    profile: CapabilityProfile = CapabilityProfile.A2_ROOT
    assume_year: int = 2026
    timeout_ms: int = 10_000
    capability: bool = True
    causal: bool = True
    temporal: bool = True
    strip_provenance: bool = False
    include_all_orders: bool = True
    correlation: CorrelationRules = field(default_factory=CorrelationRules)
    policy: Optional[CapabilityPolicy] = None


def parsed_case(directory: str | Path, options: PipelineOptions | None = None,
                manifest: dict | None = None) -> Case:
    options = options or PipelineOptions()
    case = build_case_from_directory(
        directory, profile=options.profile, assume_year=options.assume_year,
        manifest=manifest,
    )
    events, constraints = build_events(case, options.correlation)
    case.events = events
    case.constraints = constraints
    return case


def _no_capability_policy() -> CapabilityPolicy:
    from .models import SourceType

    return CapabilityPolicy(
        manipulable_by={src: frozenset() for src in SourceType},
        sudo_grants_root_telemetry=False,
    )


def options_for_baseline(name: str) -> PipelineOptions:
    """Named configurations used by the comparative experiments."""
    base = PipelineOptions()
    if name in {"full", "capability_aware"}:
        return base
    if name in {"no_capability", "flat_trust", "rule_based"}:
        base.capability = False
        return base
    if name == "no_provenance":
        base.strip_provenance = True
        return base
    if name == "no_causal":
        base.causal = False
        return base
    if name == "no_temporal":
        base.temporal = False
        return base
    raise ValueError(f"unknown baseline {name}")


def prepare_case(case: Case, options: PipelineOptions) -> Case:
    """Apply ablation switches to a parsed case (in place)."""
    if options.strip_provenance:
        from .models import IntegrityAnchor

        for o in case.observations:
            o.integrity_anchor = IntegrityAnchor.LOCAL_UNANCHORED
    if not options.causal:
        case.constraints = [c for c in case.constraints if c.kind != ConstraintKind.CAUSAL]
    if not options.temporal:
        # Remove temporal information entirely so only existence can be reasoned
        # about.  Unknown timestamps are represented honestly as open intervals.
        from .models import TimeInterval

        for o in case.observations:
            o.timestamp = TimeInterval(lower_ns=None, upper_ns=None,
                                       clock_domain=o.timestamp.clock_domain)
    return case


def reconstruct_case(
    case: Case,
    options: PipelineOptions | None = None,
    order_pairs: list[tuple[str, str]] | None = None,
    existence_ids: list[str] | None = None,
) -> ReconstructionResult:
    options = options or PipelineOptions(profile=case.profile)
    prepare_case(case, options)
    policy = options.policy
    if not options.capability:
        policy = _no_capability_policy()
    engine = ReconstructionEngine(case, policy=policy, timeout_ms=options.timeout_ms)
    return engine.run(
        order_pairs=order_pairs,
        include_all_orders=options.include_all_orders,
        existence_ids=existence_ids,
    )


def run_directory(directory: str | Path, options: PipelineOptions | None = None,
                  manifest: dict | None = None) -> tuple[Case, ReconstructionResult]:
    options = options or PipelineOptions()
    case = parsed_case(directory, options, manifest)
    result = reconstruct_case(case, options)
    return case, result


def write_reports(case: Case, result: ReconstructionResult, output_dir: str | Path,
                  formats: tuple[str, ...] = ("markdown", "json")) -> dict[str, str]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    written: dict[str, str] = {}
    if "markdown" in formats:
        p = out / "report.md"
        p.write_text(render_markdown(case, result), encoding="utf-8")
        written["markdown"] = str(p)
    if "json" in formats:
        p = out / "result.json"
        p.write_text(render_json(case, result), encoding="utf-8")
        written["json"] = str(p)
    if "case" in formats:
        p = out / "case.json"
        p.write_text(case.model_dump_json(indent=2), encoding="utf-8")
        written["case"] = str(p)
    return written
