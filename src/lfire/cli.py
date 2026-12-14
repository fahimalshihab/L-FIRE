"""Command-line interface for L-FIRE."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .acquisition.image import inspect_image, verify_image
from .evidence.capabilities import CapabilityPolicy
from .evidence.correlation import CorrelationRules, build_events
from .evidence.workspace import build_case_from_directory
from .filesystem import tsk
from .models import CapabilityProfile, Case
from .pipeline import (
    PipelineOptions,
    parsed_case,
    reconstruct_case,
    write_reports,
)


def _profile(value: str) -> CapabilityProfile:
    try:
        return CapabilityProfile(value.upper())
    except ValueError:
        mapping = {"a0": CapabilityProfile.A0_UNPRIVILEGED,
                   "a1": CapabilityProfile.A1_SUDO,
                   "a2": CapabilityProfile.A2_ROOT,
                   "root": CapabilityProfile.A2_ROOT,
                   "user": CapabilityProfile.A0_UNPRIVILEGED}
        return mapping[value.lower()]


def _print(obj) -> None:
    print(json.dumps(obj, indent=2, sort_keys=True))


def cmd_version(args) -> int:
    print(f"lfire {__version__}")
    return 0


def cmd_verify_image(args) -> int:
    info = verify_image(args.image, args.expected_sha256)
    _print(info)
    return 0 if info.get("verified") in (True, None) else 2


def cmd_inspect_image(args) -> int:
    _print(inspect_image(args.image, compute_hash=not args.no_hash))
    return 0


def cmd_extract(args) -> int:
    offset = args.offset
    if offset is None:
        from .acquisition.image import first_data_offset_bytes

        offset = first_data_offset_bytes(args.image)
    patterns = args.pattern or list(tsk.DEFAULT_ARTIFACT_GLOBS)
    records = tsk.extract_artifacts(args.image, args.output, offset, patterns)
    _print({"offset_bytes": offset, "extracted": records})
    return 0


def cmd_parse(args) -> int:
    options = PipelineOptions(
        profile=_profile(args.profile),
        assume_year=args.year,
        correlation=CorrelationRules(include_file_modification=args.include_file_meta),
    )
    case = parsed_case(args.directory, options)
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(case.model_dump_json(indent=2), encoding="utf-8")
    print(f"wrote {out} ({len(case.observations)} observations, "
          f"{len(case.events)} events, {len(case.constraints)} constraints)")
    return 0


def _load_case(path: str) -> Case:
    return Case.model_validate_json(Path(path).read_text(encoding="utf-8"))


def cmd_reconstruct(args) -> int:
    case = _load_case(args.case)
    if not case.events:
        case.events, case.constraints = build_events(case)
    profile = _profile(args.profile) if args.profile else case.profile
    case.profile = profile
    options = PipelineOptions(
        profile=profile,
        timeout_ms=args.timeout,
        capability=not args.no_capability,
        causal=not args.no_causal,
        temporal=not args.no_temporal,
    )
    result = reconstruct_case(case, options)
    written = write_reports(case, result, args.output, formats=("markdown", "json"))
    print(f"base_consistent={result.base_consistent} "
          f"propositions={len(result.propositions)} conflicts={len(result.contradictions)}")
    for fmt, path in written.items():
        print(f"{fmt}: {path}")
    return 0


def cmd_analyze(args) -> int:
    profile = _profile(args.profile)
    options = PipelineOptions(
        profile=profile,
        assume_year=args.year,
        timeout_ms=args.timeout,
        capability=not args.no_capability,
        causal=not args.no_causal,
        temporal=not args.no_temporal,
        correlation=CorrelationRules(include_file_modification=args.include_file_meta),
    )
    case = parsed_case(args.directory, options)
    result = reconstruct_case(case, options)
    written = write_reports(case, result, args.output,
                            formats=("markdown", "json", "case"))
    print(f"case={case.case_id} profile={profile.value} "
          f"observations={len(case.observations)} events={len(case.events)} "
          f"base_consistent={result.base_consistent}")
    for fmt, path in written.items():
        print(f"{fmt}: {path}")
    return 0


def cmd_demo(args) -> int:
    from .demo import run_demo

    return run_demo(Path(args.output))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="lfire",
        description="L-FIRE: capability-aware reconstruction of Linux attack histories.",
    )
    p.add_argument("--version", action="version", version=f"lfire {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("version", help="print version")
    s.set_defaults(func=cmd_version)

    s = sub.add_parser("verify-image", help="hash and verify a forensic image")
    s.add_argument("image")
    s.add_argument("--expected-sha256", default=None)
    s.set_defaults(func=cmd_verify_image)

    s = sub.add_parser("inspect-image", help="inspect image format and partitions")
    s.add_argument("image")
    s.add_argument("--no-hash", action="store_true")
    s.set_defaults(func=cmd_inspect_image)

    s = sub.add_parser("extract", help="extract known artifacts read-only via TSK")
    s.add_argument("image")
    s.add_argument("--output", required=True)
    s.add_argument("--offset", type=int, default=None)
    s.add_argument("--pattern", action="append", default=None)
    s.set_defaults(func=cmd_extract)

    s = sub.add_parser("parse", help="parse extracted artifacts into a case file")
    s.add_argument("directory")
    s.add_argument("--output", required=True)
    s.add_argument("--profile", default="A2")
    s.add_argument("--year", type=int, default=2026)
    s.add_argument("--include-file-meta", action="store_true")
    s.set_defaults(func=cmd_parse)

    s = sub.add_parser("reconstruct", help="solve a case file")
    s.add_argument("case")
    s.add_argument("--output", required=True)
    s.add_argument("--profile", default=None)
    s.add_argument("--timeout", type=int, default=10_000, help="per-query timeout ms")
    s.add_argument("--no-capability", action="store_true")
    s.add_argument("--no-causal", action="store_true")
    s.add_argument("--no-temporal", action="store_true")
    s.set_defaults(func=cmd_reconstruct)

    s = sub.add_parser("analyze", help="parse + reconstruct + report in one step")
    s.add_argument("directory")
    s.add_argument("--output", required=True)
    s.add_argument("--profile", default="A2")
    s.add_argument("--year", type=int, default=2026)
    s.add_argument("--timeout", type=int, default=10_000)
    s.add_argument("--no-capability", action="store_true")
    s.add_argument("--no-causal", action="store_true")
    s.add_argument("--no-temporal", action="store_true")
    s.add_argument("--include-file-meta", action="store_true")
    s.set_defaults(func=cmd_analyze)

    s = sub.add_parser("demo", help="run the bundled demonstration case")
    s.add_argument("--output", default="demo_out")
    s.set_defaults(func=cmd_demo)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (FileNotFoundError, NotADirectoryError, RuntimeError, ValueError) as exc:
        print(f"lfire: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
