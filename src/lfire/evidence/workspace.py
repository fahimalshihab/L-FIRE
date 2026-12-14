"""Build a Case from an extracted artifact directory.

The manifest (declared investigation assumptions) controls parser selection and
integrity anchors.  It must never contain ground truth: only how each artifact
was collected and which capability profile is assumed.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from ..models import (
    ArtifactSecurity,
    CapabilityProfile,
    Case,
    ClockDomain,
    IntegrityAnchor,
    Observation,
)
from ..parsers import (
    ParseContext,
    parse_auditd,
    parse_authlog,
    parse_bodyfile,
    parse_cron_syslog,
    parse_crontab,
    parse_journald,
    parse_passwd,
    parse_shadow,
    parse_sudoers,
    parse_unit_file,
)


@dataclass
class ArtifactSpec:
    path: str
    parser: str
    artifact_path: str = ""
    integrity_anchor: IntegrityAnchor = IntegrityAnchor.LOCAL_UNANCHORED
    evidence_source: Optional[str] = None
    clock_domain: ClockDomain = ClockDomain.LOCAL_NAIVE
    authenticity_group: Optional[str] = None
    security: Optional[dict[str, Any]] = None
    extra: dict[str, Any] = field(default_factory=dict)


AUTO_RULES: list[tuple[str, str, str]] = [
    ("auth.log", "authlog", "/var/log/auth.log"),
    ("audit.log", "auditd", "/var/log/audit/audit.log"),
    ("journal", "journald", "/var/log/journal/export.json"),
    ("crontab", "crontab", "/etc/crontab"),
    ("cron.d", "crontab", "/etc/cron.d/"),
    ("syslog", "cron-syslog", "/var/log/syslog"),
    ("messages", "cron-syslog", "/var/log/messages"),
    (".service", "systemd-unit", "/etc/systemd/system/"),
    ("passwd", "passwd", "/etc/passwd"),
    ("shadow", "shadow", "/etc/shadow"),
    ("sudoers", "sudoers", "/etc/sudoers"),
    ("bodyfile", "bodyfile", "<filesystem>"),
    ("fsmeta", "bodyfile", "<filesystem>"),
]


def _guess_parser(path: Path) -> Optional[tuple[str, str]]:
    name = path.name
    low = str(path).lower()
    for needle, parser, art in AUTO_RULES:
        if needle in name.lower() or needle in low:
            # avoid 'passwd' matching 'shadow' etc.
            if needle == "passwd" and "shadow" in low:
                continue
            return parser, art
    return None


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _parse_file(spec: ArtifactSpec, file_path: Path, case_id: str,
                assume_year: int) -> list[Observation]:
    text = file_path.read_text(encoding="utf-8", errors="replace")
    ctx = ParseContext(
        case_id=case_id,
        assume_year=assume_year,
        clock_domain=spec.clock_domain,
        integrity_anchor=spec.integrity_anchor,
        source_hash=_sha256(file_path),
    )
    art = spec.artifact_path or f"/{file_path.name}"
    src = spec.evidence_source or f"rootfs:{art}"
    kwargs = dict(artifact_path=art, ctx=ctx)
    p = spec.parser
    if p == "authlog":
        obs = parse_authlog(text, **kwargs)
    elif p == "auditd":
        obs = parse_auditd(text, **kwargs)
    elif p in {"journald", "journald-json"}:
        obs = parse_journald(text, **kwargs)
    elif p == "journald-short-iso":
        from ..parsers import parse_journald_short
        obs = parse_journald_short(text, **kwargs)
    elif p == "crontab":
        obs = parse_crontab(text, owner=spec.extra.get("owner"), **kwargs)
    elif p == "cron-syslog":
        obs = parse_cron_syslog(text, **kwargs)
        # A syslog may also contain authentication records when auth.log is absent.
        obs += parse_authlog(text, artifact_path=art, ctx=ctx)
    elif p == "systemd-unit":
        obs = parse_unit_file(text, **kwargs)
    elif p == "passwd":
        obs = parse_passwd(text, **kwargs)
    elif p == "shadow":
        obs = parse_shadow(text, **kwargs)
    elif p == "sudoers":
        obs = parse_sudoers(text, **kwargs)
    elif p == "bodyfile":
        obs = parse_bodyfile(text, **kwargs)
    else:
        return []
    security_data = spec.security or spec.extra.get("security")
    security = ArtifactSecurity.model_validate(security_data) if security_data else None
    for o in obs:
        o.provenance.evidence_source = src
        o.provenance.source_hash = ctx.source_hash
        if spec.authenticity_group:
            o.provenance.authenticity_group = spec.authenticity_group
        if security is not None:
            o.provenance.security = security
    return obs


def load_manifest(directory: str | Path) -> dict[str, Any]:
    d = Path(directory)
    for name in ("manifest.json", "manifest.yaml", "manifest.yml"):
        p = d / name
        if p.exists():
            text = p.read_text(encoding="utf-8")
            if p.suffix in {".yaml", ".yml"}:
                import yaml

                return yaml.safe_load(text) or {}
            return json.loads(text)
    return {}


def build_case_from_directory(
    directory: str | Path,
    case_id: Optional[str] = None,
    profile: CapabilityProfile = CapabilityProfile.A2_ROOT,
    assume_year: int = 2026,
    manifest: Optional[dict[str, Any]] = None,
) -> Case:
    d = Path(directory)
    if not d.is_dir():
        raise NotADirectoryError(d)
    manifest = manifest if manifest is not None else load_manifest(d)
    case_id = case_id or manifest.get("case_id") or d.name
    assume_year = int(manifest.get("assume_year", assume_year))
    observations: list[Observation] = []

    specs: list[ArtifactSpec] = []
    for entry in manifest.get("files", []) or []:
        specs.append(
            ArtifactSpec(
                path=entry["path"],
                parser=entry["parser"],
                artifact_path=entry.get("artifact_path", ""),
                integrity_anchor=IntegrityAnchor(
                    entry.get("integrity_anchor", IntegrityAnchor.LOCAL_UNANCHORED.value)
                ),
                evidence_source=entry.get("evidence_source"),
                clock_domain=ClockDomain(entry.get("clock_domain", ClockDomain.LOCAL_NAIVE.value)),
                authenticity_group=entry.get("authenticity_group"),
                security=entry.get("security"),
                extra=entry.get("extra", {}) or {},
            )
        )

    specified = {s.path for s in specs}
    for file_path in sorted(d.rglob("*")):
        if not file_path.is_file():
            continue
        if file_path.name.startswith("manifest."):
            continue
        rel = str(file_path.relative_to(d))
        if rel in specified:
            continue
        if file_path.suffix in {".json", ".yaml", ".yml"} and file_path.name.startswith("ground_truth"):
            continue
        guess = _guess_parser(file_path)
        if guess is None:
            continue
        parser, art = guess
        specs.append(ArtifactSpec(path=rel, parser=parser, artifact_path=art))

    for spec in specs:
        fp = d / spec.path
        if not fp.exists() or not fp.is_file():
            continue
        observations.extend(_parse_file(spec, fp, case_id, assume_year))

    # Deterministic ordering + de-duplication of identical observation ids.
    seen: set[str] = set()
    unique: list[Observation] = []
    for o in sorted(observations, key=lambda x: (x.timestamp.lower_ns or 0, x.observation_id)):
        if o.observation_id in seen:
            continue
        seen.add(o.observation_id)
        unique.append(o)

    return Case(
        case_id=case_id,
        description=manifest.get("description", ""),
        profile=profile,
        observations=unique,
        metadata={"source_directory": str(d.resolve()), "assume_year": assume_year},
    )
