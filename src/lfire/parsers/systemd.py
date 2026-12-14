"""Parser for systemd unit files (persistence and service configuration)."""
from __future__ import annotations

import re

from ..models import ClockDomain, Observation, SourceType, TimeInterval
from .base import ParseContext, make_observation

_SECTION_RE = re.compile(r"^\[(?P<section>[^\]]+)\]$")
_KV_RE = re.compile(r"^(?P<key>[A-Za-z0-9_.-]+)\s*=\s*(?P<value>.*)$")


def parse_unit_file(
    text: str,
    artifact_path: str = "/etc/systemd/system/evil.service",
    ctx: ParseContext | None = None,
) -> list[Observation]:
    ctx = ctx or ParseContext()
    sections: dict[str, dict[str, str]] = {}
    current = "GLOBAL"
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        sm = _SECTION_RE.match(s)
        if sm:
            current = sm.group("section")
            sections.setdefault(current, {})
            continue
        km = _KV_RE.match(s)
        if km:
            sections.setdefault(current, {})[km.group("key")] = km.group("value")

    service = sections.get("Service", {})
    unit = sections.get("Unit", {})
    exec_start = service.get("ExecStart")
    normalized = {
        "sections": sections,
        "description": unit.get("Description"),
        "exec_start": exec_start,
        "user": service.get("User"),
        "working_directory": service.get("WorkingDirectory"),
        "restart": service.get("Restart"),
        "hint_event_type": "service_install" if exec_start else "generic",
    }
    raw = text if len(text) <= 8192 else text[:8192]
    return [
        make_observation(
            case_id=ctx.case_id,
            source_type=SourceType.SYSTEMD_UNIT,
            artifact_path=artifact_path,
            line_number=None,
            raw=raw,
            normalized=normalized,
            timestamp=TimeInterval(lower_ns=None, upper_ns=None,
                                   clock_domain=ClockDomain.UNKNOWN),
            parser_name="systemd-unit",
            ctx=ctx,
            user=service.get("User"),
            message=unit.get("Description"),
        )
    ]
