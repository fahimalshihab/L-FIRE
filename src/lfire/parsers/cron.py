"""Parser for cron configuration and cron syslog records."""
from __future__ import annotations

import re
from typing import Optional

from ..models import ClockDomain, Observation, SourceType, TimeInterval
from .base import ParseContext, make_observation
from .timeutil import parse_syslog_timestamp

_SPECIAL = {"@reboot", "@yearly", "@annually", "@monthly", "@weekly", "@daily", "@hourly", "@midnight"}

_CRON_SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"CRON\[(?P<pid>\d+)\]:\s+\((?P<user>[^)]+)\)\s+CMD\s+\((?P<command>.+)\)"
)


def parse_crontab(
    text: str,
    artifact_path: str = "/etc/crontab",
    ctx: ParseContext | None = None,
    owner: Optional[str] = None,
) -> list[Observation]:
    ctx = ctx or ParseContext()
    observations: list[Observation] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" in stripped.split(None, 1)[0] and not stripped[0].isdigit() and not stripped.startswith("@"):
            continue
        parts = stripped.split()
        if not parts:
            continue
        if parts[0] in _SPECIAL:
            schedule = parts[0]
            rest = parts[1:]
        elif len(parts) >= 6:
            schedule = " ".join(parts[:5])
            rest = parts[5:]
        else:
            continue
        # /etc/crontab and /etc/cron.d include a user field before the command.
        cmd_user = owner
        if artifact_path in {"/etc/crontab"} or artifact_path.startswith("/etc/cron.d/"):
            if rest and rest[0] in {"root", "daemon", "www-data", "nobody"}:
                cmd_user = rest[0]
                rest = rest[1:]
        command = " ".join(rest).strip()
        if not command:
            continue
        observations.append(
            make_observation(
                case_id=ctx.case_id,
                source_type=SourceType.CRON,
                artifact_path=artifact_path,
                line_number=lineno,
                raw=line,
                normalized={
                    "schedule": schedule,
                    "command": command,
                    "owner": cmd_user,
                    "hint_event_type": "cron_schedule",
                },
                timestamp=TimeInterval(lower_ns=None, upper_ns=None,
                                       clock_domain=ClockDomain.UNKNOWN),
                parser_name="crontab",
                ctx=ctx,
                user=cmd_user,
            )
        )
    return observations


def parse_cron_syslog(
    text: str,
    artifact_path: str = "/var/log/syslog",
    ctx: ParseContext | None = None,
) -> list[Observation]:
    ctx = ctx or ParseContext()
    observations: list[Observation] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        m = _CRON_SYSLOG_RE.match(line)
        if not m:
            continue
        ts = parse_syslog_timestamp(m.group("ts"), ctx.assume_year, ctx.clock_domain)
        if ts is None:
            ts = TimeInterval(lower_ns=None, upper_ns=None, clock_domain=ctx.clock_domain)
        observations.append(
            make_observation(
                case_id=ctx.case_id,
                source_type=SourceType.CRON,
                artifact_path=artifact_path,
                line_number=lineno,
                raw=line,
                normalized={
                    "command": m.group("command").strip(),
                    "user": m.group("user"),
                    "hint_event_type": "cron_execution",
                },
                timestamp=ts,
                parser_name="cron-syslog",
                ctx=ctx,
                user=m.group("user"),
                host=m.group("host"),
                process="CRON",
                message=m.group("command"),
            )
        )
    return observations
