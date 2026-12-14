"""Parsers for account databases and sudo policy."""
from __future__ import annotations

from ..models import ClockDomain, Observation, SourceType, TimeInterval
from .base import ParseContext, make_observation
from .timeutil import NS_PER_SEC


def parse_passwd(
    text: str,
    artifact_path: str = "/etc/passwd",
    ctx: ParseContext | None = None,
) -> list[Observation]:
    ctx = ctx or ParseContext()
    observations: list[Observation] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 7:
            continue
        name, _, uid, gid, gecos, home, shell = parts[:7]
        try:
            uid_i = int(uid)
        except ValueError:
            uid_i = -1
        hint = "account_change" if uid_i == 0 and name != "root" else "account_present"
        observations.append(
            make_observation(
                case_id=ctx.case_id,
                source_type=SourceType.PASSWD,
                artifact_path=artifact_path,
                line_number=lineno,
                raw=line,
                normalized={
                    "username": name, "uid": uid_i, "gid": int(gid) if gid.isdigit() else gid,
                    "home": home, "shell": shell, "gecos": gecos,
                    "hint_event_type": hint,
                    "suspicious_uid0": uid_i == 0 and name != "root",
                },
                timestamp=TimeInterval(lower_ns=None, upper_ns=None,
                                       clock_domain=ClockDomain.UNKNOWN),
                parser_name="passwd",
                ctx=ctx,
                user=name,
            )
        )
    return observations


def parse_shadow(
    text: str,
    artifact_path: str = "/etc/shadow",
    ctx: ParseContext | None = None,
) -> list[Observation]:
    ctx = ctx or ParseContext()
    observations: list[Observation] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 3:
            continue
        name, pw, lastchg = parts[0], parts[1], parts[2]
        interval = TimeInterval(lower_ns=None, upper_ns=None, clock_domain=ClockDomain.UTC)
        if lastchg.isdigit() and int(lastchg) > 0:
            start = int(lastchg) * 86400 * NS_PER_SEC
            interval = TimeInterval(lower_ns=start, upper_ns=start + 86400 * NS_PER_SEC,
                                    clock_domain=ClockDomain.UTC)
        observations.append(
            make_observation(
                case_id=ctx.case_id,
                source_type=SourceType.SHADOW,
                artifact_path=artifact_path,
                line_number=lineno,
                raw=line,
                normalized={
                    "username": name,
                    "password_state": ("locked" if pw.startswith(("!", "*")) else "set"),
                    "last_change_day": lastchg,
                    "hint_event_type": "account_change" if not pw.startswith(("!", "*")) else "generic",
                },
                timestamp=interval,
                parser_name="shadow",
                ctx=ctx,
                user=name,
            )
        )
    return observations


def parse_sudoers(
    text: str,
    artifact_path: str = "/etc/sudoers",
    ctx: ParseContext | None = None,
) -> list[Observation]:
    ctx = ctx or ParseContext()
    observations: list[Observation] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("Defaults"):
            continue
        nopasswd = "NOPASSWD" in s or "!authenticate" in s
        observations.append(
            make_observation(
                case_id=ctx.case_id,
                source_type=SourceType.SUDOERS,
                artifact_path=artifact_path,
                line_number=lineno,
                raw=line,
                normalized={
                    "rule": s,
                    "nopasswd": nopasswd,
                    "all_privileges": ("ALL=(ALL" in s or "ALL=(ALL:ALL" in s or s.startswith("ALL ALL")),
                    "hint_event_type": "privilege_config" if nopasswd else "generic",
                },
                timestamp=TimeInterval(lower_ns=None, upper_ns=None,
                                       clock_domain=ClockDomain.UNKNOWN),
                parser_name="sudoers",
                ctx=ctx,
                user=None,
                message=s,
            )
        )
    return observations
