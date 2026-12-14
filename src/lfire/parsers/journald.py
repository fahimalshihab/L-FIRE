"""Parser for systemd journald exports.

Supports:
* ``journalctl -o json`` (newline-delimited JSON objects).
* ``journalctl -o short-iso``/``-o short-iso-precise`` text output.

The JSON form carries microsecond ``__REALTIME_TIMESTAMP`` values, which we
normalize to nanosecond intervals.  Local journald files are ``LOCAL_UNANCHORED``
unless the caller declares a verified Forward Secure Seal (``CRYPTO_SEALED``).
"""
from __future__ import annotations

import json
import re
from typing import Optional

from ..models import ClockDomain, Observation, SourceType, TimeInterval
from .base import ParseContext, make_observation
from .timeutil import parse_epoch_ns, parse_iso8601

_SHORT_ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+"
    r"(?P<host>\S+)\s+(?P<comm>[^:\[]+?)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)


def _hint_for(comm: str, msg: str, unit: Optional[str]) -> Optional[str]:
    c = (comm or "").lower()
    m = msg or ""
    if c == "sshd" or "sshd" in m:
        if re.search(r"\bAccepted\b", m):
            return "authentication"
        if re.search(r"\bFailed\b|Invalid user", m):
            return "authentication_failure"
    if c in {"sudo", "su", "pkexec"}:
        return "privilege_escalation"
    if c == "cron" or "cron" in c:
        return "cron_execution"
    if re.match(r"(Started|Starting)\s+", m) or unit:
        return "service_start"
    return None


def parse_journald_json(
    text: str,
    artifact_path: str = "/var/log/journal/export.json",
    ctx: ParseContext | None = None,
) -> list[Observation]:
    ctx = ctx or ParseContext()
    observations: list[Observation] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        ts_us = rec.get("__REALTIME_TIMESTAMP")
        ns = parse_epoch_ns(ts_us, "us") if ts_us is not None else None
        ts = (
            TimeInterval(lower_ns=ns, upper_ns=ns + 1, clock_domain=ClockDomain.UTC)
            if ns is not None
            else TimeInterval(lower_ns=None, upper_ns=None, clock_domain=ClockDomain.UTC)
        )
        comm = rec.get("_COMM") or rec.get("SYSLOG_IDENTIFIER") or ""
        msg = rec.get("MESSAGE")
        if isinstance(msg, list):
            msg = "".join(chr(x) if isinstance(x, int) else str(x) for x in msg)
        msg = msg or ""
        unit = rec.get("_SYSTEMD_UNIT")
        hint = _hint_for(comm, msg, unit)
        normalized = {
            "comm": comm,
            "message": msg,
            "unit": unit,
            "pid": rec.get("_PID"),
            "uid": rec.get("_UID"),
            "syslog_identifier": rec.get("SYSLOG_IDENTIFIER"),
            "transport": rec.get("_TRANSPORT"),
        }
        if hint:
            normalized["hint_event_type"] = hint
        observations.append(
            make_observation(
                case_id=ctx.case_id,
                source_type=SourceType.JOURNALD,
                artifact_path=artifact_path,
                line_number=lineno,
                raw=line,
                normalized=normalized,
                timestamp=ts,
                parser_name="journald-json",
                ctx=ctx,
                user=rec.get("_USER") or None,
                host=rec.get("_HOSTNAME"),
                process=comm or None,
                message=msg,
            )
        )
    return observations


def parse_journald_short(
    text: str,
    artifact_path: str = "/var/log/journal/short-iso.txt",
    ctx: ParseContext | None = None,
) -> list[Observation]:
    ctx = ctx or ParseContext()
    observations: list[Observation] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        m = _SHORT_ISO_RE.match(line)
        if not m:
            continue
        ts = parse_iso8601(m.group("ts"), ClockDomain.UTC)
        if ts is None:
            ts = TimeInterval(lower_ns=None, upper_ns=None, clock_domain=ClockDomain.UTC)
        comm = m.group("comm").strip()
        msg = m.group("msg")
        hint = _hint_for(comm, msg, None)
        normalized = {"comm": comm, "message": msg,
                      "pid": m.group("pid")}
        if hint:
            normalized["hint_event_type"] = hint
        observations.append(
            make_observation(
                case_id=ctx.case_id,
                source_type=SourceType.JOURNALD,
                artifact_path=artifact_path,
                line_number=lineno,
                raw=line,
                normalized=normalized,
                timestamp=ts,
                parser_name="journald-short-iso",
                ctx=ctx,
                host=m.group("host"),
                process=comm or None,
                message=msg,
            )
        )
    return observations


def parse_journald(
    text: str,
    artifact_path: str = "/var/log/journal/export",
    ctx: ParseContext | None = None,
) -> list[Observation]:
    stripped = text.lstrip()
    if stripped.startswith("{"):
        return parse_journald_json(text, artifact_path, ctx)
    return parse_journald_short(text, artifact_path, ctx)
