"""Parser for /var/log/auth.log (Debian/Ubuntu syslog authentication log)."""
from __future__ import annotations

import re
from typing import Iterable

from ..models import Observation, SourceType
from .base import ParseContext, make_observation
from .timeutil import parse_iso8601, parse_syslog_timestamp, unknown_interval

_LINE_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:\[\]]+?)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
_ISO_LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:\[\]]+?)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
_STARTED_RE = re.compile(r"^(?:Started|Starting|Finished)\s+(?P<unit>\S+\.service)\b")
_STARTED_FALLBACK_RE = re.compile(r"^Started\s+(?P<unit>\S+?)\.(?:\s|$)|^Started\s+(?P<unit2>\S+)")

_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)
_FAILED_RE = re.compile(
    r"(?:Failed\s+(?P<method>\S+)\s+for\s+(?:invalid\s+user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+))"
)
_INVALID_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")
_SUDO_RE = re.compile(
    r"^(?P<user>\S+)\s*:\s*.*?USER=(?P<target>\S*)\s*;\s*COMMAND=(?P<command>.+)$"
)
_SU_RE = re.compile(r"\(to (?P<target>\S+)\)\s+(?P<user>\S+)")
_SU2_RE = re.compile(r"Successful su for (?P<target>\S+) by (?P<user>\S+)")
_SESSION_RE = re.compile(r"session (?P<action>opened|closed) for user (?P<user>\S+)")
_CRON_RE = re.compile(r"\((?P<user>[^)]+)\)\s+CMD\s+\((?P<command>.+)\)")


def parse_authlog(
    text: str,
    artifact_path: str = "/var/log/auth.log",
    ctx: ParseContext | None = None,
) -> list[Observation]:
    ctx = ctx or ParseContext()
    observations: list[Observation] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        m = _LINE_RE.match(line)
        iso = False
        if not m:
            m = _ISO_LINE_RE.match(line)
            iso = m is not None
        if not m:
            continue
        ts = (
            parse_iso8601(m.group("ts"))
            if iso
            else parse_syslog_timestamp(m.group("ts"), ctx.assume_year, ctx.clock_domain)
        )
        if ts is None:
            ts = unknown_interval(ctx.clock_domain)
        host = m.group("host")
        proc = m.group("proc").strip()
        msg = m.group("msg")

        normalized: dict = {"syslog_proc": proc}
        hint = None
        user = None
        process = proc
        plow = proc.lower()

        am = _ACCEPTED_RE.search(msg)
        fm = _FAILED_RE.search(msg)
        im = _INVALID_RE.search(msg)
        sm = _SUDO_RE.match(msg) if plow.endswith("sudo") else None
        sum_ = _SU_RE.match(msg) if plow.endswith("su") else None
        su2 = _SU2_RE.search(msg)
        sess = _SESSION_RE.search(msg)
        cron = _CRON_RE.search(msg)

        if am and (plow.endswith("sshd") or "sshd" in plow):
            hint = "authentication"
            user = am.group("user")
            normalized.update(
                outcome="success", method=am.group("method"),
                source_ip=am.group("ip"), source_port=int(am.group("port")),
            )
        elif (fm or im) and (plow.endswith("sshd") or "sshd" in plow):
            hint = "authentication_failure"
            if fm:
                user = fm.group("user")
                normalized.update(outcome="failure", method=fm.group("method"),
                                  source_ip=fm.group("ip"))
                if "invalid user" in msg.lower():
                    normalized["invalid_user"] = True
            else:
                user = im.group("user")
                normalized.update(outcome="failure", invalid_user=True,
                                  source_ip=im.group("ip"))
        elif sm:
            hint = "privilege_escalation"
            user = sm.group("user")
            normalized.update(target_user=sm.group("target") or "root",
                              command=sm.group("command").strip(), mechanism="sudo")
        elif sum_:
            hint = "privilege_escalation"
            user = sum_.group("user")
            normalized.update(target_user=sum_.group("target"), mechanism="su")
        elif su2:
            hint = "privilege_escalation"
            user = su2.group("user")
            normalized.update(target_user=su2.group("target"), mechanism="su")
        elif sess:
            hint = "session"
            user = sess.group("user")
            normalized.update(action=sess.group("action"))
        elif cron and plow.startswith("cron"):
            hint = "cron_execution"
            user = cron.group("user")
            normalized.update(command=cron.group("command").strip())
        elif plow == "systemd":
            started = _STARTED_RE.match(msg) or _STARTED_FALLBACK_RE.match(msg)
            if started:
                hint = "service_start"
                unit = started.groupdict().get("unit") or started.groupdict().get("unit2")
                normalized.update(unit=unit.rstrip("."))

        if hint:
            normalized["hint_event_type"] = hint
        observations.append(
            make_observation(
                case_id=ctx.case_id,
                source_type=SourceType.AUTH_LOG,
                artifact_path=artifact_path,
                line_number=lineno,
                raw=line,
                normalized=normalized,
                timestamp=ts,
                parser_name="authlog",
                ctx=ctx,
                user=user,
                host=host,
                process=process,
                message=msg,
            )
        )
    return observations
