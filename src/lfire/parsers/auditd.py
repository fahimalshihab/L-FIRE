"""Parser for Linux auditd records (audit.log)."""
from __future__ import annotations

import re
from typing import Optional

from ..models import ClockDomain, Observation, SourceType, TimeInterval
from .base import ParseContext, make_observation
from .timeutil import parse_audit_timestamp

_FIELD_RE = re.compile(r"(\w+)=(\"[^\"]*\"|'[^']*'|\S+)")
_MSG_RE = re.compile(r"msg=audit\((?P<sec>\d+)\.(?P<ms>\d{1,3}):(?P<id>\d+)\)")


def _strip(v: str) -> str:
    if len(v) >= 2 and v[0] in "\"'" and v[-1] == v[0]:
        return v[1:-1]
    return v


def _fields(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in _FIELD_RE.findall(text):
        out.setdefault(k, _strip(v))
    return out


def parse_auditd(
    text: str,
    artifact_path: str = "/var/log/audit/audit.log",
    ctx: ParseContext | None = None,
) -> list[Observation]:
    ctx = ctx or ParseContext()
    observations: list[Observation] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        mm = _MSG_RE.search(line)
        ns = parse_audit_timestamp(line)
        if ns is None:
            ts = TimeInterval(lower_ns=None, upper_ns=None, clock_domain=ClockDomain.UTC)
        else:
            ts = TimeInterval(lower_ns=ns, upper_ns=ns + 1, clock_domain=ClockDomain.UTC)

        f = _fields(line)
        # Some audit records embed a quoted ``msg='op=... acct="..." res=...'``
        # payload; parse the nested key=value pairs as well.
        embedded = re.search(r"msg='([^']*)'", line)
        if embedded:
            f["msg_payload"] = embedded.group(1)
            for k, v in _fields(embedded.group(1)).items():
                f.setdefault(k, v)
        rec_type = f.get("type", "")
        normalized: dict = {
            "record_type": rec_type,
            "audit_id": mm.group("id") if mm else None,
            "exe": f.get("exe"),
            "comm": f.get("comm"),
            "key": f.get("key"),
            "auid": f.get("auid"),
            "uid": f.get("uid"),
            "res": f.get("res"),
            "acct": f.get("acct"),
            "addr": f.get("addr"),
            "terminal": f.get("terminal"),
            "op": f.get("op"),
        }
        # EXECVE argv fields
        argv = [f[k] for k in sorted(f) if re.fullmatch(r"a\d+", k)]
        if argv:
            normalized["argv"] = argv

        hint = None
        user = f.get("acct") or f.get("auid")
        process = f.get("comm") or (f.get("exe") or "").rsplit("/", 1)[-1] or None
        if rec_type in {"USER_AUTH", "USER_ACCT", "CRED_ACQ", "LOGIN"}:
            if (f.get("res") or "").lower() == "failed":
                hint = "authentication_failure"
            else:
                hint = "authentication"
        elif rec_type in {"USER_CMD", "EXECVE"}:
            exe = (f.get("exe") or "").rsplit("/", 1)[-1]
            if not exe and argv:
                exe = argv[0].rsplit("/", 1)[-1]
            if exe in {"sudo", "su", "pkexec"} or (f.get("key") or "") in {"priv_esc", "escalation"}:
                hint = "privilege_escalation"
                if argv:
                    normalized["command"] = " ".join(argv)
            elif f.get("key") in {"persistence", "cron", "systemd"}:
                hint = "persistence"
                if argv:
                    normalized["command"] = " ".join(argv)
            else:
                hint = "command_execution"
                if argv:
                    normalized["command"] = " ".join(argv)
        elif rec_type == "SERVICE_START":
            hint = "service_start"
        if hint:
            normalized["hint_event_type"] = hint

        observations.append(
            make_observation(
                case_id=ctx.case_id,
                source_type=SourceType.AUDITD,
                artifact_path=artifact_path,
                line_number=lineno,
                raw=line,
                normalized=normalized,
                timestamp=ts,
                parser_name="auditd",
                ctx=ctx,
                user=user,
                process=process,
                message=line,
            )
        )
    return observations
