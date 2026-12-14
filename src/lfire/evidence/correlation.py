"""Evidence correlation: observations -> event hypotheses + documented constraints.

Parsers never talk to the solver.  This layer turns normalized observations into
candidate event hypotheses and only introduces *causal* constraints where a
documented technical dependency exists.  Temporal proximity alone is never
treated as causation.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from ..models import (
    Case,
    Constraint,
    ConstraintKind,
    EventHypothesis,
    EventType,
    Observation,
)

HINT_TO_EVENT: dict[str, EventType] = {
    "authentication": EventType.AUTHENTICATION,
    "authentication_failure": EventType.AUTH_FAILURE,
    "privilege_escalation": EventType.PRIVILEGE_ESCALATION,
    "command_execution": EventType.COMMAND_EXECUTION,
    "service_start": EventType.SERVICE_START,
    "service_install": EventType.SERVICE_INSTALL,
    "cron_schedule": EventType.CRON_SCHEDULE,
    "cron_execution": EventType.CRON_EXECUTION,
    "account_change": EventType.ACCOUNT_CHANGE,
    "file_modification": EventType.FILE_MODIFICATION,
    "log_tampering": EventType.LOG_TAMPERING,
    "session": EventType.SESSION,
    "persistence": EventType.SERVICE_INSTALL,
}

#: Hints that describe a persistent state rather than an event and are not
#: promoted to event hypotheses by default.
STATE_HINTS = {"account_present", "generic", "privilege_config"}


@dataclass
class CorrelationRules:
    dedup_window_ns: int = 2_000_000_000
    #: Maximum age of a login that may be linked as the sudo/su prerequisite.
    #: Older authentications may reflect a reused session/state, not a fresh
    #: authentication event for this escalation.
    auth_link_window_ns: int = 3600 * 1_000_000_000
    include_file_modification: bool = False
    include_sessions: bool = False
    link_priv_requires_auth: bool = True
    link_service_start_requires_install: bool = True
    link_cron_exec_requires_schedule: bool = True
    link_config_requires_priv: bool = True

    def include(self, event_type: EventType) -> bool:
        if event_type == EventType.FILE_MODIFICATION and not self.include_file_modification:
            return False
        if event_type == EventType.SESSION and not self.include_sessions:
            return False
        return True


def _key(obs: Observation, event_type: EventType, window: int) -> tuple:
    n = obs.normalized or {}
    user = n.get("username") or n.get("user") or obs.user
    command = n.get("command")
    unit = n.get("unit")
    ts = obs.timestamp.lower_ns
    bucket = (ts // window) if ts is not None else None
    return (event_type.value, user, command, unit, bucket)


def _label(event_type: EventType, obs: Observation) -> str:
    n = obs.normalized or {}
    user = n.get("username") or n.get("user") or obs.user or "?"
    if event_type == EventType.AUTHENTICATION:
        return f"authentication of {user}"
    if event_type == EventType.AUTH_FAILURE:
        return f"failed authentication for {user}"
    if event_type == EventType.PRIVILEGE_ESCALATION:
        return f"privilege escalation by {user}"
    if event_type == EventType.SERVICE_INSTALL:
        return f"service configuration {obs.provenance.artifact_path}"
    if event_type == EventType.SERVICE_START:
        return f"service start ({n.get('unit') or obs.message or obs.provenance.artifact_path})"
    if event_type == EventType.CRON_SCHEDULE:
        return f"cron schedule: {n.get('command', '')[:48]}"
    if event_type == EventType.CRON_EXECUTION:
        return f"cron execution: {n.get('command', '')[:48]}"
    if event_type == EventType.COMMAND_EXECUTION:
        return f"command execution: {n.get('command', '')[:48]}"
    if event_type == EventType.ACCOUNT_CHANGE:
        return f"account change: {user}"
    if event_type == EventType.LOG_TAMPERING:
        return "log/telemetry manipulation"
    return f"{event_type.value} ({obs.observation_id})"


def build_events(
    case: Case,
    rules: CorrelationRules | None = None,
) -> tuple[list[EventHypothesis], list[Constraint]]:
    rules = rules or CorrelationRules()
    events: list[EventHypothesis] = []
    by_key: dict[tuple, EventHypothesis] = {}

    for obs in case.observations:
        hint = (obs.normalized or {}).get("hint_event_type")
        if not hint or hint in STATE_HINTS:
            continue
        et = HINT_TO_EVENT.get(hint)
        if et is None or not rules.include(et):
            continue
        key = _key(obs, et, rules.dedup_window_ns)
        if key in by_key:
            ev = by_key[key]
            if obs.observation_id not in ev.supporting_observations:
                ev.supporting_observations.append(obs.observation_id)
            continue
        ev = EventHypothesis(
            event_id=f"ev-{len(events):03d}-{et.value}",
            case_id=case.case_id,
            event_type=et,
            label=_label(et, obs),
            supporting_observations=[obs.observation_id],
            attributes={
                "user": obs.user,
                "command": (obs.normalized or {}).get("command"),
                "unit": (obs.normalized or {}).get("unit"),
                "artifact_path": obs.provenance.artifact_path,
            },
        )
        by_key[key] = ev
        events.append(ev)

    constraints = _documented_constraints(events, case, rules)
    return events, constraints


def _lower(ev: EventHypothesis, case: Case) -> Optional[int]:
    idx = case.observation_index()
    lows = [
        idx[o].timestamp.lower_ns
        for o in ev.supporting_observations
        if o in idx and idx[o].timestamp.lower_ns is not None
    ]
    return min(lows) if lows else None


def _find(candidates: list[EventHypothesis], case: Case, before: Optional[int]) -> Optional[EventHypothesis]:
    if not candidates:
        return None
    if before is None:
        return candidates[0]
    eligible = [(t, ev) for ev in candidates if (t := _lower(ev, case)) is not None and t <= before]
    if not eligible:
        # Only an antecedent whose time is unknown may still qualify; a known
        # antecedent that occurs after the consequent cannot.
        unknown = [ev for ev in candidates if _lower(ev, case) is None]
        return unknown[0] if unknown else None
    eligible.sort(key=lambda x: x[0])
    return eligible[-1][1]


def _find_timed(candidates: list[EventHypothesis], case: Case, before: Optional[int],
                max_age_ns: Optional[int] = None) -> Optional[EventHypothesis]:
    """Latest timed candidate at/before ``before`` (optionally within a window).

    Used for prerequisite *events*: an undated artifact (unit file, crontab)
    proves a pre-existing state, not that an installation/schedule event
    occurred inside the incident window.
    """
    if before is None or not candidates:
        return None
    eligible = []
    for ev in candidates:
        t = _lower(ev, case)
        if t is None or t > before:
            continue
        if max_age_ns is not None and before - t > max_age_ns:
            continue
        eligible.append((t, ev))
    if not eligible:
        return None
    eligible.sort(key=lambda x: x[0])
    return eligible[-1][1]


def _documented_constraints(
    events: list[EventHypothesis], case: Case, rules: CorrelationRules
) -> list[Constraint]:
    constraints: list[Constraint] = []
    by_type: dict[EventType, list[EventHypothesis]] = {}
    for ev in events:
        by_type.setdefault(ev.event_type, []).append(ev)

    def add(kind: ConstraintKind, left: str, right: str, rationale: str,
            documented: bool = True, strict: bool = True) -> None:
        """Add a constraint.

        For CAUSAL constraints ``left`` is the DEPENDENT event and ``right`` is
        its documented PREREQUISITE (the prerequisite must have occurred, and
        must precede the dependent).
        """
        constraints.append(
            Constraint(
                constraint_id=f"c-{len(constraints):03d}",
                kind=kind,
                left=left,
                right=right,
                rationale=rationale,
                documented_dependency=documented,
                strict=strict,
            )
        )

    auths = by_type.get(EventType.AUTHENTICATION, [])
    privs = by_type.get(EventType.PRIVILEGE_ESCALATION, [])
    installs = by_type.get(EventType.SERVICE_INSTALL, [])
    starts = by_type.get(EventType.SERVICE_START, [])
    schedules = by_type.get(EventType.CRON_SCHEDULE, [])
    execs = by_type.get(EventType.CRON_EXECUTION, [])
    accounts = by_type.get(EventType.ACCOUNT_CHANGE, [])
    tampers = by_type.get(EventType.LOG_TAMPERING, [])

    # sudo/su authenticate the invoker through PAM before the command runs.
    # Only link when the invoking identity is known and the login is recent:
    # an older login may reflect a reused authenticated session (state), not
    # a fresh authentication event for this escalation.
    if rules.link_priv_requires_auth:
        for p in privs:
            p_user = (p.attributes or {}).get("user")
            if not p_user:
                continue
            candidates = [a for a in auths
                          if (a.attributes or {}).get("user") == p_user]
            a = _find_timed(candidates, case, _lower(p, case), rules.auth_link_window_ns)
            if a:
                add(
                    ConstraintKind.CAUSAL, p.event_id, a.event_id,
                    "sudo/su follows a recent same-identity PAM authentication",
                )

    # A service start requires the unit to be available.  Availability alone
    # (an undated unit file) is a pre-existing state; only a timed
    # installation/enablement event is linked as an in-incident prerequisite.
    if rules.link_service_start_requires_install:
        for s in starts:
            i = _find_timed(installs, case, _lower(s, case))
            if i:
                add(
                    ConstraintKind.CAUSAL, s.event_id, i.event_id,
                    "systemd start follows a timed unit installation/enablement",
                )

    # A cron execution requires a matching schedule entry to be available.
    # An undated crontab entry is again state, not necessarily an in-incident
    # scheduling event, so only timed schedule events are linked.
    if rules.link_cron_exec_requires_schedule:
        for x in execs:
            cmd = (x.attributes or {}).get("command") or ""
            cands = schedules
            if cmd:
                cands = [s for s in schedules
                         if ((s.attributes or {}).get("command") or "") and
                         cmd.split()[0] in ((s.attributes or {}).get("command") or "")]
            s = _find_timed(cands, case, _lower(x, case))
            if s:
                add(
                    ConstraintKind.CAUSAL, x.event_id, s.event_id,
                    "a cron job execution follows a timed matching schedule event",
                )

    # Writing system configuration requires elevated privilege.
    if rules.link_config_requires_priv:
        for c in installs + schedules + accounts:
            path = (c.attributes or {}).get("artifact_path") or ""
            owner = (c.attributes or {}).get("user") or ""
            system_path = path.startswith(("/etc/", "/usr/", "/lib/", "/var/spool/cron"))
            if not (system_path or owner == "root"):
                continue
            c_lower = _lower(c, case)
            if c_lower is None:
                # The configuration artifact carries no timestamp: we cannot
                # establish that any particular escalation preceded it, so do
                # not invent a causal prerequisite.
                continue
            timed_privs = [p for p in privs if _lower(p, case) is not None]
            p = _find(timed_privs, case, c_lower)
            if p:
                add(
                    ConstraintKind.CAUSAL, c.event_id, p.event_id,
                    "creating system-level persistence or accounts requires elevated privilege",
                )

    # Tampering with local telemetry requires elevated privilege.
    for t in tampers:
        p = _find(privs, case, _lower(t, case))
        if p:
            add(
                ConstraintKind.CAUSAL, t.event_id, p.event_id,
                "rewriting root-owned local telemetry requires root-equivalent privilege",
            )

    return constraints
