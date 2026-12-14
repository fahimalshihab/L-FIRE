"""Shared test helpers."""
from __future__ import annotations

from lfire.models import (
    Case,
    EventHypothesis,
    EventType,
    IntegrityAnchor,
    Observation,
    Provenance,
    SourceType,
    TimeInterval,
)


def obs(
    oid: str,
    source_type: SourceType = SourceType.AUTH_LOG,
    lower: int | None = 1_000,
    upper: int | None = 2_000,
    anchor: IntegrityAnchor = IntegrityAnchor.LOCAL_UNANCHORED,
    hint: str = "authentication",
    user: str = "alice",
) -> Observation:
    return Observation(
        observation_id=oid,
        source_type=source_type,
        provenance=Provenance(evidence_source="test", artifact_path=f"/var/log/{oid}"),
        raw=f"raw-{oid}",
        normalized={"hint_event_type": hint},
        timestamp=TimeInterval(lower_ns=lower, upper_ns=upper),
        integrity_anchor=anchor,
        user=user,
    )


def event(eid: str, supporting: list[str], etype: EventType = EventType.AUTHENTICATION) -> EventHypothesis:
    return EventHypothesis(event_id=eid, event_type=etype, supporting_observations=supporting)


def case(observations, events, profile="A2", constraints=None) -> Case:
    from lfire.models import CapabilityProfile

    return Case(
        case_id="t",
        profile=CapabilityProfile(profile),
        observations=observations,
        events=events,
        constraints=constraints or [],
    )
