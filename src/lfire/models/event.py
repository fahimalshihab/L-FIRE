"""Event hypotheses, constraints, cases, and conclusions."""
from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, Field

from .enums import (
    CapabilityProfile,
    ConstraintKind,
    EventType,
    RelClass,
)
from .observation import Observation, TimeInterval


class EventHypothesis(BaseModel):
    """A possible underlying system event.

    ``grounded`` events are asserted by at least one observation.  The
    reconstruction layer decides whether the event *existed* and when; a
    grounded event whose only support is OPTIONAL evidence is not automatically
    believed.
    """

    event_id: str
    case_id: str = "case"
    event_type: EventType = EventType.GENERIC
    label: str = ""
    time: TimeInterval = Field(default_factory=TimeInterval)
    supporting_observations: list[str] = Field(default_factory=list)
    requires: list[str] = Field(
        default_factory=list,
        description="Event ids that are formally required if this event exists.",
    )
    excluded: bool = Field(
        default=False,
        description="If true, the event hypothesis is asserted not to have occurred.",
    )
    attributes: dict[str, Any] = Field(default_factory=dict)

    model_config = {"extra": "allow"}


class Constraint(BaseModel):
    """A documented temporal or causal relationship between event hypotheses."""

    constraint_id: str
    kind: ConstraintKind
    left: str
    right: str
    rationale: str = Field(default="", description="Technical justification; required for CAUSAL")
    documented_dependency: bool = Field(default=False)
    strict: bool = True
    source_observations: list[str] = Field(default_factory=list)

    model_config = {"extra": "allow"}


class Case(BaseModel):
    """A complete offline case presented to the reconstruction engine."""

    case_id: str
    description: str = ""
    profile: CapabilityProfile = CapabilityProfile.A2_ROOT
    observations: list[Observation] = Field(default_factory=list)
    events: list[EventHypothesis] = Field(default_factory=list)
    constraints: list[Constraint] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    model_config = {"extra": "allow"}

    def observation_index(self) -> dict[str, Observation]:
        return {o.observation_id: o for o in self.observations}

    def event_index(self) -> dict[str, EventHypothesis]:
        return {e.event_id: e for e in self.events}


class EvidenceAssessment(BaseModel):
    """Capability-aware assessment of one observation."""

    observation_id: str
    source_type: str
    integrity_anchor: str
    trust_class: str
    reason: str


class PropositionResult(BaseModel):
    """Classification of one proposition under a capability profile."""

    proposition: str
    kind: str
    subject: list[str] = Field(default_factory=list)
    classification: RelClass
    detail: str = ""
    supporting: list[str] = Field(default_factory=list)
    conflicting: list[str] = Field(default_factory=list)
    solver_result: str = ""


class Contradiction(BaseModel):
    """A reported inconsistency among trusted (mandatory) constraints."""

    contradiction_id: str
    description: str
    constraint_ids: list[str] = Field(default_factory=list)
    observation_ids: list[str] = Field(default_factory=list)
    event_ids: list[str] = Field(default_factory=list)
    unsat_core: list[str] = Field(default_factory=list)
    authenticity_groups: list[str] = Field(default_factory=list)
    core_is_minimal: bool = Field(
        default=False,
        description="False unless minimality was explicitly checked; Z3 cores are sufficient",
    )


class ReconstructionResult(BaseModel):
    """Complete output of a reconstruction run."""

    case_id: str
    profile: CapabilityProfile
    base_consistent: bool
    assessments: list[EvidenceAssessment] = Field(default_factory=list)
    propositions: list[PropositionResult] = Field(default_factory=list)
    contradictions: list[Contradiction] = Field(default_factory=list)
    optional_conflicts: list[Contradiction] = Field(default_factory=list)
    statistics: dict[str, Any] = Field(default_factory=dict)
    solver_statistics: dict[str, Any] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)
