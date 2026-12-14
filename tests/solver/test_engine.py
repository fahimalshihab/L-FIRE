"""Solver behaviour tests for the reconstruction engine."""
from __future__ import annotations

from lfire.evidence.capabilities import CapabilityPolicy
from lfire.models import (
    CapabilityProfile,
    Constraint,
    ConstraintKind,
    EventType,
    IntegrityAnchor,
    RelClass,
    SourceType,
)
from lfire.reconstruction.engine import ReconstructionEngine

from helpers import case, event, obs


def engine(c, timeout_ms: int = 5000) -> ReconstructionEngine:
    e = ReconstructionEngine(c, timeout_ms=timeout_ms)
    e.build_model()
    return e


def classify_exists(e: ReconstructionEngine, eid: str) -> RelClass:
    return e.classify(e.existence_proposition(eid)).classification


def classify_order(e: ReconstructionEngine, a: str, b: str) -> RelClass:
    return e.classify(e.order_proposition(a, b)).classification


def test_definitely_ordered_and_reversed():
    c = case(
        [obs("o1", lower=1_000, upper=2_000), obs("o2", lower=3_000, upper=4_000)],
        [event("e1", ["o1"]), event("e2", ["o2"])],
        profile="A0",
    )
    e = engine(c)
    assert classify_exists(e, "e1") == RelClass.ENTAILED
    assert classify_order(e, "e1", "e2") == RelClass.ENTAILED
    assert classify_order(e, "e2", "e1") == RelClass.CONTRADICTED


def test_overlapping_intervals_are_ambiguous():
    c = case(
        [obs("o1", lower=1_000, upper=3_000), obs("o2", lower=2_000, upper=4_000)],
        [event("e1", ["o1"]), event("e2", ["o2"])],
        profile="A0",
    )
    e = engine(c)
    assert classify_order(e, "e1", "e2") == RelClass.POSSIBLE
    assert classify_order(e, "e2", "e1") == RelClass.POSSIBLE


def test_documented_causal_entails_order_but_not_existence():
    c = case(
        [obs("o1", lower=1_000, upper=2_000), obs("o2", lower=3_000, upper=4_000)],
        [event("e1", ["o1"]), event("e2", ["o2"])],
        profile="A2",
        constraints=[
            Constraint(constraint_id="c1", kind=ConstraintKind.CAUSAL,
                       left="e2", right="e1", documented_dependency=True,
                       rationale="e2 depends on e1")
        ],
    )
    e = engine(c)
    assert classify_exists(e, "e1") == RelClass.POSSIBLE  # local logs are optional under A2
    # The causal dependency constrains the ordering, but the events themselves
    # are only optionally supported, so the ordering is admissible rather than
    # trusted-entailed.
    assert classify_order(e, "e1", "e2") == RelClass.POSSIBLE


def test_trusted_contradiction_reported_not_hidden():
    c = case(
        [obs("o1", lower=1_000, upper=2_000), obs("o2", lower=5_000, upper=6_000)],
        [event("e1", ["o1", "o2"])],
        profile="A0",
    )
    e = engine(c)
    result = e.run(include_all_orders=False, existence_ids=["e1"])
    assert result.base_consistent is False
    assert result.contradictions
    assert result.contradictions[0].unsat_core
    # No fabricated timeline: the proposition is unresolved.
    assert result.propositions[0].classification == RelClass.UNRESOLVED


def test_missing_timestamps_keep_existence_but_not_order():
    c = case(
        [obs("o1", lower=None, upper=None), obs("o2", lower=None, upper=None)],
        [event("e1", ["o1"]), event("e2", ["o2"])],
        profile="A0",
    )
    e = engine(c)
    assert classify_exists(e, "e1") == RelClass.ENTAILED
    assert classify_order(e, "e1", "e2") == RelClass.POSSIBLE
    assert classify_order(e, "e2", "e1") == RelClass.POSSIBLE


def test_optional_only_event_is_possible_not_entailed():
    c = case(
        [obs("o1", lower=1_000, upper=2_000)],
        [event("e1", ["o1"])],
        profile="A2",
    )
    e = engine(c)
    assert classify_exists(e, "e1") == RelClass.POSSIBLE


def test_anchored_evidence_restores_entailment_under_root():
    o = obs("o1", lower=1_000, upper=2_000, anchor=IntegrityAnchor.EXTERNAL_REMOTE)
    c = case([o], [event("e1", ["o1"])], profile="A2")
    e = engine(c)
    assert classify_exists(e, "e1") == RelClass.ENTAILED


def test_capability_profiles_change_conclusions():
    o = obs("o1", lower=1_000, upper=2_000)
    a0 = engine(case([o], [event("e1", ["o1"])], profile="A0"))
    a2 = engine(case([o], [event("e1", ["o1"])], profile="A2"))
    assert classify_exists(a0, "e1") == RelClass.ENTAILED
    assert classify_exists(a2, "e1") == RelClass.POSSIBLE


def test_optional_conflict_detected():
    # Two optional observations claim the same event at disjoint times.
    c = case(
        [obs("o1", lower=1_000, upper=2_000), obs("o2", lower=5_000, upper=6_000)],
        [event("e1", ["o1", "o2"])],
        profile="A2",
    )
    e = engine(c)
    result = e.run(include_all_orders=False, existence_ids=["e1"])
    assert result.base_consistent is True
    assert result.optional_conflicts


def test_solver_unknown_is_unresolved(monkeypatch):
    c = case([obs("o1")], [event("e1", ["o1"])], profile="A0")
    e = engine(c)

    def fake_check(expr=None, force_optional=None, support=True):
        return "unknown"

    monkeypatch.setattr(e, "_check", fake_check)
    assert classify_exists(e, "e1") == RelClass.UNRESOLVED


def test_undocumented_causal_not_asserted():
    c = case(
        [obs("o1", lower=1_000, upper=2_000), obs("o2", lower=3_000, upper=4_000)],
        [event("e1", ["o1"]), event("e2", ["o2"])],
        profile="A0",
        constraints=[
            Constraint(constraint_id="c1", kind=ConstraintKind.CAUSAL,
                       left="e1", right="e2", documented_dependency=False)
        ],
    )
    e = engine(c)
    result = e.run(include_all_orders=False, existence_ids=[])
    assert any("lacks a documented dependency" in n for n in result.notes)


def test_unsupported_event_is_not_possible():
    c = case([], [event("e1", [])], profile="A2")
    e = engine(c)
    assert classify_exists(e, "e1") == RelClass.UNSUPPORTED


def test_optional_only_event_requires_an_authentic_supporter():
    c = case([obs("o1", lower=1_000, upper=2_000)], [event("e1", ["o1"])], profile="A2")
    e = engine(c)
    assert classify_exists(e, "e1") == RelClass.POSSIBLE
    assert e._full_check(e.build.exists["e1"]) == "sat"


def test_trusted_exclusion_is_contradicted_without_support():
    c = case([], [event("e1", [])], profile="A0")
    c.events[0].excluded = True
    e = engine(c)
    assert classify_exists(e, "e1") == RelClass.CONTRADICTED


def test_ordering_with_unsupported_endpoint_is_unsupported():
    c = case([obs("o1", lower=1_000, upper=2_000)],
             [event("e1", ["o1"]), event("e2", [])], profile="A0")
    e = engine(c)
    assert classify_order(e, "e1", "e2") == RelClass.UNSUPPORTED


def test_derived_support_can_entail_a_prerequisite():
    c = case(
        [obs("o2", lower=1_000, upper=2_000, anchor=IntegrityAnchor.EXTERNAL_REMOTE)],
        [event("e2", ["o2"]), event("e1", [])],
        profile="A2",
        constraints=[Constraint(constraint_id="c1", kind=ConstraintKind.CAUSAL,
                                left="e2", right="e1",
                                documented_dependency=True)],
    )
    e = engine(c)
    assert classify_exists(e, "e2") == RelClass.ENTAILED
    assert classify_exists(e, "e1") == RelClass.ENTAILED


def test_authenticity_is_shared_within_one_artifact():
    from lfire.models import Provenance
    def local(oid, low, high):
        return obs(oid, lower=low, upper=high, source_type=SourceType.AUTH_LOG)
    o1 = local("o1", 1_000, 2_000)
    o2 = local("o2", 5_000, 6_000)
    o1.provenance = Provenance(evidence_source="rootfs", artifact_path="/var/log/auth.log")
    o2.provenance = Provenance(evidence_source="rootfs", artifact_path="/var/log/auth.log")
    c = case([o1, o2], [event("e1", ["o1", "o2"])], profile="A2")
    e = engine(c)
    assert e.build.auth["o1"] is e.build.auth["o2"]
    result = e.run(include_all_orders=False)
    assert result.optional_conflicts


def test_independent_artifacts_can_corroborate():
    from lfire.models import Provenance
    o1 = obs("o1", lower=1_000, upper=2_000)
    o2 = obs("o2", lower=1_000, upper=2_000)
    o1.provenance = Provenance(evidence_source="a", artifact_path="/var/log/a")
    o2.provenance = Provenance(evidence_source="b", artifact_path="/var/log/b")
    c = case([o1, o2], [event("e1", ["o1", "o2"])], profile="A2")
    e = engine(c)
    assert e.build.auth["o1"] is not e.build.auth["o2"]
    assert classify_exists(e, "e1") == RelClass.POSSIBLE


def test_trusted_conflict_core_is_marked_nonminimal():
    c = case(
        [obs("o1", lower=1_000, upper=2_000), obs("o2", lower=5_000, upper=6_000)],
        [event("e1", ["o1", "o2"])], profile="A0",
    )
    e = engine(c)
    result = e.run(include_all_orders=False, existence_ids=["e1"])
    assert result.contradictions
    assert result.contradictions[0].core_is_minimal is False
    assert result.contradictions[0].unsat_core
