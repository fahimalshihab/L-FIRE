"""Exhaustive small-model properties for Semantics v2.

These tests enumerate the small support cases that the original semantics
conflated.  The expected class follows directly from the definitions in
docs/formal_semantics_v2.md:

* trusted entailment -> ENTAILED
* trusted affirmative exclusion (support requirement relaxed) -> CONTRADICTED
* some admissible authentic support -> POSSIBLE
* no admissible support -> UNSUPPORTED
* inconsistent trusted base -> UNRESOLVED for every proposition
"""
from __future__ import annotations

import pytest

from lfire.models import (
    CapabilityProfile,
    Constraint,
    ConstraintKind,
    EventHypothesis,
    EventType,
    IntegrityAnchor,
    Observation,
    Provenance,
    RelClass,
    SourceType,
    TimeInterval,
)
from lfire.reconstruction.engine import ReconstructionEngine

from tests.helpers import case, event


def engine(c):
    e = ReconstructionEngine(c, timeout_ms=5000)
    e.build_model()
    return e


def exists(e, eid):
    return e.classify(e.existence_proposition(eid)).classification


def order(e, a, b, strict=True):
    return e.classify(e.order_proposition(a, b, strict=strict)).classification


def o(oid, lower, upper, *, group="g", path="/var/log/auth.log", anchor=IntegrityAnchor.LOCAL_UNANCHORED):
    return Observation(
        observation_id=oid,
        source_type=SourceType.AUTH_LOG,
        provenance=Provenance(
            evidence_source="rootfs",
            artifact_path=path,
            authenticity_group=group,
            source_hash=f"hash-{oid}",
        ),
        raw=f"record {oid}",
        normalized={"hint_event_type": "authentication", "user": "alice"},
        timestamp=TimeInterval(lower_ns=lower, upper_ns=upper),
        integrity_anchor=anchor,
        user="alice",
    )


@pytest.mark.parametrize(
    "profile,anchor,support,expected",
    [
        ("A2", IntegrityAnchor.LOCAL_UNANCHORED, ["o1"], RelClass.POSSIBLE),
        ("A0", IntegrityAnchor.LOCAL_UNANCHORED, ["o1"], RelClass.ENTAILED),
        ("A2", IntegrityAnchor.EXTERNAL_REMOTE, ["o1"], RelClass.ENTAILED),
        ("A2", IntegrityAnchor.LOCAL_UNANCHORED, [], RelClass.UNSUPPORTED),
        ("A0", IntegrityAnchor.LOCAL_UNANCHORED, [], RelClass.UNSUPPORTED),
    ],
)
def test_existence_support_matrix(profile, anchor, support, expected):
    obs_list = [o("o1", 1000, 2000, anchor=anchor)] if support else []
    e = engine(case(obs_list, [event("e1", support)], profile=profile))
    assert exists(e, "e1") == expected


def test_candidate_without_support_never_becomes_possible():
    e = engine(case([], [event("e1", [])], profile="A2"))
    assert exists(e, "e1") == RelClass.UNSUPPORTED
    # The trusted model is consistent; this is absence, not contradiction.
    assert e.run(include_all_orders=False).base_consistent is True


def test_same_artifact_disjoint_optional_records_leave_event_unsupported():
    # One manipulated file cannot be authentic in two incompatible ways.
    c = case([
        o("o1", 1000, 2000, group="same-file"),
        o("o2", 5000, 6000, group="same-file"),
    ], [event("e1", ["o1", "o2"])], profile="A2")
    e = engine(c)
    assert exists(e, "e1") == RelClass.UNSUPPORTED
    result = e.run(include_all_orders=False)
    assert result.base_consistent is True
    assert result.optional_conflicts
    assert result.optional_conflicts[0].authenticity_groups == ["same-file"]


def test_independent_optional_records_remain_possible_but_conflicting():
    c = case([
        o("o1", 1000, 2000, group="a", path="/var/log/a"),
        o("o2", 5000, 6000, group="b", path="/var/log/b"),
    ], [event("e1", ["o1", "o2"])], profile="A2")
    e = engine(c)
    assert exists(e, "e1") == RelClass.POSSIBLE
    result = e.run(include_all_orders=False)
    assert result.base_consistent is True
    assert result.optional_conflicts


def test_mandatory_disjoint_records_make_base_inconsistent():
    c = case([
        o("o1", 1000, 2000, group="a", path="/var/log/a"),
        o("o2", 5000, 6000, group="b", path="/var/log/b"),
    ], [event("e1", ["o1", "o2"])], profile="A0")
    e = engine(c)
    result = e.run(include_all_orders=False)
    assert result.base_consistent is False
    assert result.propositions[0].classification == RelClass.UNRESOLVED
    assert result.contradictions[0].core_is_minimal is False


def test_exclusion_is_contradiction_not_unsupported():
    ev = event("e1", ["o1"])
    ev.excluded = True
    c = case([o("o1", 1000, 2000)], [ev], profile="A2")
    e = engine(c)
    # Optional support can be rejected, so the base remains consistent and the
    # relaxed model still excludes existence.
    assert exists(e, "e1") == RelClass.CONTRADICTED


def test_unknown_timestamp_keeps_existence_but_not_order():
    c = case([
        o("o1", None, None, group="a", path="/var/log/a"),
        o("o2", None, None, group="b", path="/var/log/b"),
    ], [event("e1", ["o1"]), event("e2", ["o2"])], profile="A0")
    e = engine(c)
    assert exists(e, "e1") == RelClass.ENTAILED
    assert order(e, "e1", "e2") == RelClass.POSSIBLE
    assert order(e, "e2", "e1") == RelClass.POSSIBLE


def test_ordering_endpoint_support_matrix():
    # Both mandatory and separated: entailed / contradicted.
    e = engine(case([
        o("o1", 1000, 2000, group="a", path="/var/log/a"),
        o("o2", 3000, 4000, group="b", path="/var/log/b"),
    ], [event("e1", ["o1"]), event("e2", ["o2"])], profile="A0"))
    assert order(e, "e1", "e2") == RelClass.ENTAILED
    assert order(e, "e2", "e1") == RelClass.CONTRADICTED

    # One optional endpoint: co-existence is admissible, not trusted.
    e = engine(case([
        o("o1", 1000, 2000, group="a", path="/var/log/a"),
        o("o2", 3000, 4000, group="b", path="/var/log/b"),
    ], [event("e1", ["o1"]), event("e2", ["o2"])], profile="A2"))
    assert order(e, "e1", "e2") == RelClass.POSSIBLE

    # One unsupported endpoint: no admissible co-existence.
    e = engine(case([
        o("o1", 1000, 2000, group="a", path="/var/log/a"),
    ], [event("e1", ["o1"]), event("e2", [])], profile="A0"))
    assert order(e, "e1", "e2") == RelClass.UNSUPPORTED


def test_trusted_exclusion_constraint_contradicts_coexistence():
    cons = [Constraint(constraint_id="x1", kind=ConstraintKind.EXCLUSION,
                       left="e1", right="e2")]
    # Optional supports keep the trusted base consistent (both may be forged),
    # while the documented exclusion still excludes co-existence.
    e = engine(case([
        o("o1", 1000, 2000, group="a", path="/var/log/a"),
        o("o2", 3000, 4000, group="b", path="/var/log/b"),
    ], [event("e1", ["o1"]), event("e2", ["o2"])], profile="A2", constraints=cons))
    assert order(e, "e1", "e2") == RelClass.CONTRADICTED


def test_mandatory_support_plus_exclusion_is_base_inconsistent():
    cons = [Constraint(constraint_id="x1", kind=ConstraintKind.EXCLUSION,
                       left="e1", right="e2")]
    e = engine(case([
        o("o1", 1000, 2000, group="a", path="/var/log/a"),
        o("o2", 3000, 4000, group="b", path="/var/log/b"),
    ], [event("e1", ["o1"]), event("e2", ["o2"])], profile="A0", constraints=cons))
    result = e.run(include_all_orders=False, existence_ids=[])
    assert result.base_consistent is False
    assert order(e, "e1", "e2") == RelClass.UNRESOLVED


def test_derived_support_cycle_without_grounding_is_unsupported():
    cons = [
        Constraint(constraint_id="c1", kind=ConstraintKind.CAUSAL,
                   left="e1", right="e2", documented_dependency=True, strict=False),
        Constraint(constraint_id="c2", kind=ConstraintKind.CAUSAL,
                   left="e2", right="e1", documented_dependency=True, strict=False),
    ]
    e = engine(case([], [event("e1", []), event("e2", [])], profile="A2", constraints=cons))
    assert exists(e, "e1") == RelClass.UNSUPPORTED
    assert exists(e, "e2") == RelClass.UNSUPPORTED


def test_requires_grounded_dependent_supports_prerequisite():
    dep = event("e2", ["o2"])
    pre = event("e1", [])
    dep.requires = ["e1"]
    c = case(
        [o("o2", 1000, 2000, anchor=IntegrityAnchor.EXTERNAL_REMOTE)],
        [dep, pre], profile="A2")
    e = engine(c)
    assert exists(e, "e2") == RelClass.ENTAILED
    assert exists(e, "e1") == RelClass.ENTAILED


def test_point_interval_and_non_strict_order():
    e = engine(case([
        o("o1", 1000, 1001, group="a", path="/var/log/a"),
        o("o2", 1000, 2000, group="b", path="/var/log/b"),
    ], [event("e1", ["o1"]), event("e2", ["o2"])], profile="A0"))
    assert order(e, "e1", "e2", strict=False) == RelClass.ENTAILED
    assert order(e, "e1", "e2", strict=True) == RelClass.POSSIBLE
