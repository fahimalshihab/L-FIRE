# Formal properties (Semantics v2)

Each property is checked by `tests/solver/test_engine.py` and/or
`tests/solver/test_formal_properties.py`.

## P1. No support ⇒ not possible

If `Support(e)` is false in every admissible model and trusted constraints do
not exclude `E_e`, then existence is `UNSUPPORTED`, never `POSSIBLE`.

Tests: `test_unsupported_event_is_not_possible`,
`test_candidate_without_support_never_becomes_possible`,
`test_existence_support_matrix` (empty-support rows).

## P2. Mandatory support entails existence (consistent base)

If an event has a mandatory supporting observation and the trusted base is
consistent, `T ∧ ¬E_e` is unsat.

Tests: `test_definitely_ordered_and_reversed`,
`test_anchored_evidence_restores_entailment_under_root`,
`test_existence_support_matrix` (A0/anchored rows).

## P3. Optional support alone never entails existence

If all direct support is optional and there is no grounded mandatory derived
path, existence is at most `POSSIBLE`.

Tests: `test_optional_only_event_is_possible_not_entailed`,
`test_capability_profiles_change_conclusions`,
`test_documented_causal_entails_order_but_not_existence`.

## P4. Affirmative exclusion is contradiction; absence is unsupported

`CONTRADICTED` requires the relaxed trusted model `R` to exclude the
proposition/co-existence.  Lack of support with `R` satisfiable is
`UNSUPPORTED`.

Tests: `test_trusted_exclusion_is_contradicted_without_support`,
`test_trusted_exclusion_constraint_contradicts_coexistence`,
`test_ordering_with_unsupported_endpoint_is_unsupported`.

## P5. Inconsistent trusted base suppresses the timeline

If mandatory evidence plus documented constraints are unsat, every proposition
is `UNRESOLVED` and a sufficient core is reported.  The engine does not select
a consistent subset.

Tests: `test_trusted_contradiction_reported_not_hidden`,
`test_mandatory_disjoint_records_make_base_inconsistent`,
`test_mandatory_support_plus_exclusion_is_base_inconsistent`.

## P6. Shared authenticity within one artifact

Records with the same authenticity group share one Boolean; records from
different groups/artifacts do not.

Tests: `test_authenticity_is_shared_within_one_artifact`,
`test_independent_artifacts_can_corroborate`,
`test_same_artifact_disjoint_optional_records_leave_event_unsupported`.

## P7. Grounded derived support; ungrounded cycles do not self-support

A prerequisite can be entailed by a grounded dependent through a documented
dependency.  A dependency cycle with no directly supported event remains
`UNSUPPORTED` (for non-strict cycle constraints that do not affirmatively
exclude existence).

Tests: `test_derived_support_can_entail_a_prerequisite`,
`test_requires_grounded_dependent_supports_prerequisite`,
`test_derived_support_cycle_without_grounding_is_unsupported`.

## P8. Unknown timestamps preserve existence, not order

Mandatory support with unknown interval entails existence; ordering remains
`POSSIBLE` in both directions.

Test: `test_missing_timestamps_keep_existence_but_not_order`,
`test_unknown_timestamp_keeps_existence_but_not_order`.

## P9. Ordering is conditional on co-existence

Ordering entailment is evaluated only after trusted co-existence is
established.  Unsupported endpoints yield `UNSUPPORTED`; optional endpoints
yield at most `POSSIBLE`; trusted exclusion of co-existence yields
`CONTRADICTED`.

Tests: `test_ordering_endpoint_support_matrix`,
`test_trusted_exclusion_constraint_contradicts_coexistence`.

## P10. Cores are traceable and not claimed minimal

Every reported trusted/optional core maps tracked Z3 names to observation,
constraint, event, or authenticity-group identifiers.  Unless a separate
minimisation proof is run, `core_is_minimal=False`.

Tests: `test_trusted_conflict_core_is_marked_nonminimal`,
`test_same_artifact_disjoint_optional_records_leave_event_unsupported`
(optional-conflict group reporting).

## P11. Trusted monotonicity under purely optional additions

Adding optional observations/events whose authenticity is forced false in `T`
cannot remove a trusted entailment while `T` remains consistent: those clauses
are inactive under `¬A_g`, and derived terms require existence of dependents
that are themselves unsupported in `T`.  Adding mandatory evidence is not
covered by this property because it can strengthen `T` or make it inconsistent.

Checked indirectly by P2/P3 profile tests and the no-provenance ablation after
rerun; no dedicated metamorphic test is claimed yet.

## P12. Timeout/unknown is unresolved, never a finding

Any solver `unknown` in a required check yields `UNRESOLVED` for that
proposition.

Test: `test_solver_unknown_is_unresolved`.
