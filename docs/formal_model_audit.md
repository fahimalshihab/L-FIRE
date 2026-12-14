# Formal model audit (original Section 4, Equations 1–6)

## Executive finding

The original model is directionally sound—trusted entailment against mandatory
evidence with optional testimony guarded by authenticity Booleans—but it does
not define event support.  As a result, a parser-generated candidate can be
`POSSIBLE` with no authentic support.  That defect propagates to existence
metrics, ordering propositions, ablations, and the meaning of
`CONTRADICTED`.

## Equation-by-equation findings

### Equation (1): mandatory support

Original:

```text
E_e ∧ l_o <= T_e < u_o
```

Finding: correct as a support constraint for an asserted authentic mandatory
record.  It both asserts existence and constrains time.  If two mandatory
records support one event with disjoint intervals, the trusted base is
inconsistent; that must be reported as an inconsistent trusted base, not as a
choice between records.

### Equation (2): optional support

Original:

```text
A_o -> (E_e ∧ l_o <= T_e < u_o)
```

Critical defect: when `A_o=false`, the implication imposes nothing on `E_e`.
Therefore the admissible model `M_pi ∧ E_e` is satisfiable for an event even
if every supporting record is unauthenticated, and even if the event has no
supporting records at all.  “Candidate generated” was conflated with
“existence supported”.

Required correction: add a support requirement

```text
E_e -> Support(e)
```

where `Support(e)` is direct authentic support or grounded derived support.
Semantics v2 implements this with a controllable `SUPPORT_ENABLED` assumption
so trusted affirmative exclusion can be distinguished from lack of support.

### Event requirements and causal constraints (Equation 3)

Original causal form `E_l -> E_r` and `E_l ∧ E_r -> T_r < T_l` is the right
shape for “dependent implies prerequisite”.  Defects in the original
presentation:

- It did not define whether a prerequisite with no direct observation can be
  supported by the dependent event.
- It did not prevent cyclic derived support from grounding itself.
- Ordering propositions could be read as unconditional facts even when an
  endpoint was merely possible.

Semantics v2: derived support for a prerequisite requires a grounded path to a
directly supported dependent.  Cycles without a direct anchor do not ground
existence.

### Classification equations (4)–(6)

Original:

```text
ENTAILED     iff M_pi ∧ ¬φ unsat
CONTRADICTED iff M_pi ∧ φ unsat
POSSIBLE     iff M_pi ∧ φ sat with optional evidence free
```

Findings:

1. Without a support requirement, `M_pi ∧ E_e` sat did not imply support.
2. `CONTRADICTED` by trusted unsatisfiability conflated two different
   reasons: (a) trusted evidence affirmatively excludes `E_e`; (b) `E_e` has
   no trusted support because all support is optional or absent.  Only (a) is
   contradiction.  (b) is `POSSIBLE` if optional support is admissible, or
   `UNSUPPORTED` if no admissible support exists.
3. Ordering propositions need an explicit co-existence case.  If trusted
   evidence cannot establish both endpoints, the conditional ordering must
   not be reported as trusted-entailed merely because the implication is
   vacuously true.

## Authenticity granularity

Original: one independent Boolean per observation.

Defect: records from one manipulated journal/auth file can be accepted or
rejected independently, creating combinations no single manipulation of that
file explains.

Correction: one Boolean per authenticity group.  The default group is
`evidence_source|artifact_path`; manifests may set
`Provenance.authenticity_group` explicitly.  Independent artifacts remain
independent; records in one file share one manipulation hypothesis.

Trade-off: if an attacker surgically edits one line of a large file while
leaving other lines intact, group authenticity still says the source may be
manipulable, but optional support from that source is treated as one
hypothesis.  This is conservative and matches the investigation question:
“can this source be trusted to force a fact?”

## Trusted model

Original policy: set every optional `A_o=false`.

Assessment: correct for trusted entailment, provided it is described as
excluding optional testimony from proof, not as asserting optional records are
false.  The admissible model leaves `A_o` free for `POSSIBLE`.  Semantics v2
adds a relaxed trusted model used only diagnostically: support requirement
disabled, optional authenticity still false.  It distinguishes affirmative
exclusion from lack of support.  The relaxed model is never used to assert a
timeline.

Monotonicity note: with the support requirement enabled, trusted entailments
are stable under adding purely optional testimony (authenticity forced false
in the trusted model) as long as the trusted base remains consistent.  Adding
mandatory evidence can add entailments, but can also make the base
inconsistent, in which case all propositions become `UNRESOLVED` by policy.

## Contradiction cores

Original reporting maps tracked assertion names back to observations/rules.
That traceability is useful, but Z3 returns a sufficient unsat core; minimality
was not established by deletion testing.  Semantics v2 therefore sets
`core_is_minimal=False` and the manuscript must say “sufficient core”, not
“minimal explanation”.  Optional-conflict cores now also report authenticity
groups.

## Ordering semantics gaps in the original

The original handled the main cases but did not name the no-support case.
Semantics v2 ordering matrix:

| Trusted co-existence | Relaxed trusted excludes co-existence | Admissible co-existence | Classification |
|---:|---:|---:|---|
| sat | — | sat | entailment/opposite/possible by trusted time constraints |
| unsat | yes | — | `CONTRADICTED` |
| unsat | no | sat | `POSSIBLE` |
| unsat | no | unsat | `UNSUPPORTED` |

Unknown timestamps do not fabricate order: mandatory support can entail
existence while ordering remains `POSSIBLE`.

## Required changes carried into Semantics v2

1. `Support(e)` for every event.
2. Grounded derived support via documented dependencies only.
3. Source-scoped authenticity variables.
4. `UNSUPPORTED` distinct from `CONTRADICTED` and `UNRESOLVED`.
5. Relaxed trusted check to identify affirmative exclusion.
6. Core minimality explicitly false unless separately proven.
7. Ordering co-existence evaluated before conditional entailment.
