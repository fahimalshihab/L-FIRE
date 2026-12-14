# L-FIRE formal semantics v2

## 1. Objects

- Observation `o`: recovered record with provenance, normalized fields,
  half-open UTC-nanosecond interval `[l_o,u_o)` (either bound may be absent),
  integrity anchor `α(o)`, and authenticity group `g(o)`.
- Candidate event `e`: parser/correlation hypothesis with existence Boolean
  `E_e`, integer time `T_e ∈ [0,2^63-1]`, direct supporting observations
  `S(e)`, optional requirements, and attributes.  A candidate is not yet a
  supported historical claim.
- Constraint: temporal, simultaneous, exclusion, or documented causal
  relation between candidates.

Capability assessment maps each observation to `mandatory` or `optional`
under profile `π`.  Strong anchors are mandatory under every profile.
Authenticity variables are shared by group:

```text
A_g  for each authenticity group g
```

Default grouping is `(evidence_source, artifact_path)` unless
`Provenance.authenticity_group` is set.

## 2. Support

Direct support terms for event `e`:

```text
mandatory o ∈ S(e):  term = True
optional  o ∈ S(e):  term = A_{g(o)}
Direct(e) = OR of direct terms   (False if S(e) is empty)
```

Derived support uses only documented dependencies.  For a causal constraint
`d -> p` (`d` dependent, `p` prerequisite, `documented_dependency=true`) or a
requirement `d requires p`, existence of a grounded dependent supports the
prerequisite.  “Grounded” means reachable through documented dependencies to
an event with direct terms, without repeating a node:

```text
Derived(e) = OR { E_d : d is reachable from e by following dependent edges
                      and Direct(d) is nonempty }
Support(e) = Direct(e) ∨ Derived(e)
```

Support requirement (controlled by `SUPPORT_ENABLED`):

```text
SUPPORT_ENABLED -> (E_e -> Support(e))
```

Observation clauses:

```text
mandatory o:  E_e ∧ l_o <= T_e < u_o
optional o:   A_{g(o)} -> (E_e ∧ l_o <= T_e < u_o)
```

Thus an authentic record implies the event and its interval, while existence
without any authentic/generated support path is forbidden in the normal
models.

## 3. Models

Let `M` be all observation clauses, requirements, documented constraints,
declared intervals, and exclusions.

- **Trusted model `T`**: `M ∧ SUPPORT_ENABLED ∧ ∀ optional groups ¬A_g`.
  Optional testimony cannot force a fact.  Inconsistent `T` is an
  inconsistent trusted base.
- **Admissible model `F`**: `M ∧ SUPPORT_ENABLED`, authenticity free.
  Optional testimony may support possible conclusions.
- **Relaxed trusted model `R`**: `M ∧ ¬SUPPORT_ENABLED ∧ ∀ optional groups ¬A_g`.
  Diagnostic only: distinguishes affirmative trusted exclusion from lack of
  support.  `R` never asserts a timeline.

## 4. Classification

If `T` is inconsistent, every proposition is `UNRESOLVED`
(`base-unsat`) and the sufficient unsat core is reported.

For existence `E_e`:

| Condition | Class |
|---|---|
| `T ∧ ¬E_e` unsat | `ENTAILED` |
| `R ∧ E_e` unsat | `CONTRADICTED` (trusted evidence affirmatively excludes) |
| `F ∧ E_e` sat | `POSSIBLE` |
| otherwise | `UNSUPPORTED` |

For ordering `φ = (E_l ∧ E_r) -> T_l < T_r` (or `<=`), co-existence is checked
first:

| Condition | Class |
|---|---|
| `T ∧ E_l∧E_r` unsat and `R ∧ E_l∧E_r` unsat | `CONTRADICTED` |
| `T ∧ E_l∧E_r` unsat and `F ∧ E_l∧E_r` sat | `POSSIBLE` |
| `T ∧ E_l∧E_r` unsat and `F ∧ E_l∧E_r` unsat | `UNSUPPORTED` |
| trusted co-existence sat and trusted forces relation | `ENTAILED` |
| trusted co-existence sat and trusted forces opposite | `CONTRADICTED` |
| trusted co-existence sat, both directions admissible | `POSSIBLE` |
| trusted co-existence sat, only this direction admissible | `POSSIBLE` |

Solver `unknown`/timeout yields `UNRESOLVED`.  Causal propositions require a
documented dependency; undocumented proximity yields `UNRESOLVED`, never a
causal assertion.

## 5. Case matrix

| Endpoint/support situation | Existence | Ordering |
|---|---|---|
| Both mandatory, separated intervals | both `ENTAILED` | direction `ENTAILED`, reverse `CONTRADICTED` |
| Both mandatory, overlapping intervals | both `ENTAILED` | `POSSIBLE` both ways |
| Both mandatory, unknown timestamps | both `ENTAILED` | `POSSIBLE` |
| One/both optional, admissible intervals | optional endpoints `POSSIBLE` | `POSSIBLE` if co-existence admissible |
| No direct/derived support | `UNSUPPORTED` | `UNSUPPORTED` if endpoint unsupported |
| Trusted exclusion | `CONTRADICTED` (unless base inconsistent) | depends on relaxed co-existence |
| Mandatory conflicting intervals | base inconsistent → all `UNRESOLVED` | all `UNRESOLVED` |
| Equal point/width-1 intervals | existence by support | non-strict may entail; strict follows integer arithmetic |

## 6. Contradictions and cores

- Inconsistent trusted base: report one sufficient Z3 core mapped to
  observation/constraint/event IDs.  `core_is_minimal=False` unless a future
  deletion-minimisation procedure proves minimality.
- Optional conflict: force every authenticity group true.  If unsat, report
  that manipulable sources cannot all be authentic simultaneously, with the
  relevant groups/observations.  This is an anomaly/manipulation indicator,
  not a trusted contradiction.

## 7. Non-claims

- Absence of a record is never evidence of absence.
- `POSSIBLE` is not a finding that the event occurred.
- `UNSUPPORTED` is not a finding that the event did not occur.
- A sufficient unsat core is not claimed minimal.
- Trusted entailment is conditional on the declared capability/anchor
  assumptions.
