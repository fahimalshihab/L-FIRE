> **Superseded by Semantics v2.**  See `docs/formal_model_audit.md` and
> `docs/formal_semantics_v2.md`.  The equations below are retained only as the
> audited original model; the engine now implements grounded support,
> source-scoped authenticity, and `UNSUPPORTED`.

# Formal reconstruction model

## Time

Time is integer UTC nanoseconds. An event time is a variable

```
T_e in [0, 2^63 - 1].
```

An observation time is a half-open interval `[l, u)`. A second-resolution log record at
second `t` yields `[t, t + 1s)`. An event supported by an observation with interval
`[l, u)` is constrained by `l <= T_e < u`. Missing timestamps are left unconstrained;
they are never replaced by a fabricated value.

## Evidence

An observation `o` carries a provenance record, normalized fields, a clock domain, and an
integrity anchor `alpha(o)`. Under capability profile `pi`, the assessment is:

```
strong(alpha) in {crypto_sealed, external_remote, immutable_media}
mandatory(o, pi)  <=>  strong(alpha(o))
optional(o, pi)   <=>  not strong(alpha(o))
```

Mandatory observations are trusted under every profile. Optional observations receive a
fresh authenticity Boolean `A_o`; setting `A_o = false` means the record may have been
altered, forged, or planted. Optionality is not a claim that the record is false.

## Events and support

An event hypothesis `e` has an existence Boolean `E_e`, a time variable `T_e`, and a set of
supporting observations `S(e)`. For each `o in S(e)`:

```
mandatory:  E_e  /\  l_o <= T_e < u_o
optional:   A_o -> (E_e /\ l_o <= T_e < u_o)
```

Event dependencies (`e requires r`) add `E_e -> E_r`.

## Constraints

For events `l` and `r`:

| Kind | Semantics when both exist |
|---|---|
| `TEMPORAL_ORDER(strict)` | `E_l /\ E_r -> T_l < T_r` (or `<=`) |
| `SIMULTANEOUS` | `E_l /\ E_r -> T_l = T_r` |
| `EXCLUSION` | `not (E_l /\ E_r)` |
| `CAUSAL` (documented) | `E_l -> E_r` and `E_l /\ E_r -> T_r < T_l` |

For `CAUSAL`, `l` is the dependent event and `r` is the documented prerequisite. A causal
constraint is asserted only when `documented_dependency` is true; otherwise it is recorded
but not asserted. Undocumented proximity never becomes causation.

## Trusted model

The trusted model `M_pi` consists of:

- all mandatory support clauses;
- all event dependencies and constraints, with the understanding that optional support is
  disabled by setting every `A_o = false`;
- declared event intervals and exclusions.

If `M_pi` is unsatisfiable, L-FIRE reports the contradiction and its tracked unsat core,
and classifies every proposition as UNRESOLVED with `base-unsat`. It does not select a
subset of evidence to manufacture consistency.

## Classification

For a proposition `phi`:

```
ENTAILED     iff  M_pi /\ not(phi)  is unsat
CONTRADICTED iff  M_pi /\ phi       is unsat
POSSIBLE     iff  M_pi /\ phi       is sat with optional evidence free
UNRESOLVED   otherwise, or on solver unknown/timeout
```

For an ordering `l < r`, `phi` is the conditional relation `E_l /\ E_r -> T_l < T_r`. The
antecedent `E_l /\ E_r` is checked separately:

- if the events cannot co-exist under trusted evidence but can under optional testimony,
  the ordering is POSSIBLE with an explicit note;
- if they can never co-exist, the ordering is CONTRADICTED.

An existence proposition is ENTAILED exactly when `M_pi /\ not(E_e)` is unsat, and
CONTRADICTED exactly when `M_pi /\ E_e` is unsat. This prevents a "most likely" timeline
from being presented as a fact.

## Contradiction cores

Every mandatory observation clause, optional clause, event dependency, causal/temporal
constraint, and exclusion is asserted with a name (`obs_*`, `opt_*`, `req_*`, `con_*`,
`causal_*`, `excl_*`). When the trusted model is unsat, Z3 returns the names in the core;
the report maps them back to observations and constraints. Optionally consistent optional
evidence is also tested separately, so the report can state that the manipulable sources
cannot all be simultaneously authentic even when the trusted base is consistent.

## Complexity

The encoding is quantifier-free linear integer arithmetic plus Booleans. Proposition
checking performs at most two solver queries per proposition (entailment/exclusion) plus
up to two admissible checks for orderings. With `n` events, all-pairs ordering yields
`O(n^2)` propositions; the controlled cases have at most eight events (28 pairs), and the
default per-query timeout is 10 s.
