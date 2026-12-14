# Novelty assessment

## Not claimed as novel

- SMT solving and Z3 [deMoura2008].
- Partial-order and interval-based event reconstruction [Gladyshev2004].
- Provenance collection and secure logging [MuniswamyReddy2006, Bates2015,
  Schneier1999, RFC5848].
- Timeline extraction and high-level event inference [Hargreaves2012, Inglot2014].
- The general idea that attacker capability affects evidence reliability.

## Claimed contribution

1. **Capability-conditioned admissibility as a first-class modelling parameter.** The
   trust class of each observation is derived from its integrity anchor and the declared
   attacker profile, not from a global "trust the logs" assumption. Root-writable sources
   become optional testimony rather than either accepted or discarded wholesale. Strong
   anchors remain mandatory. The rule set is explicit and inspectable.

2. **SMT encoding of optional testimony with conditional conclusions.** Optional support
   is guarded by authenticity variables, and conclusions about existence and ordering are
   quantified over the trusted base. Ordering is conditional on co-existence, so an
   ordering is not reported as a fact when one event is merely possible. This separates
   "true in every trusted reconstruction" from "admissible in some interpretation".

3. **Contradiction-first reporting with tracked cores and no fabricated timeline.** When
   trusted evidence is inconsistent, the system reports the conflict, its core, and
   UNRESOLVED conclusions; it does not select a consistent subset and present it as the
   history. A separate check reports when the optional sources cannot all be authentic.

4. **A post hoc, offline Linux pipeline and a controlled evaluation.** The system works
   from an acquired image without requiring prospective provenance deployment, and the
   evaluation compares a chronological baseline, a flat-trust SMT model, and four
   ablations under two capability profiles with independent ground truth.

## Boundary of the claim

The novelty is in the combination and in the operational semantics, not in any single
mechanism. The evaluation is on five controlled scenarios and one synthetic ext4 image,
not a field corpus. The paper therefore claims improved *defensibility* (fewer
unsupported/false claims and better ordering) under an explicit capability assumption,
not universal correctness or recovery of every attack step.
