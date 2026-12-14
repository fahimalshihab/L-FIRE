# Simulated reviews of the revised L-FIRE manuscript

These are internal simulated reviews written after the Semantics-v2/VM
revision.  They are deliberately not uniformly positive.

## Reviewer 1: Digital forensics researcher

**Summary.**  The paper addresses a real investigative failure mode: a sorted
timeline presents manipulated local telemetry as fact.  The capability-aware
mandatory/optional distinction and contradiction-first reporting are
forensically meaningful, and the real VM experiment is a genuine improvement
over hand-written log files.

**Strengths.**  Read-only acquisition; explicit provenance/hash traceability;
anchored remote copy correctly restores the deleted alice login in the VM
while the forged local mallory line is not entailed; honest negative results
(failed-auth/account misses, unsupported syslog events) are reported.

**Major weaknesses.**
1. Only one real VM scenario is acquired.  The VM is Ubuntu cloud-init with
   scripted actions, not an independent field corpus.
2. Parser coverage is narrow and format-sensitive; the VM itself exposed
   ISO-timestamp and systemd Starting/Finished gaps.
3. Source-scoped authenticity is too coarse for large mixed logs: one
   deduped inconsistency can make a whole syslog source unsupported.
4. Plaso comparison is bounded to extracted artifacts (pip-installed), not a whole-disk run.

**Minor weaknesses.**  Journal evidence is not central in the VM run despite
journald being listed as supported; deleted-file recovery is absent.

**Questions for authors.**  How are within-file surgical edits represented?
What is the migration path from whole-source authenticity to per-record
manipulation hypotheses without recreating the original independence defect?

**Novelty assessment.**  Integration is novel enough for a systems/security
venue if positioned narrowly; individual ingredients are established.

**Technical soundness.**  Sound under declared assumptions after Semantics v2;
empirical breadth remains limited.

**Confidence.**  Medium (4/5 on forensic practice).

**Recommendation.**  Weak accept after revision; reject if presented as field
validated.

## Reviewer 2: Formal methods researcher

**Summary.**  Semantics v2 repairs the load-bearing defect in the original
model: existence now requires grounded support, authenticity is scoped, and
`UNSUPPORTED` is separated from affirmative contradiction.

**Strengths.**  Explicit trusted/admissible/relaxed models; co-existence is
checked before conditional ordering; sufficient-core language is honest;
small-model tests cover the previously conflated cases.

**Major weaknesses.**
1. Derived support is reachability to a directly supported dependent.  The
   paper should state the least-fixed-point/grounding argument formally and
   discuss exponential pathologies in dense dependency graphs.
2. Unsat cores are not minimised; investigator usability of a sufficient
   core on large logs is unproven.
3. Monotonicity is stated conditionally; a full proof for all constraint
   kinds (especially exclusion + derivation) is not given.
4. All-pairs ordering remains O(n²) proposition queries; the scalability
   probe shows ~14 s at 50 events.

**Minor weaknesses.**  Causal propositions are less developed than existence/
ordering; timeout behaviour on adversarial inputs is untested.

**Questions for authors.**  Is grounded derived support exactly the least
fixed point of the support equations?  What happens when a documented
dependency graph is cyclic but one cycle member has direct support?

**Novelty assessment.**  The formal contribution is the support/grounding
discipline combined with capability-conditioned admissibility, not SMT.

**Technical soundness.**  Good for the tested small models; proofs are
sketched, not machine-checked.

**Confidence.**  High (4/5).

**Recommendation.**  Weak accept conditional on precise formal claims.

## Reviewer 3: Security systems researcher

**Summary.**  The threat model is now more honest, but A0/A1/A2 remain coarse
abstractions over sudoers, groups, ACLs, capabilities, and daemon compromise.

**Strengths.**  ArtifactSecurity metadata and policy overrides make assumptions
inspectable; VM actions are real; baselines use identical evidence;
denominators and negative results are reported.

**Major weaknesses.**
1. Capability defaults are still policy assumptions.  The paper must not say
   “A1 cannot rewrite telemetry” as a Linux fact.
2. One VM, one operator, scripted actions; no blinded/independent replication.
3. Plaso baseline is bounded to extracted artifacts; the synthetic timeline
   baseline remains an internal proxy, not the tool practitioners use.
4. Scalability beyond 50 all-pairs events is not established.

**Minor weaknesses.**  Memory reporting excludes native solver RSS; runtime
is single-machine.

**Questions for authors.**  How sensitive are conclusions to a wrong A1/A2
assumption or a misdeclared anchor?  Can the manifest security metadata be
collected automatically from a bitstream image (users, modes, xattrs, journal
seals) rather than asserted by the analyst?

**Novelty assessment.**  Defensible as an integration/formalisation
contribution; not a new solver, provenance system, or partial-order theory.

**Technical soundness.**  Adequate for a prototype paper with narrow claims.

**Confidence.**  Medium (3/5).

**Recommendation.**  Borderline; accept only with narrowed claims and the
limitations as currently written.

## Response-to-reviewers revision checklist

- [x] Grounded support requirement; no-support events are `UNSUPPORTED`.
- [x] Source-scoped authenticity groups; independent artifacts remain separate.
- [x] `CONTRADICTED` reserved for affirmative trusted exclusion.
- [x] Sufficient-core wording; `core_is_minimal=False`.
- [x] Pooled metrics with denominators; zero-denominator rates are null.
- [x] Parse+reconstruct timing; Python-allocation memory labelled honestly.
- [x] Real Ubuntu VM acquisition with controller ground truth.
- [x] Parser fixes from VM evidence (ISO authlog, systemd start, unit dedup,
      GPT largest-partition offset).
- [ ] Larger VM corpus and whole-disk Plaso baseline.
- [ ] Within-source manipulation granularity for large logs.
- [ ] Optimised/incremental ordering for >50-event timelines.
- [x] Expanded verified related work to 23 references (CAFE, eAudit, Improv,
      HOLMES, hyper timelines, Timeline2GUI/Plaso, RVEF, anti-forensics and
      timestamp-dating reviews).
