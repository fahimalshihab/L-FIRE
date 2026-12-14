# Current-paper audit (pre-upgrade manuscript)

## Scope and preservation

This audit covers the original 14-page manuscript and code archived before the
upgrade in `archive/pre_upgrade_2026-12-14/`.  The archived result files are:

| File | SHA-256 |
|---|---|
| `results/runs.json` | `06c4d83fc6db82f6943832761ef2f278d0da75ad3996c5af3595c32bb620fa7e` |
| `results/global_summary.json` | `b7c8ed700721071c883b6b31a2f2cccd8e3893b66e1b1b43ddbccdeb556f51a7` |
| `results/global_summary.csv` | `f0be6faec5213de3ad4b9da477866d4318a5ac6cef399f057132fb8d81aa3820` |
| `results/metrics.csv` | `a6af74911af75bbd029971bc03d466bc31ac99b347738974fe667f7cf3269b53` |
| `results/summary.json` | `77a9746bfe0a8a1eaae33130af1098281299bb00f516343c2762bdea95eb82e7` |
| `results/summary.csv` | `88a2c56420994910f703ce73248b0b033a19e8c5303ce7a705261cdaa404483b` |

The archived manuscript is `archive/pre_upgrade_2026-12-14/paper/main.pdf`.
No original result was silently overwritten: reproduction writes were compared
against the archive, and all upgraded results must be labelled as new.

## Reproduction executed

Before the Semantics v2 rewrite, the original harness was rerun:

```bash
.venv/bin/python experiments/scripts/run_experiments.py
.venv/bin/python -m pytest
```

Result: `runs.json` contained 360 rows; every deterministic field matched the
archived `runs.json` exactly (0 differing deterministic values).  Runtime and
memory fields are expected to vary between executions.

## Verified claims

| Claim | Verification |
|---|---|
| 360 runs | `experiments/scripts/run_experiments.py` loops over 5 scenarios × 2 configs × 2 profiles × 6 methods × 3 reps. Archived `runs.json` has 360 rows, 120 groups, exactly 3 reps per group. |
| Five scenarios | `experiments/scripts/gen_scenarios.py`: S1 SSH access, S2 privilege transition, S3 persistence, S4 telemetry manipulation/auth-log forgery, S5 conflicting anchored evidence. S5 is a crafted `Case`, not raw logs. |
| Two evidence copies | `gen_scenarios.manifest()`: local copy marks files `local_unanchored`; anchored copy marks files in each scenario's `ANCHOR` set as `external_remote`. |
| A0/A2 profiles | `PROFILES = [A0_UNPRIVILEGED, A2_ROOT]` in the harness. A1 exists in the model/policy but was not evaluated in the 360-run matrix. |
| Six methods | `timestamp_timeline`, `flat_trust`, `lfire_no_provenance`, `lfire_no_causal`, `lfire_no_temporal`, `lfire_full`. |
| Three repetitions | `REPEATS = 3`. These are deterministic repetitions, not 360 independent attacks. |
| L-FIRE full: 11/12 true events on S1–S4 (anchored A2) | Per deterministic rep: S1 TP=1, S2 TP=2, S3 TP=6/FN=1, S4 TP=2 → 11 covered of 12 true specs; pooled over 3 reps TP=33, FN=3, FP=0. Missing event is S3 `install_unit`. |
| Flat-trust/timeline precision pattern | Anchored A2 S1–S4 pooled TP=36, FP=3, FN=0 → precision 0.9231, recall 1.0000. |
| No-causal recall 0.833; no-provenance recall 0.000; no-temporal recall 0.917 | Pooled S1–S4 TP/FN: no-causal 30/6, no-provenance 0/36, no-temporal 33/3. |
| S5 contradiction handling | S5 is the only `expected_contradiction=true` scenario; original full/flat/no-causal/no-provenance detected the trusted inconsistency, timeline and no-temporal did not. |
| 64 MiB ext4 image hash | `/tmp/lfire_img/evidence.dd` SHA-256 is `a03377a8e14d7a5ac3dbe35458fb86567e0ae6d06bef2e573d96585ac611f5c6`. Extracted tree contains eight artifacts plus `manifest.json`. |
| Original 34 tests | Pre-upgrade suite reported `34 passed`. Post-upgrade suite now reports 59 passed after Semantics v2/formal-property tests were added. |

## Unverified or only partially verified claims

1. **Runtime.** The original harness timed only `reconstruct_case` after building
   the case, despite paper/docs wording suggesting per-case end-to-end runtime.
   The upgraded harness now records `parse_s`, `reconstruct_s`, and total
   `runtime_s`, but upgraded numbers require a rerun under Semantics v2.
2. **Peak memory.** The original harness used `tracemalloc`, i.e. Python
   allocation peak in-process. It did not measure RSS despite
   `docs/metrics.md` claiming `resource.getrusage`. “Below 60 MB” is therefore
   verified only as a Python-allocation statement, not process RSS.
3. **Image experiment reproducibility from the repository.** The SHA-256 and
   extracted tree were verified in `/tmp/lfire_img`, but `evidence.dd` and the
   synthetic root tree are not preserved as a repository artifact. A reader
   cannot rebuild the exact image from the repo alone without recreating the
   tree described in `docs/image_experiment.md`.
4. **SQLite storage and CLI surface.** Code exists, but the original evaluation
   does not exercise SQLite persistence as an experimental variable. It must
   not be presented as validated by the 360-run matrix.
5. **A1 behaviour.** The policy/model implements A1 sudo, but the reviewed
   360-run matrix evaluates only A0 and A2. A1 claims are untested by that
   matrix.

## Incorrect or misleading claims in the original presentation

1. **Ordering/unsupported aggregation.** Original `global_summary.json`
   averages per-run ratios (`statistics.mean`) over all runs for
   `ordering_accuracy`, `unsupported_rate`, and `false_conclusion_rate`, while
   headline precision/recall are pooled over S1–S4 only. The table caption
   called unsupported/false rates “per-claim means”, which is not the pooled
   per-claim definition. Example (anchored A2, S1–S4 pooled from archived
   counts): timeline ordering accuracy pools to 0.8929 with denominator 84,
   whereas the paper/global mean over all five scenarios is 0.680 because S4
   and S5 per-scenario means dominate the average. Denominators were not
   reported.
2. **No-provenance ordering accuracy.** Reporting 1.000 without denominators
   hid that event recall was 0.000 and the ordering denominator was tiny and
   driven by negative/undefined-pair handling. Rates with zero claims must be
   `null`/N/A, not 1.0.
3. **Traceability definition.** `docs/metrics.md` defines traceability as a
   definite claim with supporting observation **and raw hash**. Original code
   counted traceable claims from non-empty `supporting` IDs; the upgraded
   harness now additionally requires a supporting observation with
   `provenance.source_hash`.
4. **Negative existence adjudication.** Original `evaluate()` counted a
   `CONTRADICTED` existence proposition with no ground-truth spec as
   `correct_neg`, silently rewarding unadjudicated negative claims. Upgraded
   code counts those as `negative_unadjudicated`, excluded from adjudicated
   definite claims and reported separately.
5. **Candidate-event possibility.** Original semantics classified an event with
   no supporting observations as `POSSIBLE`. Direct reproduction:
   `Case(events=[EventHypothesis(e, supporting=[])])` → `RelClass.POSSIBLE`.
   This is the central formal defect corrected by Semantics v2.
6. **Contradiction wording.** Original text sometimes used “contradiction”
   for trusted inconsistency, optional-source inconsistency, and absence of
   entailment. Semantics v2 separates inconsistent trusted base,
   affirmative trusted exclusion (`CONTRADICTED`), and no surviving support
   (`UNSUPPORTED`).

## Technical defects found

### Formal model

- Optional formula `A_o -> (E_e ∧ l_o <= T_e < u_o)` permits `E_e=true` when
  every `A_o=false` because `E_e` was otherwise unconstrained.
- Authenticity was independent per observation. Multiple records from one
  manipulated file could be selectively authentic.
- No `UNSUPPORTED` class existed; absence of support could be reported as
  `POSSIBLE` or, after support forcing, misread as `CONTRADICTED`.
- Ordering classification used co-existence checks but did not separate
  trusted exclusion of co-existence from lack of support.
- Unsat cores were sufficient Z3 cores. Minimality was not established and
  must not be claimed.

### Evaluation and measurement

- Runtime excluded parsing/correlation in the original harness.
- Memory was Python allocation peak, not RSS.
- Per-run ratio averaging mixed denominators and included S5 in some global
  rates while excluding it from headline event recall.
- Repeated deterministic runs were correctly described as deterministic in
  places, but the abstract/results language could be misread as 360
  independent experiments. The experimental unit is the scenario/config/
  profile/method cell (120 cells), with 3 timing repetitions.

### Capability model

- The default table maps source type to profiles too coarsely: it does not
  record owner, mode/ACLs, Linux capabilities, immutable/append-only flags,
  logging-service compromise path, auditd configuration, time-setting
  capability, or whether an anchor is independent of the host.
- Root-owned telemetry is mandatory under A1 by default. That is defensible
  only as a declared policy assumption, not as a Linux fact.

### Reproducibility

- Deterministic scenario metrics reproduce exactly on this machine.
- Runtime/memory do not reproduce exactly and must be reported as measured
  distributions with method definitions.
- The ext4 image is not bundled; only its hash and description are preserved.

## Recommended corrections (implemented or queued)

1. Semantics v2: explicit grounded support, source-scoped authenticity,
   relaxed trusted model, `UNSUPPORTED`, non-minimal-core labelling
   (implemented in engine; formal docs in this upgrade).
2. Metrics v2: raw counts for every rate, pooled micro rates with
   denominators, `null` for zero denominators, separate negative/unadjudicated
   claims, parse vs reconstruct timing, honest memory labelling (harness
   updated; rerun and table regeneration required).
3. Capability v2: artifact security metadata and attack-path reasoning
   replacing a purely source-type table as the default explanation.
4. Real VM acquisition with controller-side ground truth (Phase 4).
5. Expanded baselines/ablations/scalability and revised related-work/novelty
   claims before any new manuscript numbers are asserted.

## Bottom line

The original deterministic event counts reproduce. The original presentation
overstates measurement precision and contains a load-bearing formal defect:
unsupported candidate events could be labelled possible. The upgrade must
therefore correct semantics and metrics first, then rerun experiments; old
numbers must be cited only as archived pre-upgrade results.
