# L-FIRE upgrade progress

## Preserved baseline

- Original manuscript/results/code archived in `archive/pre_upgrade_2026-12-14/`.
- Original deterministic 360-run metrics reproduced exactly before Semantics v2.

## Completed upgrade phases

- Phase 1 audit: `docs/review/current_paper_audit.md`.
- Phase 2 formal audit/semantics: `docs/formal_model_audit.md`,
  `docs/formal_semantics_v2.md`, `docs/formal_properties.md`;
  engine rewritten to grounded support + source-scoped authenticity +
  `UNSUPPORTED`; solver/formal-property tests added.
- Phase 3 capability model v2: `ArtifactSecurity` metadata, security-aware
  assessment rules, `docs/capability_model_v2.md`, unit tests.
- Phase 4 real VM: Ubuntu/QEMU experiment script and one acquired VM run;
  see `docs/vm_experiment.md`.  Parser defects found by the VM (ISO authlog
  timestamps, systemd Starting/Finished, unit-aware dedup, GPT largest-
  partition offset) were fixed and tested.
- Metrics v2: pooled counts/denominators, distinct-spec TP, raw-hash
  traceability, parse vs reconstruct timing, honest Python-allocation memory
  labelling; synthetic 360-run matrix rerun and paper tables regenerated.

## Current verified state

- Test suite: passing (see `pytest` output in session logs; includes solver,
  formal-property, capability-v2, parser, and pipeline tests).
- Synthetic anchored A2 (Semantics v2, pooled S1–S4):
  L-FIRE full precision/recall/F1 = 1.000/0.917/0.957, ordering accuracy 1.000
  (denominator 54), contradiction recall 1.00 (S5), mean total time ~115 ms.
  Timeline: 0.923/1.000/0.960, ordering 0.893 (84), contradiction 0.00.
  Flat-trust: 0.923/1.000/0.960, ordering 0.864 (66), contradiction 1.00.
  No-provenance: recall 0.000, ordering/claim rates null (0 denominators),
  contradiction recall 0.00 after provenance stripping.
- Real VM vm1_mixed: raw SHA-256
  `7dbc2d3579d7e85c4c117192edb37eaf5fc286fe91f54e0f669aa9638e4db80c`;
  remote alice authentication and `sudo id` entailed; forged mallory login
  not entailed (`UNSUPPORTED`); service-start/cron-exec syslog events
  `UNSUPPORTED` under whole-source authenticity (reported limitation);
  failed-auth and account-change specs missed by current parsers/correlation.

## Remaining before a revised manuscript can be claimed final

1. Scalability runs (existence scaling to 1000; all-pairs only where feasible)
   with timeout/denominator reporting.
2. Informative ablations under v2 (independent vs grouped authenticity,
   support requirement off as a diagnostic only, no-source-security fallback)
   without degenerate all-off switches presented as evidence.
3. [done, bounded] Plaso installed via Kali apt (20260119) and run on extracted
   VM artifacts; see `docs/vm_experiment.md`. Whole-disk Plaso remains future work.
4. [done] Related work expanded to 23 verified references (2019-2026 CAFE,
   eAudit, Improv, HOLMES, hyper timelines, Plaso/log2timeline, anti-forensics
   and reliability reviews), integrated in text and positioning table.
5. Targeted manuscript revision (formal model, metrics, VM results,
   limitations), simulated reviews, response checklist, clean compile to
   14 pages, and final artifact freeze.
