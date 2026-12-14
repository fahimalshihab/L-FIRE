# Progress log

## Completed

- Requirements check: IFIP SEC 2027, 14 pages including references and appendices,
  not anonymised, Springer IFIP AICT/LNCS format, EasyChair, deadline 15 Dec 2026 AoE.
- Literature and novelty audit: `docs/related_work.md`, `docs/novelty_assessment.md`,
  `docs/research_gap.md`.
- Formal model and threat model: `docs/formal_model.md`, `docs/threat_model.md`.
- Prototype: image hashing/inspection, read-only TSK extraction, seven parsers,
  capability assessment, correlation, Z3 engine, SQLite storage, Markdown/JSON reports,
  CLI, demo.
- Tests: 34 passing (`pytest -q`), including solver classifications, contradiction
  cores, conditional ordering, optional conflicts, and report traceability.
- Controlled evaluation: five scenarios in local/anchored copies, independent ground
  truth, 360 runs, generated tables. Results in `experiments/results/`.
- Real image path: 64 MiB ext4 image built with `mkfs.ext4`, extracted read-only with
  `fls`/`icat`, reconstructed end to end. See `docs/image_experiment.md`.
- Manuscript written and compiled: `paper/main.pdf`, 14 pages including references and
  appendix, no overfull boxes. Figures and tables checked page by page.
- Prose pass complete; all numbers, citations, and claims checked against the result
  files.

## Current results (anchored, A2)

- L-FIRE full: 11/12 true events on S1-S4, 0 FP, 0 unsupported, 0 false conclusions,
  ordering accuracy 1.00, contradiction recall 1.00, about 73 ms per case.
- Chronological baseline: 12/12 true events, 1 FP, ordering accuracy 0.68, unsupported
  0.155, contradiction recall 0.00.
- Flat-trust SMT: 12/12, 1 FP, ordering 0.88, unsupported 0.089, false 0.022.
- No intervals: same recall as full, contradiction recall 0.00.
- No causal: recall 0.833; causal prerequisites contribute one entailed event in S3.
- No provenance: recall 0.000; all local evidence becomes optional and the engine abstains.
- A0: full equals flat trust (0.923/1.000, 0.089 unsupported), the expected sanity check.

## Known limitations to disclose

- Five controlled scenarios, small event counts, synthetic data; no field corpus.
- No live VM attack acquisition, no volatile memory, no deleted-file recovery.
- Parser coverage is limited to auth.log, auditd, journald export, cron, systemd units,
  passwd/shadow/sudoers, and filesystem bodyfiles.
- The ext4 image is locally constructed, not captured from a victim host.
- S3 has one conservative false negative: the root-writable unit file is not entailed
  independently of the anchored audit record.
- Solver scaling beyond dozens of events is untested.
- Ground truth is designed with the authors; scenario construction and expected offsets
  are independent of the parser/solver, but not third-party adjudicated.

## Final manuscript status

- `paper/main.pdf`: 14 pages, compiled with `latexmk -pdf main.tex`; no overfull boxes.
- Tests: 34 passing after the final prose edits.
- Result tables generated from `experiments/results/global_summary.json`; the two static
  positioning tables are maintained by hand.
- Appendix and references checked; page limit met with no content cut.

## Before submission

- Author block set to Md Fahim Al Shihab (Security Researcher, The Team Phoenix Group,
  fahimshihab@theteamphoenix.org). IFIP SEC 2027 requires non-anonymised submissions.
- Check the final IFIP SEC 2027 CFP and Springer AICT author instructions for any
  venue-specific copyright or metadata block.
- Freeze the repository/artifact archive and the exact commit used for the manuscript.

## Upgrade status (Semantics v2)

- Original artifacts preserved in `archive/pre_upgrade_2026-12-14/`.
- Phase 1 audit: `docs/review/current_paper_audit.md`.
- Phase 2 formal v2: grounded support, source-scoped authenticity,
  `UNSUPPORTED`, relaxed trusted model; docs in `docs/formal_*.md`.
- Phase 3 capability v2: `ArtifactSecurity` metadata + tests;
  `docs/capability_model_v2.md`.
- Phase 4 real VM: Ubuntu/QEMU experiment and report in `docs/vm_experiment.md`.
- Metrics/scalability: pooled denominators, total runtime, scalability probe
  in `experiments/results/scalability.json`.
- Revised manuscript compiles to 14 pages.  Simulated reviews and checklist:
  `docs/review/simulated_reviews.md`,
  `docs/review/final_submission_checklist.md`.
- Remaining: larger VM corpus, Plaso baseline, expanded verified related-work
  table, within-source authenticity refinement, ordering optimisation.
