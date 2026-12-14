# L-FIRE

**Capability-aware, constraint-based reconstruction of Linux attack histories from
incomplete and adversarially manipulated forensic evidence.**

L-FIRE is a research prototype that takes an offline Linux disk image, extracts and
parses selected artifacts, assesses each observation against an explicit attacker
capability assumption, and uses an SMT solver (Z3) to compute which event-existence and
event-ordering propositions are defensible. It reports entailed, contradicted, possible,
and unresolved conclusions, and it refuses to fabricate a timeline when trusted evidence
is inconsistent.

This repository accompanies the IFIP SEC 2027 submission: https://github.com/fahimalshihab/L-FIRE It contains the implementation,
tests, controlled datasets, experiment harness, raw results, and manuscript sources.

## Status and scope

- Implemented and tested: image hashing/inspection, read-only TSK extraction, seven
  Linux artifact parsers, provenance and capability assessment, evidence correlation,
  Z3 reconstruction with contradiction cores, SQLite persistence, Markdown/JSON reports,
  CLI, demonstration case, five controlled scenarios, 360-run experiment harness.
- Verified: 34 automated tests pass; the full 5 x 2 x 2 x 6 x 3 experiment matrix runs;
  a genuine ext4 image built with `mkfs.ext4` was extracted with `fls`/`icat` and
  reconstructed end to end (see `docs/image_experiment.md`).
- Not done: live VM attack acquisition, memory forensics, deleted-file recovery,
  kernel-level tamper detection, and validation on a large independent corpus. The
  evaluation is controlled/synthetic and must not be read as a field study.

## Requirements

- Linux, Python 3.13, Z3, The Sleuth Kit (`fls`, `icat`, `mmls`).
- Python dependencies are declared in `pyproject.toml` (`z3-solver`, `pydantic`,
  `PyYAML`, `rich`).

## Install

```bash
python3.13 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/lfire version
```

## Quick start

Run the bundled demonstration (contradictory anchored testimony):

```bash
.venv/bin/lfire demo --output /tmp/lfire_demo
```

Analyse an extracted artifact directory:

```bash
.venv/bin/lfire analyze /path/to/extracted \
  --profile A2 --year 2026 --output /tmp/lfire_report
```

Inspect and extract an image read-only:

```bash
.venv/bin/lfire verify-image evidence.dd
.venv/bin/lfire inspect-image evidence.dd
.venv/bin/lfire extract evidence.dd --output /tmp/extracted
```

`analyze` reads an optional `manifest.json` in the artifact directory. It describes
parser choice, artifact path, clock domain, and integrity anchor for each file; it must
never contain ground truth. Without a manifest, parsers and anchors are guessed
conservatively.

## Capability profiles

| Profile | Meaning | Consequence |
|---|---|---|
| A0 | Unprivileged user | user-owned local artifacts are trustworthy; root-owned telemetry is not |
| A1 | sudo-level access | root-owned configuration and logs become manipulable |
| A2 | root-level access | all root-writable local artifacts are optional testimony |

Strong anchors (`crypto_sealed`, `external_remote`, `immutable_media`) remain mandatory
under every profile. A hash produced at acquisition proves integrity relative to the
acquired bytes only; it is not treated as authenticity.

## Repository layout

```
src/lfire/
  models/        observation, event, constraint, result models
  evidence/      capability assessment, correlation, manifest workspace
  parsers/       auth.log, auditd, journald, cron, systemd, passwd/shadow/sudoers, fsmeta
  reconstruction/ Z3 engine (existence, intervals, ordering, causation, cores)
  acquisition/   image hashing, format/partition inspection
  filesystem/    read-only TSK wrapper (fls, icat, bodyfile)
  storage/       SQLite persistence
  reporting/     Markdown and JSON reports with traceability
  pipeline.py    end-to-end orchestration and ablation switches
  cli.py         command-line interface
tests/           34 unit/solver/integration tests
datasets/        five scenarios in local/anchored copies + independent ground truth
experiments/     scenario generator, 360-run harness, raw/aggregated results
experiments/vm/  real Ubuntu VM experiment scripts and results
docs/            threat model, formal model, related work, metrics, reproducibility
```

## Reproduce the evaluation

```bash
.venv/bin/python experiments/scripts/gen_scenarios.py
.venv/bin/python experiments/scripts/run_experiments.py
.venv/bin/python experiments/scripts/make_paper_tables.py
.venv/bin/python -m pytest -q
```

The harness runs 5 scenarios x {local, anchored} x {A0, A2} x 6 methods x 3 repetitions.
Results are written to `experiments/results/`. The manuscript tables are generated from
`global_summary.json` and `runs.json`; no result is hand-copied.

## Key result (anchored, A2)

Over the four reconstructible scenarios L-FIRE reports 11/12 true events with no false
positives, no unsupported claims, no false conclusions, and perfect ordering accuracy;
it detects the contradictory-evidence case and produces no timeline for it. The
chronological baseline reports the same events but has 0.68 ordering accuracy and 0.155
unsupported-claim rate, and misses the contradiction. See `paper/tables/main_results.tex`.

## Integrity and responsible use

The tool is read-only with respect to evidence images. It never writes to the source
image and does not mount it. It is intended for controlled research and laboratory use;
it is not a substitute for validated forensic procedures, chain of custody, or expert
review.

## License

MIT. See `LICENSE`.
