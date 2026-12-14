# Reproducibility

## Environment used

- Kali Linux, kernel 7.0.12, 16 cores, 14 GiB RAM.
- Python 3.13 virtual environment (`L-FIRE/.venv`).
- z3-solver 5.5.0, pydantic 2.14.4, PyYAML, rich, pytest 9.1.1.
- The Sleuth Kit 4.14.0 (`fls`, `icat`, `mmls`).
- LaTeX: TeX Live with `llncs`, `booktabs`, `tikz`, `pgfplots`.

No GPU, cloud service, database server, or machine-learned component is used.

## Tests

```bash
cd L-FIRE
.venv/bin/python -m pytest -q
```

Expected: 34 passed. The suite covers parsers, time handling, capability assessment,
correlation, solver classifications (entailed/contradicted/possible/unknown, unsat cores,
conditional ordering, optional conflicts), pipeline integration, and report traceability.

## Scenarios

```bash
.venv/bin/python experiments/scripts/gen_scenarios.py
```

This deterministically writes five scenarios, each in a `local/` and `anchored/` copy,
under `datasets/scenarios/`, and independent ground truth under `datasets/ground_truth/`.
The `anchored` copy marks remote-exported artifacts with `external_remote`; the `local`
copy presents everything as local.

## Experiments

```bash
.venv/bin/python experiments/scripts/run_experiments.py
```

Runs 5 scenarios x 2 configurations x 2 profiles x 6 methods x 3 repetitions = 360 runs.
Outputs:

- `experiments/results/runs.json` (per-run records)
- `experiments/results/metrics.csv`
- `experiments/results/summary.json` / `.csv` (per scenario/config/profile/method)
- `experiments/results/global_summary.json` / `.csv` (aggregated)

## Tables

```bash
.venv/bin/python experiments/scripts/make_paper_tables.py
```

Regenerates `paper/tables/*.tex` from the result JSON. No number in the manuscript tables
is typed by hand.

## Manuscript

```bash
cd paper
latexmk -pdf main.tex
```

The paper uses the Springer `llncs` class. Check the IFIP SEC 2027 instructions for the
final AICT-specific author block and page limit before submission.

## Determinism

Observation identifiers are content-derived, event and constraint ordering is sorted, and
the solver is deterministic for these formulas. Re-running the harness reproduces the same
counts and classifications; the only varying fields are runtime and memory.

## What is not reproduced here

- Live VM attack acquisition and volatile-memory capture were not performed.
- The ext4 image was constructed locally with `mkfs.ext4` from synthetic files; it is not
  a captured victim machine.
- No large public corpus was analysed.
