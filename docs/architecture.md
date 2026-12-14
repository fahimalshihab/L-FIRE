# Architecture

## Pipeline

```
forensic image
  -> verify-image (SHA-256)
  -> inspect-image (format, partitions; raw volume images use offset 0)
  -> extract (read-only fls bodyfile + icat by inode)
  -> parse (source-specific parsers -> Observation objects)
  -> capability assessment (profile + integrity anchor -> mandatory/optional)
  -> correlation (Observation -> EventHypothesis + documented Constraints)
  -> reconstruction (Z3: existence, intervals, ordering, causation)
  -> propositions (ENTAILED / CONTRADICTED / POSSIBLE / UNRESOLVED)
  -> report (Markdown, JSON, case JSON, traceability index)
```

## Separation of concerns

| Layer | Module | Responsibility | Must not do |
|---|---|---|---|
| Acquisition | `acquisition/image.py` | hash, format/partition inspection | modify the image |
| Filesystem | `filesystem/tsk.py` | list and extract artifacts by inode | mount or write the image |
| Parsing | `parsers/` | raw record -> normalized observation | create events or solve constraints |
| Evidence | `evidence/capabilities.py`, `correlation.py` | trust assessment, event hypotheses, documented constraints | call the solver |
| Reconstruction | `reconstruction/engine.py` | build and solve the SMT model, classify propositions | parse raw text |
| Reporting | `reporting/` | render results with evidence traces | add conclusions not produced by the engine |
| Orchestration | `pipeline.py`, `cli.py` | wire the stages, apply ablation switches | change semantics silently |

Parsers retain the raw record, the normalized fields, the source hash, the artifact path,
the record location, and the clock domain. The observation identifier is derived from
stable content so repeated runs are deterministic.

## Read-only handling

- The source image is opened by The Sleuth Kit tools (`mmls`, `fls`, `icat`) which do not
  mount it.
- Extraction paths are normalised and checked to stay inside the output directory
  (`is_safe_relative`); `icat` receives a numeric inode, not a path.
- No parser executes content from the image; all parsing is data-only.
- The output directory contains derived artifacts and a manifest; the source hash is
  recorded in reports.

## Manifest

`analyze` reads an optional `manifest.json` from the artifact directory:

```json
{
  "case_id": "case-1",
  "assume_year": 2026,
  "files": [
    {"path": "var/log/remote/auth.log", "parser": "authlog",
     "artifact_path": "/var/log/remote/auth.log",
     "integrity_anchor": "external_remote"},
    {"path": "var/log/auth.log", "parser": "authlog",
     "artifact_path": "/var/log/auth.log",
     "integrity_anchor": "local_unanchored"}
  ]
}
```

The manifest records collection assumptions, not ground truth. Files not listed are
auto-detected with conservative anchors.

## Solver model

One Z3 `Solver` instance holds the trusted constraints. Optional evidence appears as a
fresh Boolean `A_<observation>`; its support clause is guarded by that Boolean, and the
mandatory check forces all such Booleans false. Adding the negated candidate proposition
tests entailment; adding the proposition tests exclusion. Every asserted observation and
constraint is named so an unsat core can be reported. See `docs/formal_model.md`.

## Reports

The Markdown report is organised by trust assessment, contradictions, entailed
conclusions, contradicted propositions, possible-but-not-entailed propositions,
unresolved items, and a traceability index mapping every conclusion to observation ids,
artifact paths, record positions, time intervals, and raw SHA-256 prefixes. The JSON
report contains the same information machine-readably.

## Determinism and resources

Scenario ordering, event construction, and observation identifiers are deterministic.
Solver timeouts are explicit (default 10 s per query; experiments use the same). The
prototype is single-process and CPU-only; measured peak memory is below 60 MB on the
controlled scenarios.
