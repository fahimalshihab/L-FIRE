# Evaluation metrics (v2)

> Semantics v2 supersedes the original metric definitions.  The authoritative
> definitions are `docs/formal_semantics_v2.md` (classes) and
> `experiments/scripts/run_experiments.py` (`evaluate`/`pooled`).  Headline
> event and claim metrics are pooled over reconstructible scenarios only;
> S5/contradiction scenarios contribute to contradiction recall/false
> contradictions.  Rates with a zero denominator are `null`, never 1.0.
> `runtime_s` is total parse+correlation+reconstruction time (`parse_s` and
> `reconstruct_s` are also recorded).  `peak_mem_kb` is a legacy field name for
> the `tracemalloc` Python-allocation peak (`peak_python_alloc_kb`); it is not
> RSS and excludes native Z3 allocations.


All metrics are computed from `experiments/scripts/run_experiments.py`. Each scenario is
run three times; results are deterministic, so reported means equal individual runs.

## Ground truth

Each scenario has an independent `datasets/ground_truth/*.json` file with event specs
(`id`, `type`, `user`, `command_contains`, `true`, `offset`) and an expected contradiction
flag. Ground truth is never loaded by the parsing or reconstruction pipeline.

An event maps to a ground-truth spec only if its type matches, the user matches when the
spec constrains it, and the command contains the specified substring when present. Events
that map to a true spec are true positives; events that map to an explicitly false spec
(forged) are false positives; a true spec with no mapped event is a false negative.

## Existence metrics

- **Precision** = TP / (TP + FP).
- **Recall** = TP / (TP + FN).
- **Micro precision/recall** aggregate counts across scenarios.

Scenario S5 intentionally contains contradictory anchored records for one event that
really occurred. A correct system reports the conflict and asserts no timeline; counting
that event as a required assertion would reward unsafe behaviour. Therefore the headline
precision/recall are micro-averaged over the reconstructible scenarios S1-S4, and S5 is
reported separately as contradiction handling. The all-scenario micro numbers are also
written to `global_summary.json` for transparency.

## Ordering metrics

For every unordered event pair, `ordering_gt_satisfied` is the number of true orderings
implied by ground-truth offsets; `ordering_gt_total` is the number of pairs with distinct
offsets (equal offsets are undefined). Among definite claims:

- **Ordering accuracy** = correct definite orderings / (correct + wrong + unsupported),
  where unsupported counts a definite claim on a pair with no ground-truth ordering.
- **Ordering coverage** = correct definite orderings / ground-truth orderings.
- **Ambiguity abstention** = undefined pairs left non-definite / all undefined pairs.

## Claim quality

- **Unsupported rate** = (FP + FN + wrong orderings + unsupported orderings) / all
  definite claims.
- **False-conclusion rate** = (FP + wrong orderings + false contradictions) / all definite
  claims. It measures affirmed claims that are contradicted by ground truth.
- **Traceability** = definite claims with at least one supporting observation id and a
  raw hash in the report / all definite claims.

## Contradiction handling

- **Contradiction recall** = scenarios with an expected contradiction where the engine
  reports `base_consistent = False` / scenarios with an expected contradiction.
- **False contradictions** = scenarios without an expected contradiction where the engine
  reports an inconsistent trusted base.

## Runtime and memory

Per-run wall-clock time covers parse, correlation, model construction, and all proposition
queries. Peak memory is the maximum resident set size of the child process, measured with
`resource.getrusage`. Figures are for the controlled scenarios and should not be
extrapolated to large images.

## Reproducibility caveat

The synthetic scenarios are small by design (1-8 events). They exercise the semantics but
do not establish scalability. The ext4 image experiment exercises the acquisition and
extraction path, not a large timeline.
