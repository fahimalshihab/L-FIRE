# Research gap and questions

## Gap

Timeline tools aggregate observations into a chronology and typically assume that the
observations mean what they say. Formal event reconstruction reasons over all explanations
but assumes a trusted system model and trusted records. Provenance and secure-logging
systems make records trustworthy when deployed before the incident, but they do not help
an analyst who receives an image from a compromised host that was not instrumented. Anti-
forensics work characterises manipulation but rarely turns it into a per-observation
admissibility condition that a reconstruction engine can reason with.

The gap is therefore:

> Given an offline Linux image in which a root-capable attacker may have altered some
> sources, how can we compute which event-existence and event-ordering claims are
> defensible, without either trusting all surviving records or discarding all local
> records, and without hiding contradictions behind a single timeline?

## Questions

- **RQ1 (admissibility).** Does conditioning evidence admissibility on attacker capability
  and integrity anchors reduce unsupported and false conclusions compared with a
  flat-trust SMT model under a root-capable attacker?
- **RQ2 (ordering).** Does a partial-order, conditional reconstruction produce more
  defensible event relationships than chronological ordering, and does it avoid asserting
  orderings that the evidence does not entail?
- **RQ3 (contradiction).** Can the approach detect and explain contradictory anchored
  evidence without fabricating a timeline, at acceptable runtime and memory cost?

## Answers supported by the current evaluation

- RQ1: Under A2 with anchored remote evidence, L-FIRE has zero unsupported and zero false
  conclusions, whereas flat trust has 0.089 unsupported and 0.022 false. Under A0 the two
  coincide, which is the expected sanity check: when the attacker cannot rewrite local
  telemetry, the capability model adds no restriction.
- RQ2: L-FIRE has ordering accuracy 1.00 versus 0.68 for the chronological baseline; the
  baseline asserts orderings for undefined/forged pairs and misses the contradiction.
- RQ3: L-FIRE detects the S5 conflict and reports no timeline; the baseline and the
  no-interval ablation miss it. Runtime is below 0.2 s per case and peak memory below
  60 MB on the controlled scenarios.

These answers are limited to controlled scenarios and one synthetic image; external
validity remains to be established.
