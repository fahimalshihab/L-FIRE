# Style/structure comparison against the accepted SAFARI paper

Reference model: Compagnucci et al., “SAFARI: a Scalable Air-gapped Framework
for Automated Ransomware Investigation” (accepted LNCS-style paper supplied by
the author).  This note records what was checked and what was changed; it does
not copy SAFARI content.

## Structure

- SAFARI: Introduction → Prototype → Case Studies → Related Work → Conclusion.
  It includes an explicit roadmap paragraph (“In Section 2 … Section 3 …
  Section 4 … Section 5”) and presents architecture before experiments.
- L-FIRE (kept): Introduction → Related Work → Threat Model → Formal Model →
  Implementation → Evaluation → Discussion → Limitations → Ethics →
  Conclusion → Appendix.

Decision: keep L-FIRE’s order.  It is a formal-methods/security paper, so the
threat/formal model must precede evaluation claims; moving Related Work after
Evaluation at this stage would churn cross-references for little gain.
Adopted from SAFARI: an explicit roadmap sentence at the end of the
Introduction and numbered pipeline steps in Fig. 1 matching the
Implementation walk-through.

## Writing style

- SAFARI uses expansive first-person signposting (“We respond…”, “Notably…”)
  and italicised concept labels (safe/efficient, IaC/OTA).
- L-FIRE deliberately uses plainer, humanised prose: fewer staged emphasis
  words, no chatbot residue, and numbers only where generated.
- Action taken: added the SAFARI-style roadmap; did not adopt promotional
  adjectives.  The abstract remains quantitative, which is stronger for this
  venue than SAFARI’s broader abstract.

## Figures and images

- SAFARI Fig. 1 is a large numbered workflow/architecture diagram; Figs. 5–6
  are dense result visualisations occupying half pages.
- L-FIRE figures are TikZ flow/history diagrams.  Visual QA found Fig. 2 was
  stale (old `A_o`, missing `UNSUPPORTED`/support).  Fixed to Semantics v2
  (`A_g`, `E_e -> Support(e)`, five classes) and re-rendered at 0.72 textwidth.
- Fig. 1 now carries step numbers (1)–(8) like SAFARI Fig. 1.
- Deliberate deviation: L-FIRE has no donut-chart results figure.  Its
  evidence is counts/denominators in tables; adding a chart would require
  cutting required limitations/appendix at the 14-page limit.

## Tables

- SAFARI Table 1 (comparison) floats to the top of p. 12 and interrupts the
  Conclusion; its ●/◐/○ symbols have no legend on the page.
- L-FIRE tables use booktabs with explanatory captions and a check/dash legend
  in Table 1.  Table 4’s caption is longer than SAFARI-style captions because
  it carries the ordering denominators required for honest rates.  Floats were
  checked after compile: no table is separated from its referencing paragraph
  by a page break that changes meaning.

## References

- Both use Springer LNCS numbered style (`splncs04`), alphabetical by author,
  DOI printed as `https://doi.org/...`.
- SAFARI has 30 references including weak/web entries and one exact duplicate
  (Oz et al. listed twice).  L-FIRE now has 23 verified, cited entries with no
  duplicates; recent primary sources (CAFE, eAudit, Improv, HOLMES, hyper
  timelines, Timeline2GUI/Plaso, RVEF, anti-forensics/timestamp reviews) were
  added and integrated in text, not padded into the bibliography.

## Remaining deliberate differences

1. L-FIRE retains separate Limitations and Ethics sections; SAFARI folds
   future work into the conclusion.  The separation is intentional for a
   forensics method making scoped claims.
2. L-FIRE figures are smaller TikZ diagrams rather than screenshot-style
   architecture images.  They are legible at print size after the v2 fix, but
   a camera-ready pass could enlarge Fig. 1/2 if the page budget allows.
3. L-FIRE’s abstract is more numeric and more hedged than SAFARI’s.  That is
   retained: the synthetic/VM sample sizes do not support SAFARI-scale claims.
