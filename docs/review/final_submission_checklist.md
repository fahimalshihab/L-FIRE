# Final submission checklist (IFIP SEC 2027)

## Manuscript

- [x] `paper/main.tex` compiles to `paper/main.pdf` at 14 pages including
      references and appendix.
- [x] No overfull boxes; no undefined references/citations in the final log.
- [x] Non-anonymised author block: Md Fahim Al Shihab, Security Researcher,
      The Team Phoenix Group, fahimshihab@theteamphoenix.org.
- [x] Abstract/results numbers regenerated from Semantics-v2 result files;
      ordering denominators stated in Table 4 caption.
- [x] VM section reports negative results (unsupported syslog events,
      missed failed-auth/account specs) without converting them to successes.
- [ ] Re-read the PDF visually after the final compile (figures/tables).
- [ ] Confirm Springer AI-guidance compliance statement if required by the
      final CFP at submission time.

## Code and artifacts

- [x] Original pre-upgrade artifacts preserved in
      `archive/pre_upgrade_2026-12-14/`.
- [x] Test suite passing after Semantics v2 (see session/CI log).
- [x] Synthetic results in `experiments/results/` regenerated under v2.
- [x] VM scripts/results/extracted artifacts under `experiments/vm/`.
- [ ] Decide whether to redistribute VM disk images (qcow2 ~521 MB, raw
      ~3.5 GB) or only extracted artifacts + hashes + scripts.
- [ ] Freeze the exact repository snapshot/hash used for the submitted PDF.

## Known limitations to keep in the paper

- One real VM scenario; larger independently adjudicated corpus still needed.
- Plaso baseline not run (not installed in the environment).
- All-pairs ordering does not scale beyond ~50 events without optimisation.
- Whole-source authenticity can over-abstain on large mixed logs.
- Capability defaults are declared policy assumptions, not Linux facts.
