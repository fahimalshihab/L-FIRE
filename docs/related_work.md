# Related work

## Timeline and event reconstruction

Carrier's file-system forensic analysis established the artifact-first workflow that
underlies practical Linux examination [Carrier2005]. Hargreaves and Patterson move from
low-level timestamps to high-level events by pattern matching over a SQLite timeline,
while preserving the provenance of each inferred event [Hargreaves2012]. Inglot and Liu
extend timeline tooling and expose its limitations for investigative reasoning
[Inglot2014]. These systems produce useful chronological or high-level narratives, but
they do not model the attacker's ability to rewrite the sources, and they do not classify
which relations hold in every admissible reconstruction.

Gladyshev and Patel formalise event reconstruction as exploring all computations of a
finite-state machine consistent with an evidential statement [Gladyshev2004]. Their
account is a direct precursor to model-based reconstruction and motivates reasoning over
sets of explanations rather than a single narrative. BackTracker reconstructs causal
chains from OS-level dependency logs [King2003]. Both assume a system/log model whose
records are trustworthy inputs; neither conditions admissibility on attacker capability.
Schatz et al. address timestamp provenance by correlating sources to estimate clock
behaviour [Schatz2006], complementing interval-based reasoning but not replacing it.

## Provenance and trustworthy collection

PASS treats provenance as storage metadata and collects it prospectively
[MuniswamyReddy2006]. HiFi/LPM provides whole-system provenance for Linux with strong
integrity properties [Bates2015]. Such systems are the right long-term defence, but they
require deployment before the incident and do not help with legacy or third-party images
where only ordinary logs survive. L-FIRE is a post hoc consumer of whatever provenance is
available; it records source hashes, artifact paths, and integrity anchors, and reasons
about what those anchors support.

## Secure and tamper-evident logging

Schneier and Kelsey make prior log entries unreadable and undetectably modifiable after
compromise using hash chains and forward-secure keys [Schneier1999]. RFC 5848 specifies
syslog signing [RFC5848]. These mechanisms reduce tampering when deployed. They do not
reconstruct an attack history from mixed, partially manipulated local artifacts, and they
cannot retroactively authenticate records that were never protected.

## Anti-forensics and uncertainty

Harris defines anti-forensics as compromising the availability or usefulness of evidence
and categorises destruction, source elimination, hiding, and counterfeiting [Harris2006].
Casey argues that uncertainty in digital evidence must be assessed explicitly rather than
hidden [Casey2002]. Garfinkel calls for modular, reproducible forensic abstractions and
measurable error rates [Garfinkel2010]. L-FIRE operationalises part of this programme:
capability assumptions are explicit, unsupported conclusions are counted, and
contradictions are reported instead of being smoothed into a narrative.

## SMT-based reasoning

Z3 is a general SMT solver for quantifier-free formulas over arithmetic and Booleans
[deMoura2008]. L-FIRE does not claim novelty for SMT or for partial orders; it contributes
an encoding in which evidence admissibility is a capability-indexed parameter and
conclusions are classified relative to a trusted base, with unsat cores used for
explanation.

## Positioning

The closest combination is formal event reconstruction plus provenance and secure
logging. The missing piece is a post hoc method that (i) derives which observations are
trustworthy from an explicit attacker capability and integrity anchor, (ii) treats the
remaining observations as optional testimony inside a partial-order model, and (iii)
refuses to produce a timeline when the trusted base is inconsistent. L-FIRE implements
that combination for offline Linux images and evaluates it against a chronological
baseline and ablations.

## References

- [Bates2015] A. Bates, D. Tian, K. R. B. Butler, T. Moyer. Trustworthy Whole-System
  Provenance for the Linux Kernel. USENIX Security 2015, pp. 319-334.
- [Carrier2005] B. Carrier. File System Forensic Analysis. Addison-Wesley, 2005.
- [Casey2002] E. Casey. Error, Uncertainty, and Loss in Digital Evidence. International
  Journal of Digital Evidence 1(2), 2002.
- [deMoura2008] L. de Moura, N. Bjorner. Z3: An Efficient SMT Solver. TACAS 2008,
  LNCS 4963, pp. 337-340.
- [Garfinkel2010] S. Garfinkel. Digital Forensics Research: The Next 10 Years. Digital
  Investigation 7(S), 2010, pp. S64-S73.
- [Gladyshev2004] P. Gladyshev, A. Patel. Finite State Machine Approach to Digital Event
  Reconstruction. Digital Investigation 1(2), 2004, pp. 130-149.
- [Hargreaves2012] C. Hargreaves, J. Patterson. An Automated Timeline Reconstruction
  Approach for Digital Forensic Investigations. Digital Investigation 9(S), 2012,
  pp. S69-S79.
- [Harris2006] R. Harris. Arriving at an Anti-Forensics Consensus: Examining How to Define
  and Control the Anti-Forensics Problem. Digital Investigation 3(S), 2006, pp. 44-49.
- [Inglot2014] B. Inglot, L. Liu. Enhanced Timeline Analysis for Digital Forensic
  Investigations. Information Security Journal: A Global Perspective 23(1-2), 2014,
  pp. 32-44.
- [King2003] S. T. King, P. M. Chen. Backtracking Intrusions. SOSP 2003, pp. 223-236.
- [MuniswamyReddy2006] K.-K. Muniswamy-Reddy, D. A. Holland, U. Braun, M. Seltzer.
  Provenance-Aware Storage Systems. USENIX ATC 2006.
- [RFC5848] F. Miao, Y. Ma, J. Salowey. Signed Syslog Messages. RFC 5848, 2010.
- [Schatz2006] B. Schatz, G. Mohay, A. Clark. A Correlation Method for Establishing
  Provenance of Timestamps in Digital Evidence. Digital Investigation 3(S), 2006,
  pp. 98-107.
- [Schneier1999] B. Schneier, J. Kelsey. Secure Audit Logs to Support Computer Forensics.
  ACM TISSEC 2(2), 1999, pp. 159-176.
