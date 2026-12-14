"""Constraint-based reconstruction engine built on Z3.

Semantics v2
------------
Every event hypothesis ``e`` has a Boolean existence variable ``E_e`` and an
integer time variable ``T_e`` in UTC nanoseconds.  Every observation ``o`` has
an authenticity Boolean ``A_g`` shared by all records from the same declared
authenticity group (by default the evidence source plus artifact path).

An event is not a historical fact merely because a parser emitted a candidate.
The model distinguishes:

* direct support: a mandatory observation is unconditionally supporting; an
  optional observation supports the event only when its authenticity Boolean is
  true;
* derived support: a documented causal prerequisite or an ``e requires r``
  dependency can support the prerequisite when the dependent event exists.

The support requirement ``E_e -> Support(e)`` is enabled in the trusted and
admissible models.  A separate relaxed model disables only this requirement so
the engine can tell "trusted evidence excludes the event" from "no surviving
support exists".

Optional testimony is never treated as false by default.  The trusted model
sets optional authenticity Booleans false (so optional records cannot force a
fact); the admissible model leaves them free (so optional records can support a
possible conclusion).  The engine reports UNSUPPORTED rather than
CONTRADICTED when an event has no surviving support and trusted evidence does
not affirmatively exclude it.
"""
from __future__ import annotations

import time as _time
from dataclasses import dataclass, field

import z3

from ..evidence.capabilities import CapabilityPolicy, assess_observation
from ..models import (
    CapabilityProfile,
    Case,
    Constraint,
    ConstraintKind,
    Contradiction,
    EventType,
    EvidenceAssessment,
    PropositionResult,
    RelClass,
    ReconstructionResult,
    TrustClass,
)

MIN_NS = 0
MAX_NS = 2**63 - 1


def _safe(name: str) -> str:
    return "".join(c if c.isalnum() or c == "_" else "_" for c in name)


@dataclass
class _Proposition:
    kind: str
    subject: list[str]
    text: str
    expr: z3.BoolRef
    guard: z3.BoolRef | None = None
    trusted_expr: z3.BoolRef | None = None


@dataclass
class _Build:
    solver: z3.Solver
    exists: dict[str, z3.BoolRef] = field(default_factory=dict)
    times: dict[str, z3.ArithRef] = field(default_factory=dict)
    auth: dict[str, z3.BoolRef] = field(default_factory=dict)  # observation -> group Bool
    auth_groups: dict[str, z3.BoolRef] = field(default_factory=dict)
    auth_group_of: dict[str, str] = field(default_factory=dict)
    support: dict[str, z3.BoolRef] = field(default_factory=dict)
    mandatory_obs: list[str] = field(default_factory=list)
    optional_obs: list[str] = field(default_factory=list)
    tracked: dict[str, str] = field(default_factory=dict)  # z3 name -> human id
    constraint_names: dict[str, list[str]] = field(default_factory=dict)
    support_enabled: z3.BoolRef = field(default_factory=lambda: z3.Bool("SUPPORT_ENABLED"))


class ReconstructionEngine:
    """Capability-aware SMT reconstruction engine."""

    def __init__(
        self,
        case: Case,
        policy: CapabilityPolicy | None = None,
        timeout_ms: int = 10_000,
    ) -> None:
        self.case = case
        self.policy = policy or CapabilityPolicy()
        self.profile = case.profile
        self.timeout_ms = timeout_ms
        self.build = _Build(solver=z3.Solver())
        self.build.solver.set(timeout=timeout_ms)
        self.assessments: list[EvidenceAssessment] = []
        self.notes: list[str] = []
        self.optional_conflicts: list[Contradiction] = []
        self._assessed: dict[str, EvidenceAssessment] = {}
        self._built = False
        self._mandatory_consistent: bool | None = None
        self._unsat_core: list[str] = []
        self._elapsed = 0.0
        self._derived_parents: dict[str, list[str]] = {}

    # ------------------------------------------------------------------ build
    def _auth_key(self, obs) -> str:
        explicit = getattr(obs.provenance, "authenticity_group", None)
        if explicit:
            return explicit
        return f"{obs.provenance.evidence_source}|{obs.provenance.artifact_path}"

    def build_model(self) -> "_Build":
        if self._built:
            return self.build
        b = self.build
        case = self.case
        obs_index = case.observation_index()

        # Assess observations and create source-scoped authenticity variables.
        for obs in case.observations:
            a = assess_observation(obs, self.profile, self.policy)
            self.assessments.append(a)
            self._assessed[obs.observation_id] = a
            key = self._auth_key(obs)
            b.auth_group_of[obs.observation_id] = key
            if key not in b.auth_groups:
                b.auth_groups[key] = z3.Bool(f"A_g_{_safe(key)}")
            b.auth[obs.observation_id] = b.auth_groups[key]

        # Event variables.
        for ev in case.events:
            b.exists[ev.event_id] = z3.Bool(f"E_{_safe(ev.event_id)}")
            t = z3.Int(f"T_{_safe(ev.event_id)}")
            b.times[ev.event_id] = t
            b.solver.add(t >= MIN_NS, t <= MAX_NS)

        # Declared event intervals and exclusions (analyst assumptions).
        for ev in case.events:
            ev_time = ev.time
            if ev_time.lower_ns is not None:
                b.solver.add(b.times[ev.event_id] >= ev_time.lower_ns)
            if ev_time.upper_ns is not None:
                b.solver.add(b.times[ev.event_id] < ev_time.upper_ns)
            if ev.excluded:
                name = f"excl_{_safe(ev.event_id)}"
                b.solver.assert_and_track(z3.Not(b.exists[ev.event_id]), name)
                b.tracked[name] = ev.event_id

        # Direct observation support.
        direct_terms: dict[str, list[z3.BoolRef]] = {ev.event_id: [] for ev in case.events}
        for ev in case.events:
            for oid in ev.supporting_observations:
                obs = obs_index.get(oid)
                if obs is None:
                    self.notes.append(
                        f"event {ev.event_id} references missing observation {oid}"
                    )
                    continue
                a = self._assessed[oid]
                lower = obs.timestamp.lower_ns
                upper = obs.timestamp.upper_ns
                conj = [b.exists[ev.event_id]]
                if lower is not None:
                    conj.append(b.times[ev.event_id] >= lower)
                if upper is not None:
                    conj.append(b.times[ev.event_id] < upper)
                body = z3.And(*conj)
                if a.trust_class == TrustClass.MANDATORY.value:
                    name = f"obs_{_safe(oid)}"
                    b.solver.assert_and_track(body, name)
                    b.tracked[name] = oid
                    b.mandatory_obs.append(oid)
                    direct_terms[ev.event_id].append(z3.BoolVal(True))
                else:
                    name = f"opt_{_safe(oid)}"
                    b.solver.assert_and_track(z3.Implies(b.auth[oid], body), name)
                    b.tracked[name] = oid
                    b.optional_obs.append(oid)
                    direct_terms[ev.event_id].append(b.auth[oid])

        # Derived support from documented dependencies.  For a causal constraint
        # left -> right, left is the dependent and right the prerequisite; if
        # left exists, its documented prerequisite is supported by it.
        self._derived_parents = {ev.event_id: [] for ev in case.events}
        for ev in case.events:
            for req in ev.requires:
                if req in b.exists:
                    self._derived_parents.setdefault(req, []).append(ev.event_id)
        for c in case.constraints:
            if (c.kind == ConstraintKind.CAUSAL and c.documented_dependency
                    and c.left in b.exists and c.right in b.exists):
                self._derived_parents.setdefault(c.right, []).append(c.left)

        # Support expression per event: direct support OR grounded derived
        # support.  A derived term is the existence of a directly supported
        # dependent reachable from this event through documented dependencies.
        # Reachability is computed over simple paths (visited set), so a cycle
        # with no direct observation cannot ground itself.
        def grounded_derived_terms(root: str) -> list[z3.BoolRef]:
            terms: list[z3.BoolRef] = []
            seen = {root}
            stack = [root]
            reached_direct: list[str] = []
            while stack:
                node = stack.pop()
                for dep in self._derived_parents.get(node, []):
                    if dep in seen:
                        continue
                    seen.add(dep)
                    if direct_terms.get(dep):
                        reached_direct.append(dep)
                    stack.append(dep)
            for dep in reached_direct:
                terms.append(b.exists[dep])
            return terms

        for ev in case.events:
            terms = list(direct_terms.get(ev.event_id, []))
            terms.extend(grounded_derived_terms(ev.event_id))
            b.support[ev.event_id] = z3.Or(*terms) if terms else z3.BoolVal(False)

        # The support requirement is controlled by SUPPORT_ENABLED.  The relaxed
        # model disables only this requirement, never evidence or constraints.
        for ev in case.events:
            name = f"supp_{_safe(ev.event_id)}"
            b.solver.assert_and_track(
                z3.Implies(b.support_enabled,
                           z3.Implies(b.exists[ev.event_id], b.support[ev.event_id])),
                name,
            )
            b.tracked[name] = ev.event_id

        # Event dependencies.
        for ev in case.events:
            for req in ev.requires:
                if req in b.exists:
                    name = f"req_{_safe(ev.event_id)}_{_safe(req)}"
                    b.solver.assert_and_track(
                        z3.Implies(b.exists[ev.event_id], b.exists[req]), name
                    )
                    b.tracked[name] = ev.event_id

        # Documented temporal/causal constraints.
        for c in case.constraints:
            self._add_constraint(b, c)

        self._built = True
        return b

    def _add_constraint(self, b: _Build, c: Constraint) -> None:
        if c.left not in b.exists or c.right not in b.exists:
            self.notes.append(
                f"constraint {c.constraint_id} references unknown event; skipped"
            )
            return
        el, er = b.exists[c.left], b.exists[c.right]
        tl, tr = b.times[c.left], b.times[c.right]
        co = z3.And(el, er)
        cond = None
        if c.kind == ConstraintKind.TEMPORAL_ORDER:
            cond = tl < tr if c.strict else tl <= tr
        elif c.kind == ConstraintKind.SIMULTANEOUS:
            cond = tl == tr
        elif c.kind == ConstraintKind.EXCLUSION:
            cond = z3.Not(co)
        elif c.kind == ConstraintKind.CAUSAL:
            if not c.documented_dependency:
                self.notes.append(
                    f"causal constraint {c.constraint_id} lacks a documented "
                    "dependency and was not asserted (temporal proximity is not causation)"
                )
                return
            name = f"causal_{_safe(c.constraint_id)}"
            b.solver.assert_and_track(z3.Implies(el, er), name)
            b.tracked[name] = c.constraint_id
            cond = tr < tl if c.strict else tr <= tl
        elif c.kind == ConstraintKind.TEMPORAL_INTERVAL:
            cond = tl <= tr
        if cond is None:
            return
        name = f"con_{_safe(c.constraint_id)}"
        expr = cond if c.kind == ConstraintKind.EXCLUSION else z3.Implies(co, cond)
        b.solver.assert_and_track(expr, name)
        b.tracked[name] = c.constraint_id
        b.constraint_names[c.constraint_id] = [name]

    # --------------------------------------------------------------- solvers
    def _mandatory_unsat_core(self) -> tuple[bool, list[str]]:
        self.build_model()
        b = self.build
        b.solver.set(unsat_core=True)
        b.solver.push()
        try:
            b.solver.add(b.support_enabled)
            for g in b.auth_groups.values():
                b.solver.add(z3.Not(g))
            r = b.solver.check()
            core: list[str] = []
            if r == z3.unsat:
                for n in b.solver.unsat_core():
                    core.append(b.tracked.get(str(n), str(n)))
        finally:
            b.solver.pop()
        return (r == z3.unsat, core)

    def _is_mandatory_consistent(self) -> bool:
        if self._mandatory_consistent is None:
            is_unsat, core = self._mandatory_unsat_core()
            self._unsat_core = core
            self._mandatory_consistent = not is_unsat
        return self._mandatory_consistent

    def _check(
        self,
        expr: z3.BoolRef | None = None,
        force_optional: bool | None = None,
        support: bool = True,
    ) -> str:
        """Check the model with optional authenticity and support control."""
        self.build_model()
        b = self.build
        b.solver.push()
        try:
            b.solver.add(b.support_enabled if support else z3.Not(b.support_enabled))
            if force_optional is True:
                for g in b.auth_groups.values():
                    b.solver.add(g)
            elif force_optional is False:
                for g in b.auth_groups.values():
                    b.solver.add(z3.Not(g))
            if expr is not None:
                b.solver.add(expr)
            r = b.solver.check()
        except z3.Z3Exception as exc:  # pragma: no cover - defensive
            self.notes.append(f"z3 exception: {exc}")
            b.solver.pop()
            return "unknown"
        b.solver.pop()
        return str(r)

    def _mandatory_check(self, expr: z3.BoolRef | None = None) -> str:
        return self._check(expr, force_optional=False, support=True)

    def _relaxed_mandatory_check(self, expr: z3.BoolRef | None = None) -> str:
        return self._check(expr, force_optional=False, support=False)

    def _full_check(self, expr: z3.BoolRef | None = None) -> str:
        return self._check(expr, force_optional=None, support=True)

    # ---------------------------------------------------------- propositions
    def existence_proposition(self, event_id: str) -> _Proposition:
        self.build_model()
        b = self.build
        e = b.exists[event_id]
        return _Proposition("existence", [event_id], f"exists({event_id})", e)

    def order_proposition(self, left: str, right: str, strict: bool = True) -> _Proposition:
        self.build_model()
        b = self.build
        guard = z3.And(b.exists[left], b.exists[right])
        rel = b.times[left] < b.times[right] if strict else b.times[left] <= b.times[right]
        op = "<" if strict else "<="
        return _Proposition(
            "ordering",
            [left, right],
            f"{left} {op} {right}",
            z3.And(guard, rel),
            guard=guard,
            trusted_expr=rel,
        )

    def causal_proposition(self, left: str, right: str) -> _Proposition:
        self.build_model()
        b = self.build
        guard = b.exists[left]
        return _Proposition(
            "causation",
            [left, right],
            f"{left} causes {right}",
            z3.And(guard, b.exists[right]),
            guard=guard,
        )

    def classify(self, prop: _Proposition) -> PropositionResult:
        self.build_model()
        start = _time.perf_counter()
        if not self._is_mandatory_consistent():
            return PropositionResult(
                proposition=prop.text,
                kind=prop.kind,
                subject=prop.subject,
                classification=RelClass.UNRESOLVED,
                detail="trusted constraint set is inconsistent; no timeline is asserted",
                solver_result="base-unsat",
            )

        if prop.kind == "existence":
            result = self._classify_existence(prop)
        elif prop.kind == "ordering":
            result = self._classify_ordering(prop)
        elif prop.kind == "causation":
            result = self._classify_causation(prop)
        else:
            result = self._classify_generic(prop)
        if not result.supporting and prop.kind in {"ordering", "causation"}:
            seen: list[str] = []
            for eid in prop.subject:
                for oid in self._support(eid):
                    if oid not in seen:
                        seen.append(oid)
            result.supporting = seen
        result.detail = (result.detail + f" [{_time.perf_counter() - start:.3f}s]").strip()
        return result

    def _classify_existence(self, prop: _Proposition) -> PropositionResult:
        e = prop.expr
        entailed = self._mandatory_check(z3.Not(e))
        if entailed == "unknown":
            return PropositionResult(
                proposition=prop.text, kind="existence", subject=prop.subject,
                classification=RelClass.UNRESOLVED, detail="solver unknown/timeout",
                solver_result="unknown",
            )
        if entailed == "unsat":
            return PropositionResult(
                proposition=prop.text, kind="existence", subject=prop.subject,
                classification=RelClass.ENTAILED,
                detail="trusted evidence forces the event's existence",
                solver_result="mandatory-entails", supporting=self._support(prop.subject[0]),
            )
        excluded = self._relaxed_mandatory_check(e)
        if excluded == "unknown":
            return PropositionResult(
                proposition=prop.text, kind="existence", subject=prop.subject,
                classification=RelClass.UNRESOLVED, detail="solver unknown/timeout",
                solver_result="unknown",
            )
        if excluded == "unsat":
            return PropositionResult(
                proposition=prop.text, kind="existence", subject=prop.subject,
                classification=RelClass.CONTRADICTED,
                detail="trusted evidence affirmatively excludes the event",
                solver_result="mandatory-excludes",
            )
        full = self._full_check(e)
        if full == "sat":
            optional = self._optional_support(prop.subject[0])
            detail = "no trusted entailment"
            if optional:
                detail += "; supported only by manipulative/optional testimony"
            return PropositionResult(
                proposition=prop.text, kind="existence", subject=prop.subject,
                classification=RelClass.POSSIBLE, detail=detail,
                solver_result="admissible-possible", supporting=self._support(prop.subject[0]),
            )
        if full == "unknown":
            return PropositionResult(
                proposition=prop.text, kind="existence", subject=prop.subject,
                classification=RelClass.UNRESOLVED, detail="solver unknown/timeout",
                solver_result="unknown",
            )
        return PropositionResult(
            proposition=prop.text, kind="existence", subject=prop.subject,
            classification=RelClass.UNSUPPORTED,
            detail="no surviving support under any admissible interpretation",
            solver_result="unsupported",
        )

    def _classify_ordering(self, prop: _Proposition) -> PropositionResult:
        guard, rel = prop.guard, prop.trusted_expr
        assert guard is not None and rel is not None
        trusted_coexist = self._mandatory_check(guard)
        if trusted_coexist == "unknown":
            return PropositionResult(
                proposition=prop.text, kind="ordering", subject=prop.subject,
                classification=RelClass.UNRESOLVED, detail="solver unknown/timeout",
                solver_result="unknown",
            )
        if trusted_coexist == "unsat":
            relaxed = self._relaxed_mandatory_check(guard)
            if relaxed == "unknown":
                return PropositionResult(
                    proposition=prop.text, kind="ordering", subject=prop.subject,
                    classification=RelClass.UNRESOLVED, detail="solver unknown/timeout",
                    solver_result="unknown",
                )
            if relaxed == "unsat":
                return PropositionResult(
                    proposition=prop.text, kind="ordering", subject=prop.subject,
                    classification=RelClass.CONTRADICTED,
                    detail="trusted evidence excludes co-existence of the two events",
                    solver_result="coexistence-trusted-unsat",
                )
            admissible = self._full_check(guard)
            if admissible == "sat":
                return PropositionResult(
                    proposition=prop.text, kind="ordering", subject=prop.subject,
                    classification=RelClass.POSSIBLE,
                    detail="co-existence is only supported by optional testimony",
                    solver_result="optional-coexistence",
                )
            if admissible == "unknown":
                return PropositionResult(
                    proposition=prop.text, kind="ordering", subject=prop.subject,
                    classification=RelClass.UNRESOLVED, detail="solver unknown/timeout",
                    solver_result="unknown",
                )
            return PropositionResult(
                proposition=prop.text, kind="ordering", subject=prop.subject,
                classification=RelClass.UNSUPPORTED,
                detail="the two events have no surviving admissible support",
                solver_result="coexistence-unsupported",
            )

        if self._mandatory_check(z3.And(guard, z3.Not(rel))) == "unsat":
            return PropositionResult(
                proposition=prop.text, kind="ordering", subject=prop.subject,
                classification=RelClass.ENTAILED,
                detail="trusted intervals force this ordering whenever both events exist",
                solver_result="mandatory-entails",
            )
        if self._mandatory_check(z3.And(guard, rel)) == "unsat":
            return PropositionResult(
                proposition=prop.text, kind="ordering", subject=prop.subject,
                classification=RelClass.CONTRADICTED,
                detail="trusted evidence forces the opposite ordering",
                solver_result="mandatory-excludes",
            )
        fwd = self._full_check(z3.And(guard, rel))
        rev = self._full_check(z3.And(guard, z3.Not(rel)))
        if fwd == "unknown" or rev == "unknown":
            return PropositionResult(
                proposition=prop.text, kind="ordering", subject=prop.subject,
                classification=RelClass.UNRESOLVED, detail="solver unknown/timeout",
                solver_result="unknown",
            )
        if fwd == "sat" and rev == "sat":
            return PropositionResult(
                proposition=prop.text, kind="ordering", subject=prop.subject,
                classification=RelClass.POSSIBLE,
                detail="both orderings are admissible; the trusted evidence is ambiguous",
                solver_result="ordering-ambiguous",
            )
        if fwd == "sat":
            return PropositionResult(
                proposition=prop.text, kind="ordering", subject=prop.subject,
                classification=RelClass.POSSIBLE,
                detail="this ordering is admissible but not trusted-entailed",
                solver_result="admissible-one-way",
            )
        if rev == "sat":
            return PropositionResult(
                proposition=prop.text, kind="ordering", subject=prop.subject,
                classification=RelClass.CONTRADICTED,
                detail="trusted evidence forces the opposite ordering",
                solver_result="opposite-only",
            )
        return PropositionResult(
            proposition=prop.text, kind="ordering", subject=prop.subject,
            classification=RelClass.UNSUPPORTED,
            detail="neither ordering has surviving support",
            solver_result="unsupported",
        )

    def _classify_causation(self, prop: _Proposition) -> PropositionResult:
        documented = any(
            c.kind == ConstraintKind.CAUSAL
            and c.documented_dependency
            and c.left == prop.subject[0]
            and c.right == prop.subject[1]
            for c in self.case.constraints
        )
        if not documented:
            return PropositionResult(
                proposition=prop.text, kind="causation", subject=prop.subject,
                classification=RelClass.UNRESOLVED,
                detail="no documented technical dependency; causal claim not asserted",
                solver_result="undocumented",
            )
        excluded = self._relaxed_mandatory_check(prop.expr)
        if excluded == "unknown":
            return PropositionResult(
                proposition=prop.text, kind="causation", subject=prop.subject,
                classification=RelClass.UNRESOLVED, detail="solver unknown/timeout",
                solver_result="unknown",
            )
        if excluded == "unsat":
            return PropositionResult(
                proposition=prop.text, kind="causation", subject=prop.subject,
                classification=RelClass.CONTRADICTED,
                detail="trusted constraints exclude the documented dependency",
                solver_result="mandatory-excludes",
            )
        if self._mandatory_check(z3.Not(prop.expr)) == "unsat":
            return PropositionResult(
                proposition=prop.text, kind="causation", subject=prop.subject,
                classification=RelClass.ENTAILED,
                detail="documented dependency and trusted evidence entail causation",
                solver_result="mandatory-entails",
            )
        if self._full_check(prop.expr) == "sat":
            return PropositionResult(
                proposition=prop.text, kind="causation", subject=prop.subject,
                classification=RelClass.POSSIBLE,
                detail="causal dependency is documented but the antecedent is optional",
                solver_result="admissible-possible",
            )
        return PropositionResult(
            proposition=prop.text, kind="causation", subject=prop.subject,
            classification=RelClass.UNSUPPORTED,
            detail="no surviving support for the causal pair",
            solver_result="unsupported",
        )

    def _classify_generic(self, prop: _Proposition) -> PropositionResult:
        excluded = self._relaxed_mandatory_check(prop.expr)
        if excluded == "unsat":
            return PropositionResult(
                proposition=prop.text, kind=prop.kind, subject=prop.subject,
                classification=RelClass.CONTRADICTED, solver_result="mandatory-excludes",
            )
        if self._mandatory_check(z3.Not(prop.expr)) == "unsat":
            return PropositionResult(
                proposition=prop.text, kind=prop.kind, subject=prop.subject,
                classification=RelClass.ENTAILED, solver_result="mandatory-entails",
            )
        if self._full_check(prop.expr) == "sat":
            return PropositionResult(
                proposition=prop.text, kind=prop.kind, subject=prop.subject,
                classification=RelClass.POSSIBLE, solver_result="admissible-possible",
            )
        return PropositionResult(
            proposition=prop.text, kind=prop.kind, subject=prop.subject,
            classification=RelClass.UNSUPPORTED, solver_result="unsupported",
        )

    # -------------------------------------------------------------- helpers
    def _support(self, event_id: str, seen: set[str] | None = None) -> list[str]:
        """Direct and derived supporting observations, cycle-safe."""
        seen = seen or set()
        if event_id in seen:
            return []
        seen.add(event_id)
        ev = self.case.event_index().get(event_id)
        out: list[str] = []
        if ev:
            for oid in ev.supporting_observations:
                if oid not in out:
                    out.append(oid)
        for parent in self._derived_parents.get(event_id, []):
            for oid in self._support(parent, seen):
                if oid not in out:
                    out.append(oid)
        return out

    def _optional_support(self, event_id: str) -> list[str]:
        return [o for o in self._support(event_id)
                if self._assessed.get(o)
                and self._assessed[o].trust_class == TrustClass.OPTIONAL.value]

    def _detect_optional_conflicts(self) -> None:
        self.build_model()
        b = self.build
        if not b.auth_groups:
            return
        b.solver.set(unsat_core=True)
        b.solver.push()
        auth_names: dict[str, str] = {}
        try:
            b.solver.add(b.support_enabled)
            for key, var in b.auth_groups.items():
                name = f"auth_{_safe(key)}"
                b.solver.assert_and_track(var, name)
                auth_names[name] = key
            r = b.solver.check()
            if r == z3.unsat:
                core = [b.tracked.get(str(n), str(n)) for n in b.solver.unsat_core()]
                obs_ids: list[str] = []
                groups: list[str] = []
                for n in b.solver.unsat_core():
                    raw = str(n)
                    if raw in auth_names:
                        groups.append(auth_names[raw])
                    mapped = b.tracked.get(raw)
                    if mapped in self._assessed and mapped not in obs_ids:
                        obs_ids.append(mapped)
                self.optional_conflicts.append(
                    Contradiction(
                        contradiction_id="optional-conflict-1",
                        description=(
                            "the optional (manipulable) sources cannot all be authentic "
                            "simultaneously; at least one has been altered or forged"
                        ),
                        observation_ids=obs_ids,
                        authenticity_groups=groups,
                        unsat_core=core,
                        core_is_minimal=False,
                    )
                )
        finally:
            b.solver.pop()

    # ----------------------------------------------------------------- run
    def run(
        self,
        propositions: list[_Proposition] | None = None,
        order_pairs: list[tuple[str, str]] | None = None,
        include_all_orders: bool = True,
        existence_ids: list[str] | None = None,
    ) -> ReconstructionResult:
        start = _time.perf_counter()
        self.build_model()
        self._is_mandatory_consistent()
        self._detect_optional_conflicts()

        props: list[_Proposition] = []
        ev_ids = existence_ids if existence_ids is not None else [e.event_id for e in self.case.events]
        for eid in ev_ids:
            if eid in self.build.exists:
                props.append(self.existence_proposition(eid))

        pairs: list[tuple[str, str]] = list(order_pairs or [])
        if include_all_orders:
            ids = [e.event_id for e in self.case.events if e.event_id in self.build.exists]
            for i in range(len(ids)):
                for j in range(i + 1, len(ids)):
                    if (ids[i], ids[j]) not in pairs:
                        pairs.append((ids[i], ids[j]))
        for left, right in pairs:
            if left in self.build.exists and right in self.build.exists:
                props.append(self.order_proposition(left, right))

        results = [self.classify(p) for p in props]

        contradictions: list[Contradiction] = []
        if not self._mandatory_consistent:
            obs_ids = [c for c in self._unsat_core if c in self._assessed]
            cons_ids = [c for c in self._unsat_core
                        if c in {x.constraint_id for x in self.case.constraints}]
            event_ids = [c for c in self._unsat_core
                         if c in {x.event_id for x in self.case.events}]
            contradictions.append(
                Contradiction(
                    contradiction_id="trusted-conflict-1",
                    description=(
                        "the trusted (mandatory) constraint set is unsatisfiable; "
                        "the reported core is sufficient but is not claimed minimal"
                    ),
                    constraint_ids=cons_ids,
                    observation_ids=obs_ids,
                    event_ids=event_ids,
                    unsat_core=self._unsat_core,
                    core_is_minimal=False,
                )
            )

        self._elapsed = _time.perf_counter() - start
        counts = {k.value: 0 for k in RelClass}
        for r in results:
            counts[r.classification.value] += 1
        stats = {
            "observations": len(self.case.observations),
            "events": len(self.case.events),
            "constraints": len(self.case.constraints),
            "mandatory_observations": len(self.build.mandatory_obs),
            "optional_observations": len(self.build.optional_obs),
            "authenticity_groups": len(self.build.auth_groups),
            "propositions": len(results),
            "classification_counts": counts,
            "conflicts": len(contradictions),
            "optional_conflicts": len(self.optional_conflicts),
        }
        return ReconstructionResult(
            case_id=self.case.case_id,
            profile=self.profile,
            base_consistent=self._mandatory_consistent,
            assessments=self.assessments,
            propositions=results,
            contradictions=contradictions,
            optional_conflicts=self.optional_conflicts,
            statistics=stats,
            solver_statistics={"elapsed_seconds": round(self._elapsed, 6)},
            notes=self.notes,
        )
