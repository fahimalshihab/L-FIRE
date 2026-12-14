"""Unit tests for capability-aware evidence assessment and correlation."""
from __future__ import annotations

from lfire.evidence.capabilities import CapabilityPolicy, assess_observation
from lfire.evidence.correlation import CorrelationRules, build_events
from lfire.models import (
    CapabilityProfile,
    Case,
    IntegrityAnchor,
    SourceType,
    TrustClass,
)
from helpers import case, event, obs


def test_a0_local_log_is_trusted():
    a = assess_observation(obs("o1"), CapabilityProfile.A0_UNPRIVILEGED)
    assert a.trust_class == TrustClass.MANDATORY.value


def test_a2_local_log_is_optional():
    a = assess_observation(obs("o1"), CapabilityProfile.A2_ROOT)
    assert a.trust_class == TrustClass.OPTIONAL.value


def test_strong_anchor_survives_root():
    o = obs("o1", anchor=IntegrityAnchor.EXTERNAL_REMOTE)
    a = assess_observation(o, CapabilityProfile.A2_ROOT)
    assert a.trust_class == TrustClass.MANDATORY.value


def test_sealed_journal_survives_root():
    o = obs("o1", source_type=SourceType.JOURNALD, anchor=IntegrityAnchor.CRYPTO_SEALED)
    a = assess_observation(o, CapabilityProfile.A2_ROOT)
    assert a.trust_class == TrustClass.MANDATORY.value


def test_a0_user_crontab_is_optional():
    from lfire.models import Provenance

    o = obs("o1", source_type=SourceType.CRON)
    o.provenance = Provenance(evidence_source="x",
                              artifact_path="/var/spool/cron/crontabs/alice")
    a = assess_observation(o, CapabilityProfile.A0_UNPRIVILEGED)
    assert a.trust_class == TrustClass.OPTIONAL.value


def test_policy_override():
    policy = CapabilityPolicy(sudo_grants_root_telemetry=True)
    a = assess_observation(obs("o1"), CapabilityProfile.A1_SUDO, policy)
    assert a.trust_class == TrustClass.OPTIONAL.value


def test_correlation_links_priv_to_auth():
    o1 = obs("o1", lower=1_000, upper=2_000, hint="authentication")
    o2 = obs("o2", lower=3_000, upper=4_000, hint="privilege_escalation")
    c = Case(case_id="c", observations=[o1, o2])
    events, constraints = build_events(c)
    assert len(events) == 2
    assert len(constraints) == 1
    assert constraints[0].kind.value == "causal"
    assert constraints[0].documented_dependency is True
    # left is the dependent event (privilege escalation), right the prerequisite (auth)
    assert constraints[0].left.startswith("ev-001")
    assert constraints[0].right.startswith("ev-000")


def test_correlation_does_not_link_old_login_or_undated_state():
    # Login two hours before sudo: reused session/state, not a fresh auth event.
    o1 = obs("o1", lower=1_000, upper=2_000, hint="authentication")
    o2 = obs("o2", lower=7_201_000_000_000, upper=7_202_000_000_000,
             hint="privilege_escalation")
    c = Case(case_id="c", observations=[o1, o2])
    _, constraints = build_events(c)
    assert constraints == []


def test_correlation_undated_unit_and_crontab_are_not_prerequisite_events():
    unit = obs("o1", lower=None, upper=None, hint="service_install",
               source_type=SourceType.SYSTEMD_UNIT)
    start = obs("o2", lower=3_000, upper=4_000, hint="service_start",
                source_type=SourceType.JOURNALD)
    sched = obs("o3", lower=None, upper=None, hint="cron_schedule",
                source_type=SourceType.CRON)
    run = obs("o4", lower=5_000, upper=6_000, hint="cron_execution",
              source_type=SourceType.AUTH_LOG)
    c = Case(case_id="c", observations=[unit, start, sched, run])
    _, constraints = build_events(c)
    causal = [x for x in constraints if x.kind.value == "causal"]
    assert causal == []


def test_correlation_dedups_cross_source():
    o1 = obs("o1", lower=1_000, upper=2_000, hint="authentication", user="alice")
    o2 = obs("o2", lower=1_000, upper=2_000, hint="authentication", user="alice",
             source_type=SourceType.AUDITD)
    c = Case(case_id="c", observations=[o1, o2])
    events, _ = build_events(c)
    assert len(events) == 1
    assert set(events[0].supporting_observations) == {"o1", "o2"}
