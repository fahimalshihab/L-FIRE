"""Tests for artifact-security-aware capability assessment (model v2)."""
from __future__ import annotations

from lfire.evidence.capabilities import assess_observation, CapabilityPolicy
from lfire.models import (
    ArtifactSecurity,
    CapabilityProfile,
    IntegrityAnchor,
    SourceType,
    TrustClass,
)
from helpers import obs


def with_security(o, **kw):
    o.provenance.security = ArtifactSecurity(**kw)
    return o


def test_world_writable_artifact_is_optional_for_a0():
    o = with_security(obs("o1"), owner="root", mode=0o666)
    a = assess_observation(o, CapabilityProfile.A0_UNPRIVILEGED)
    assert a.trust_class == TrustClass.OPTIONAL.value
    assert "world-writable" in a.reason


def test_root_owned_log_is_mandatory_for_a1_but_optional_for_a2():
    o = with_security(obs("o1"), owner="root", group="adm", mode=0o640,
                      logging_service="rsyslog")
    assert assess_observation(o, CapabilityProfile.A1_SUDO).trust_class == TrustClass.MANDATORY.value
    assert assess_observation(o, CapabilityProfile.A2_ROOT).trust_class == TrustClass.OPTIONAL.value


def test_immutable_artifact_survives_a1_and_optional_for_clearing_root():
    o = with_security(obs("o1"), owner="root", mode=0o644, immutable=True)
    assert assess_observation(o, CapabilityProfile.A1_SUDO).trust_class == TrustClass.MANDATORY.value
    assert assess_observation(o, CapabilityProfile.A2_ROOT).trust_class == TrustClass.OPTIONAL.value
    strict = CapabilityPolicy(root_can_clear_immutable=False)
    assert assess_observation(o, CapabilityProfile.A2_ROOT, strict).trust_class == TrustClass.MANDATORY.value


def test_append_only_telemetry_survives_a1_by_default():
    o = with_security(obs("o1"), owner="root", mode=0o640, append_only=True,
                      logging_service="systemd-journald")
    assert assess_observation(o, CapabilityProfile.A1_SUDO).trust_class == TrustClass.MANDATORY.value
    policy = CapabilityPolicy(sudo_grants_root_telemetry=True)
    assert assess_observation(o, CapabilityProfile.A1_SUDO, policy).trust_class == TrustClass.OPTIONAL.value


def test_custom_linux_capability_policy():
    o = with_security(obs("o1"), owner="root", mode=0o600,
                      linux_capabilities=["CAP_DAC_OVERRIDE"])
    assert assess_observation(o, CapabilityProfile.A0_UNPRIVILEGED).trust_class == TrustClass.MANDATORY.value
    policy = CapabilityPolicy(linux_capability_profiles={
        "CAP_DAC_OVERRIDE": frozenset({CapabilityProfile.A0_UNPRIVILEGED,
                                       CapabilityProfile.A1_SUDO,
                                       CapabilityProfile.A2_ROOT})
    })
    assert assess_observation(o, CapabilityProfile.A0_UNPRIVILEGED, policy).trust_class == TrustClass.OPTIONAL.value


def test_independent_remote_collector_is_mandatory_without_strong_anchor_label():
    o = with_security(obs("o1"), owner="root", mode=0o640, remote_forwarding=True,
                      independent_anchor=True, logging_service="rsyslog")
    a = assess_observation(o, CapabilityProfile.A2_ROOT)
    assert a.trust_class == TrustClass.MANDATORY.value
    assert "independent" in a.reason


def test_declared_anchor_is_optional_when_policy_distrusts_anchors():
    o = obs("o1", anchor=IntegrityAnchor.EXTERNAL_REMOTE)
    policy = CapabilityPolicy(assume_anchors_honest=False)
    a = assess_observation(o, CapabilityProfile.A2_ROOT, policy)
    assert a.trust_class == TrustClass.OPTIONAL.value
    assert "does not trust" in a.reason


def test_unknown_security_falls_back_to_source_table():
    o = obs("o1", source_type=SourceType.UNKNOWN)
    for profile in CapabilityProfile:
        assert assess_observation(o, profile).trust_class == TrustClass.OPTIONAL.value


def test_clock_capability_makes_timestamps_optional_for_root():
    o = with_security(obs("o1"), owner="root", mode=0o600, clock_set_capable=True,
                      logging_service="auditd")
    # Even a root-owned audit record is optional testimony under A2 when the
    # attacker model includes clock control; A1 remains mandatory here.
    assert assess_observation(o, CapabilityProfile.A1_SUDO).trust_class == TrustClass.MANDATORY.value
    assert assess_observation(o, CapabilityProfile.A2_ROOT).trust_class == TrustClass.OPTIONAL.value
