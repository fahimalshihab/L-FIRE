"""Capability-aware evidence assessment.

The central modelling choice of L-FIRE is that an observation's *evidential
force* depends on the attacker's capability.  Evidence that the attacker could
not plausibly have rewritten under the assumed capability is treated as
MANDATORY; evidence the attacker could have rewritten is OPTIONAL.  Optional
evidence may support an event hypothesis, but it cannot by itself force a
conclusion, because the attacker could have fabricated or altered it.

This module deliberately separates "is it manipulable?" (capability semantics)
from "is it authentic?" (which is never proven by a local hash alone).
"""
from __future__ import annotations

from dataclasses import dataclass

from ..models import (
    CapabilityProfile,
    EvidenceAssessment,
    IntegrityAnchor,
    Observation,
    SourceType,
    TrustClass,
)

#: Anchors that survive an on-host attacker by construction.
STRONG_ANCHORS = frozenset(
    {
        IntegrityAnchor.CRYPTO_SEALED,
        IntegrityAnchor.EXTERNAL_REMOTE,
        IntegrityAnchor.IMMUTABLE_MEDIA,
    }
)

#: Source types writable by each local capability profile.  This encodes the
#: default threat model documented in docs/threat_model.md.  It can be overridden
#: by an explicit policy file for a given investigation.
DEFAULT_MANIPULABLE_BY: dict[SourceType, frozenset[CapabilityProfile]] = {
    SourceType.AUTH_LOG: frozenset({CapabilityProfile.A2_ROOT}),
    SourceType.AUDITD: frozenset({CapabilityProfile.A2_ROOT}),
    SourceType.JOURNALD: frozenset({CapabilityProfile.A2_ROOT}),
    SourceType.FILESYSTEM_META: frozenset({CapabilityProfile.A2_ROOT}),
    SourceType.SYSTEMD_UNIT: frozenset(
        {CapabilityProfile.A1_SUDO, CapabilityProfile.A2_ROOT}
    ),
    SourceType.CRON: frozenset(
        {CapabilityProfile.A1_SUDO, CapabilityProfile.A2_ROOT}
    ),
    SourceType.PASSWD: frozenset(
        {CapabilityProfile.A1_SUDO, CapabilityProfile.A2_ROOT}
    ),
    SourceType.SHADOW: frozenset({CapabilityProfile.A2_ROOT}),
    SourceType.SUDOERS: frozenset({CapabilityProfile.A2_ROOT}),
    SourceType.UNKNOWN: frozenset(
        {
            CapabilityProfile.A0_UNPRIVILEGED,
            CapabilityProfile.A1_SUDO,
            CapabilityProfile.A2_ROOT,
        }
    ),
}


#: Linux capabilities that, when held by the relevant owner/service, let the
#: holder bypass ordinary file permission checks.  Investigation policies may
#: extend this mapping for a specific host.
DEFAULT_CAPABILITY_PROFILES: dict[str, frozenset[CapabilityProfile]] = {
    "CAP_DAC_OVERRIDE": frozenset({CapabilityProfile.A2_ROOT}),
    "CAP_DAC_READ_SEARCH": frozenset({CapabilityProfile.A2_ROOT}),
    "CAP_LINUX_IMMUTABLE": frozenset({CapabilityProfile.A2_ROOT}),
    "CAP_SYS_ADMIN": frozenset({CapabilityProfile.A2_ROOT}),
}

_PRIVILEGED_GROUPS = frozenset({"root", "adm", "systemd-journal", "sudo", "wheel"})


@dataclass(frozen=True)
class CapabilityPolicy:
    """Investigation-specific capability policy."""

    manipulable_by: dict[SourceType, frozenset[CapabilityProfile]] = None  # type: ignore[assignment]
    #: If True, a sudo-capable attacker (A1) is modelled as able to
    #: non-interactively rewrite root-owned append-only telemetry as well.
    sudo_grants_root_telemetry: bool = False
    #: Integrity anchors are analyst-supplied assumptions.  Set False only for
    #: investigations where declared anchors themselves are not trusted.
    assume_anchors_honest: bool = True
    #: Root (with CAP_LINUX_IMMUTABLE) can normally clear immutable/append-only
    #: flags.  Set False to model a host/key arrangement where it cannot.
    root_can_clear_immutable: bool = True
    #: Extra Linux-capability -> profiles grants for a specific investigation.
    linux_capability_profiles: dict[str, frozenset[CapabilityProfile]] | None = None

    def table(self) -> dict[SourceType, frozenset[CapabilityProfile]]:
        base = dict(DEFAULT_MANIPULABLE_BY)
        if self.manipulable_by:
            base.update(self.manipulable_by)
        if self.sudo_grants_root_telemetry:
            for src in (SourceType.AUTH_LOG, SourceType.AUDITD, SourceType.JOURNALD):
                base[src] = base[src] | {CapabilityProfile.A1_SUDO}
        return base


def _user_path_rule(obs: Observation) -> bool:
    """True if the artifact is plausibly user-writable (affects A0)."""
    path = obs.provenance.artifact_path
    user_writable_prefixes = ("/home/", "/tmp/", "/var/tmp/", "/dev/shm/")
    if path.startswith(user_writable_prefixes):
        return True
    if "/var/spool/cron/crontabs/" in path and not path.endswith("/root"):
        return True
    if path.endswith(".bashrc") or path.endswith(".profile"):
        return True
    return False


def _assessment(obs: Observation, trust: TrustClass, reason: str) -> EvidenceAssessment:
    return EvidenceAssessment(
        observation_id=obs.observation_id,
        source_type=obs.source_type.value,
        integrity_anchor=obs.integrity_anchor.value,
        trust_class=trust.value,
        reason=reason,
    )


def _security_decision(obs: Observation, profile: CapabilityProfile,
                       policy: CapabilityPolicy) -> tuple[TrustClass, str] | None:
    """Decide from collected Linux security metadata, if it decides the case.

    Returns None when metadata is absent or inconclusive, in which case the
    caller falls back to the source-type table.  Strong-anchor handling is
    done by the caller.
    """
    sec = obs.provenance.security
    if sec is None:
        return None

    if sec.independent_anchor:
        if policy.assume_anchors_honest:
            return (TrustClass.MANDATORY,
                    f"independent anchor/collector declared for {obs.provenance.artifact_path}")
        return (TrustClass.OPTIONAL,
                "independent anchor declared but policy does not trust declared anchors")

    root_clears = profile == CapabilityProfile.A2_ROOT and policy.root_can_clear_immutable
    if sec.immutable and not root_clears:
        return (TrustClass.MANDATORY,
                f"{profile.value} cannot clear immutable flag on {obs.provenance.artifact_path}")
    if sec.append_only and not root_clears and not (
        profile == CapabilityProfile.A1_SUDO and policy.sudo_grants_root_telemetry
    ):
        return (TrustClass.MANDATORY,
                f"append-only telemetry at {obs.provenance.artifact_path} survives {profile.value}")

    grants = dict(DEFAULT_CAPABILITY_PROFILES)
    if policy.linux_capability_profiles:
        grants.update(policy.linux_capability_profiles)
    for cap in sec.linux_capabilities or []:
        key = cap.upper()
        profiles = grants.get(key)
        if profiles and profile in profiles:
            return (TrustClass.OPTIONAL,
                    f"{key} held for {obs.provenance.artifact_path} lets {profile.value} bypass write checks")

    mode = sec.mode or 0
    if mode & 0o002:
        return (TrustClass.OPTIONAL,
                f"world-writable mode {mode:#o} on {obs.provenance.artifact_path}")
    if sec.owner and sec.owner != "root" and profile == CapabilityProfile.A0_UNPRIVILEGED:
        if obs.user and sec.owner == obs.user:
            return (TrustClass.OPTIONAL,
                    f"{profile.value} controls its own artifact {obs.provenance.artifact_path}")
        if _user_path_rule(obs):
            return (TrustClass.OPTIONAL,
                    f"user-owned path {obs.provenance.artifact_path} is writable by {profile.value}")
    if (mode & 0o020) and sec.group in _PRIVILEGED_GROUPS and profile in (
        CapabilityProfile.A1_SUDO, CapabilityProfile.A2_ROOT
    ):
        return (TrustClass.OPTIONAL,
                f"group-writable mode {mode:#o} group={sec.group} on "
                f"{obs.provenance.artifact_path} is writable under {profile.value}")
    for acl in sec.acls or []:
        text = acl.lower()
        if ":w" in text or ":rw" in text or text.endswith(":write"):
            if profile == CapabilityProfile.A0_UNPRIVILEGED and obs.user and obs.user in text:
                return (TrustClass.OPTIONAL,
                        f"ACL grants write to {obs.user} on {obs.provenance.artifact_path}")
            if profile in (CapabilityProfile.A1_SUDO, CapabilityProfile.A2_ROOT):
                return (TrustClass.OPTIONAL,
                        f"ACL grants write on {obs.provenance.artifact_path}: {acl}")

    if sec.remote_forwarding and sec.independent_anchor:
        return (TrustClass.MANDATORY,
                f"records forwarded to an independent collector from {obs.provenance.artifact_path}")

    if sec.clock_set_capable and profile == CapabilityProfile.A2_ROOT:
        return (TrustClass.OPTIONAL,
                f"{profile.value} can set the clock, so timestamps at "
                f"{obs.provenance.artifact_path} are manipulable testimony")

    if sec.logging_service and profile == CapabilityProfile.A2_ROOT:
        return (TrustClass.OPTIONAL,
                f"local logging service {sec.logging_service} for "
                f"{obs.provenance.artifact_path} is root-compromisable under {profile.value}")

    return None


def assess_observation(
    obs: Observation,
    profile: CapabilityProfile,
    policy: CapabilityPolicy | None = None,
) -> EvidenceAssessment:
    """Assess one observation under a capability profile."""
    policy = policy or CapabilityPolicy()
    anchor = obs.integrity_anchor

    if anchor in STRONG_ANCHORS:
        if policy.assume_anchors_honest:
            return EvidenceAssessment(
                observation_id=obs.observation_id,
                source_type=obs.source_type.value,
                integrity_anchor=anchor.value,
                trust_class=TrustClass.MANDATORY.value,
                reason=f"strong integrity anchor ({anchor.value}) survives {profile.value}",
            )
        return EvidenceAssessment(
            observation_id=obs.observation_id,
            source_type=obs.source_type.value,
            integrity_anchor=anchor.value,
            trust_class=TrustClass.OPTIONAL.value,
            reason=(
                f"strong anchor ({anchor.value}) declared but policy does not "
                f"trust declared anchors for {obs.provenance.artifact_path}"
            ),
        )

    decided = _security_decision(obs, profile, policy)
    if decided is not None:
        trust, reason = decided
        return _assessment(obs, trust, reason)

    table = policy.table()
    sources = table.get(obs.source_type, table[SourceType.UNKNOWN])
    # A0 can additionally alter its own files regardless of source type.
    if profile == CapabilityProfile.A0_UNPRIVILEGED and _user_path_rule(obs):
        sources = sources | {CapabilityProfile.A0_UNPRIVILEGED}

    if profile in sources:
        return EvidenceAssessment(
            observation_id=obs.observation_id,
            source_type=obs.source_type.value,
            integrity_anchor=anchor.value,
            trust_class=TrustClass.OPTIONAL.value,
            reason=(
                f"{profile.value} can plausibly rewrite {obs.source_type.value} "
                f"at {obs.provenance.artifact_path}; treat as optional testimony"
            ),
        )

    reason = f"{profile.value} cannot plausibly rewrite {obs.source_type.value}"
    if anchor == IntegrityAnchor.ACQUISITION_HASH_ONLY:
        reason += "; acquisition hash protects bytes only after collection"
    return EvidenceAssessment(
        observation_id=obs.observation_id,
        source_type=obs.source_type.value,
        integrity_anchor=anchor.value,
        trust_class=TrustClass.MANDATORY.value,
        reason=reason,
    )


def assess_case(observations: list[Observation], profile: CapabilityProfile,
                policy: CapabilityPolicy | None = None) -> list[EvidenceAssessment]:
    return [assess_observation(o, profile, policy) for o in observations]
