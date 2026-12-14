"""Core enumerations for the L-FIRE evidence and reconstruction model."""
from __future__ import annotations

from enum import Enum


class SourceType(str, Enum):
    """A forensic artifact source family."""

    AUTH_LOG = "auth_log"
    AUDITD = "auditd"
    JOURNALD = "journald"
    SYSTEMD_UNIT = "systemd_unit"
    CRON = "cron"
    PASSWD = "passwd"
    SHADOW = "shadow"
    SUDOERS = "sudoers"
    FILESYSTEM_META = "filesystem_meta"
    UNKNOWN = "unknown"


class ClockDomain(str, Enum):
    """Clock domain associated with a timestamp.

    Local clocks may be skewed or manipulated.  UTC means the source recorded an
    absolute UTC timestamp (e.g. RFC3339 with Z or numeric unix epoch).
    """

    UTC = "utc"
    LOCAL_NAIVE = "local_naive"
    MONOTONIC = "monotonic"
    UNKNOWN = "unknown"


class IntegrityAnchor(str, Enum):
    """How (whether) an observation is anchored against pre-collection tampering.

    LOCAL_UNANCHORED: ordinary host-local file that local privileged users may
        rewrite.
    ACQUISITION_HASH_ONLY: the bytes were hashed at acquisition.  This proves
        integrity relative to acquisition, not authenticity before acquisition.
    CRYPTO_SEALED: the source carries a cryptographic seal created before
        acquisition (e.g. systemd-journald Forward Secure Sealing) that was
        verified during parsing.
    EXTERNAL_REMOTE: the record was collected off-host (e.g. forwarded syslog)
        and is not writable by the investigated host's attacker.
    IMMUTABLE_MEDIA: write-once media / externally signed archive.
    UNKNOWN: no anchor information available.
    """

    LOCAL_UNANCHORED = "local_unanchored"
    ACQUISITION_HASH_ONLY = "acquisition_hash_only"
    CRYPTO_SEALED = "crypto_sealed"
    EXTERNAL_REMOTE = "external_remote"
    IMMUTABLE_MEDIA = "immutable_media"
    UNKNOWN = "unknown"


class IntegrityStatus(str, Enum):
    """Acquisition/integrity status of a source or observation."""

    VERIFIED = "verified"
    ANCHORED = "anchored"
    POTENTIALLY_MANIPULABLE = "potentially_manipulable"
    UNKNOWN = "unknown"
    CONTRADICTORY = "contradictory"


class TrustClass(str, Enum):
    """Result of capability-aware assessment for a given attacker profile.

    MANDATORY evidence is treated as authentic and constrains every admissible
    reconstruction.  OPTIONAL evidence may support an event but cannot, on its
    own, force a conclusion, because the attacker could have forged or altered
    it under the current capability profile.
    """

    MANDATORY = "mandatory"
    OPTIONAL = "optional"


class CapabilityProfile(str, Enum):
    """Attacker capability profiles."""

    A0_UNPRIVILEGED = "A0"
    A1_SUDO = "A1"
    A2_ROOT = "A2"


class EventType(str, Enum):
    """Candidate event classes understood by L-FIRE."""

    AUTHENTICATION = "authentication"
    AUTH_FAILURE = "authentication_failure"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    COMMAND_EXECUTION = "command_execution"
    SERVICE_START = "service_start"
    SERVICE_INSTALL = "service_install"
    CRON_SCHEDULE = "cron_schedule"
    CRON_EXECUTION = "cron_execution"
    ACCOUNT_CHANGE = "account_change"
    FILE_MODIFICATION = "file_modification"
    LOG_TAMPERING = "log_tampering"
    SESSION = "session"
    GENERIC = "generic"


class ConstraintKind(str, Enum):
    """Kinds of documented constraints between event hypotheses."""

    TEMPORAL_ORDER = "temporal_order"
    TEMPORAL_INTERVAL = "temporal_interval"
    CAUSAL = "causal"
    EXCLUSION = "exclusion"
    SIMULTANEOUS = "simultaneous"


class RelClass(str, Enum):
    """Classification of a proposition under the current assumptions."""

    ENTAILED = "ENTAILED"
    POSSIBLE = "POSSIBLE"
    CONTRADICTED = "CONTRADICTED"
    UNSUPPORTED = "UNSUPPORTED"
    UNRESOLVED = "UNRESOLVED"
