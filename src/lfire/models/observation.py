"""Observation: an artifact recovered from the forensic image.

An observation is *not* proof that an event occurred.  It is a recovered record
with an explicit provenance and integrity status.  The evidence layer decides
how (and whether) an observation constrains event hypotheses.
"""
from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, Field

from .enums import ClockDomain, IntegrityAnchor, IntegrityStatus, SourceType


class ArtifactSecurity(BaseModel):
    """Linux security metadata for one artifact/source, when known.

    All fields are optional investigation assumptions.  Absence of metadata
    means the capability assessor falls back to the source-type policy table;
    it never proves that an artifact is trustworthy.
    """

    owner: Optional[str] = Field(default=None, description="File/service owner, e.g. root or alice")
    group: Optional[str] = Field(default=None, description="Owning group, e.g. adm or systemd-journal")
    mode: Optional[int] = Field(default=None, description="Permission bits as an integer, e.g. 0o640")
    acls: list[str] = Field(default_factory=list, description="ACL entries such as user:alice:rw-")
    linux_capabilities: list[str] = Field(
        default_factory=list, description="Relevant capabilities such as CAP_DAC_OVERRIDE"
    )
    immutable: bool = Field(default=False, description="chattr +i is set")
    append_only: bool = Field(default=False, description="chattr +a is set")
    logging_service: Optional[str] = Field(
        default=None, description="Producer such as systemd-journald, rsyslog, auditd, cron"
    )
    audit_enabled: Optional[bool] = Field(default=None, description="Whether auditd was configured/enabled")
    remote_forwarding: bool = Field(default=False, description="Records are forwarded off-host")
    independent_anchor: bool = Field(
        default=False,
        description="Collector/anchor is independent of the investigated host",
    )
    clock_set_capable: bool = Field(
        default=False, description="Profile/service can set the system clock (CAP_SYS_TIME)"
    )
    notes: list[str] = Field(default_factory=list)

    model_config = {"extra": "allow"}


class Provenance(BaseModel):
    """Where an observation came from and how it was handled."""

    evidence_source: str = Field(description="Logical source, e.g. 'rootfs:auth.log'")
    artifact_path: str = Field(description="Path inside the examined filesystem")
    byte_offset: Optional[int] = Field(default=None, description="Byte offset if known")
    line_number: Optional[int] = Field(default=None, description="1-based line number")
    source_hash: Optional[str] = Field(default=None, description="SHA-256 of the source bytes")
    collection_method: str = Field(default="offline-image-extraction")
    parser_name: str = Field(default="unknown")
    parser_version: str = Field(default="0.0.0")
    acquisition_id: Optional[str] = Field(default=None)
    #: Optional explicit authenticity scope. Records from the same file or
    #: logging source should share this value so that one manipulated source is
    #: not treated as several independent witnesses.
    authenticity_group: Optional[str] = Field(
        default=None,
        description="Shared authenticity scope; defaults to evidence_source|artifact_path",
    )
    security: Optional[ArtifactSecurity] = Field(
        default=None,
        description="Known Linux ownership/permission/capability metadata, if collected",
    )
    notes: list[str] = Field(default_factory=list)

    model_config = {"extra": "allow"}


class TimeInterval(BaseModel):
    """Inclusive lower/exclusive upper bound in UTC nanoseconds.

    ``lower_ns`` or ``upper_ns`` may be None when the timestamp is unknown.  The
    upper bound is exclusive so that second-resolution log lines map cleanly to
    ``[t, t + 1e9)``.  A ``None`` bound means the value is unconstrained and is
    handled explicitly by the reconstruction layer (it is never fabricated).
    """

    lower_ns: Optional[int] = None
    upper_ns: Optional[int] = None
    clock_domain: ClockDomain = ClockDomain.UNKNOWN
    estimated_skew_ns: int = 0

    def is_unknown(self) -> bool:
        return self.lower_ns is None and self.upper_ns is None

    def width_ns(self) -> Optional[int]:
        if self.lower_ns is None or self.upper_ns is None:
            return None
        return self.upper_ns - self.lower_ns


class Observation(BaseModel):
    """A normalized artifact record with full provenance."""

    observation_id: str
    case_id: str = "case"
    source_type: SourceType = SourceType.UNKNOWN
    provenance: Provenance
    raw: str = Field(description="Original record text, preserved verbatim")
    normalized: dict[str, Any] = Field(default_factory=dict)
    timestamp: TimeInterval = Field(default_factory=TimeInterval)
    integrity_anchor: IntegrityAnchor = IntegrityAnchor.LOCAL_UNANCHORED
    integrity_status: IntegrityStatus = IntegrityStatus.UNKNOWN
    user: Optional[str] = None
    host: Optional[str] = None
    process: Optional[str] = None
    message: Optional[str] = None
    authentic_hint: Optional[bool] = Field(
        default=None,
        description="Optional external hint (e.g. seal verification); not proof by itself.",
    )

    model_config = {"extra": "allow"}

    def label(self) -> str:
        return f"{self.source_type.value}@{self.provenance.artifact_path}:{self.provenance.line_number or '?'}"
