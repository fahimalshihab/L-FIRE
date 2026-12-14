"""Base parser utilities shared by all artifact parsers."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Optional

from ..models import (
    ClockDomain,
    IntegrityAnchor,
    IntegrityStatus,
    Observation,
    Provenance,
    SourceType,
    TimeInterval,
)

PARSER_VERSION = "1.0.0"


@dataclass
class ParseContext:
    case_id: str = "case"
    assume_year: int = 2026
    clock_domain: ClockDomain = ClockDomain.LOCAL_NAIVE
    integrity_anchor: IntegrityAnchor = IntegrityAnchor.LOCAL_UNANCHORED
    acquisition_id: Optional[str] = None
    source_hash: Optional[str] = None
    collection_method: str = "offline-image-extraction"
    extra: dict = field(default_factory=dict)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def make_observation(
    *,
    case_id: str,
    source_type: SourceType,
    artifact_path: str,
    line_number: Optional[int],
    raw: str,
    normalized: dict,
    timestamp: TimeInterval,
    parser_name: str,
    ctx: ParseContext,
    evidence_source: Optional[str] = None,
    user: Optional[str] = None,
    host: Optional[str] = None,
    process: Optional[str] = None,
    message: Optional[str] = None,
    byte_offset: Optional[int] = None,
    integrity_anchor: Optional[IntegrityAnchor] = None,
) -> Observation:
    anchor = integrity_anchor or ctx.integrity_anchor
    status = (
        IntegrityStatus.ANCHORED
        if anchor in (IntegrityAnchor.CRYPTO_SEALED, IntegrityAnchor.EXTERNAL_REMOTE,
                      IntegrityAnchor.IMMUTABLE_MEDIA)
        else IntegrityStatus.POTENTIALLY_MANIPULABLE
    )
    digest = sha256_text(raw)
    oid = f"obs-{digest[:12]}"
    return Observation(
        observation_id=oid,
        case_id=case_id,
        source_type=source_type,
        provenance=Provenance(
            evidence_source=evidence_source or f"rootfs:{artifact_path}",
            artifact_path=artifact_path,
            line_number=line_number,
            byte_offset=byte_offset,
            source_hash=ctx.source_hash,
            collection_method=ctx.collection_method,
            parser_name=parser_name,
            parser_version=PARSER_VERSION,
            acquisition_id=ctx.acquisition_id,
        ),
        raw=raw,
        normalized=normalized,
        timestamp=timestamp,
        integrity_anchor=anchor,
        integrity_status=status,
        user=user,
        host=host,
        process=process,
        message=message,
    )
