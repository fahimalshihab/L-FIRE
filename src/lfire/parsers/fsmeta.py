"""Parser for filesystem metadata (TSK bodyfile / ``fls -l`` output)."""
from __future__ import annotations

import re
from typing import Callable, Optional

from ..models import ClockDomain, Observation, SourceType, TimeInterval
from .base import ParseContext, make_observation
from .timeutil import NS_PER_SEC, parse_iso8601

_TS_RE = re.compile(r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s*(?:\(([A-Z]{2,5})\))?")


def _epoch_interval(value: str) -> TimeInterval:
    try:
        sec = int(value)
    except (TypeError, ValueError):
        return TimeInterval(lower_ns=None, upper_ns=None, clock_domain=ClockDomain.UTC)
    if sec <= 0:
        return TimeInterval(lower_ns=None, upper_ns=None, clock_domain=ClockDomain.UTC)
    ns = sec * NS_PER_SEC
    return TimeInterval(lower_ns=ns, upper_ns=ns + NS_PER_SEC, clock_domain=ClockDomain.UTC)


def parse_bodyfile(
    text: str,
    artifact_path: str = "<filesystem>",
    ctx: ParseContext | None = None,
    path_filter: Optional[Callable[[str], bool]] = None,
) -> list[Observation]:
    """Parse TSK bodyfile output (``fls -r -m /``)."""
    ctx = ctx or ParseContext()
    observations: list[Observation] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if "|" not in line:
            continue
        fields = line.split("|")
        if len(fields) < 11:
            continue
        md5, name, inode, mode, uid, gid, size, atime, mtime, ctime, crtime = fields[:11]
        if path_filter and not path_filter(name):
            continue
        interval = _epoch_interval(mtime)
        observations.append(
            make_observation(
                case_id=ctx.case_id,
                source_type=SourceType.FILESYSTEM_META,
                artifact_path=name,
                line_number=lineno,
                raw=line,
                normalized={
                    "inode": inode,
                    "mode": mode,
                    "uid": uid,
                    "gid": gid,
                    "size": size,
                    "atime": atime,
                    "mtime": mtime,
                    "ctime": ctime,
                    "crtime": crtime,
                    "md5": md5,
                    "hint_event_type": "file_modification",
                },
                timestamp=interval,
                parser_name="tsk-bodyfile",
                ctx=ctx,
            )
        )
    return observations


def parse_fls_long(
    text: str,
    artifact_path: str = "<filesystem>",
    ctx: ParseContext | None = None,
    path_filter: Optional[Callable[[str], bool]] = None,
) -> list[Observation]:
    """Tolerant parser for ``fls -l -p -r`` output."""
    ctx = ctx or ParseContext()
    observations: list[Observation] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stamps = _TS_RE.findall(line)
        if not stamps:
            continue
        # Locate a path-like token after the inode/type prefix.
        m = re.search(r"(/[^\t ]*)", line)
        name = m.group(1) if m else line.split("\t")[0]
        if path_filter and not path_filter(name):
            continue
        parsed = []
        for stamp, _tz in stamps:
            iv = parse_iso8601(stamp.replace(" ", "T") + "Z", ClockDomain.UTC)
            if iv:
                parsed.append((iv.lower_ns or 0) // NS_PER_SEC)
        if not parsed:
            continue
        mtime = parsed[1] if len(parsed) > 1 else parsed[0]
        interval = _epoch_interval(str(mtime))
        observations.append(
            make_observation(
                case_id=ctx.case_id,
                source_type=SourceType.FILESYSTEM_META,
                artifact_path=name,
                line_number=lineno,
                raw=line,
                normalized={
                    "times_epoch": parsed,
                    "hint_event_type": "file_modification",
                },
                timestamp=interval,
                parser_name="tsk-fls-long",
                ctx=ctx,
            )
        )
    return observations
