"""Timestamp parsing and normalization to UTC nanoseconds.

All internal timestamps are integer nanoseconds since the Unix epoch.  When a
source only provides second resolution we represent the observation as a
half-open interval ``[t, t + 1e9)`` rather than inventing sub-second precision.
Unknown timestamps are represented by ``None`` bounds, never fabricated.
"""
from __future__ import annotations

import calendar
import datetime as _dt
import re
from typing import Optional

from ..models import ClockDomain, TimeInterval

NS_PER_SEC = 1_000_000_000

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

_SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})$"
)
_ISO_RE = re.compile(
    r"^(?P<y>\d{4})-(?P<mo>\d{2})-(?P<d>\d{2})[T ](?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})"
    r"(?:\.(?P<frac>\d{1,9}))?(?P<tz>Z|[+-]\d{2}:?\d{2})?$"
)
_AUDIT_RE = re.compile(r"audit\((?P<sec>\d+)\.(?P<ms>\d{1,3}):(?P<id>\d+)\)")
_EPOCH_RE = re.compile(r"^(?P<sec>\d{9,19})(?:\.(?P<frac>\d{1,9}))?$")


def interval_from_ns(start_ns: int, width_ns: int = 0) -> TimeInterval:
    return TimeInterval(lower_ns=start_ns, upper_ns=start_ns + width_ns)


def unknown_interval(clock: ClockDomain = ClockDomain.UNKNOWN) -> TimeInterval:
    return TimeInterval(lower_ns=None, upper_ns=None, clock_domain=clock)


def _tz_offset_seconds(tz: Optional[str]) -> int:
    if not tz or tz == "Z":
        return 0
    sign = 1 if tz[0] == "+" else -1
    body = tz[1:].replace(":", "")
    hours = int(body[:2])
    minutes = int(body[2:4]) if len(body) >= 4 else 0
    return sign * (hours * 3600 + minutes * 60)


def _to_ns(dt: _dt.datetime) -> int:
    return int(dt.timestamp() * NS_PER_SEC)


def parse_iso8601(text: str, clock: ClockDomain = ClockDomain.UTC) -> Optional[TimeInterval]:
    text = text.strip().replace("+00:00", "Z")
    m = _ISO_RE.match(text)
    if not m:
        return None
    frac = (m.group("frac") or "").ljust(9, "0")[:9]
    tz = m.group("tz")
    base = _dt.datetime(
        int(m.group("y")), int(m.group("mo")), int(m.group("d")),
        int(m.group("h")), int(m.group("mi")), int(m.group("s")),
        tzinfo=_dt.timezone.utc,
    )
    ns = _to_ns(base) + int(frac)
    ns -= _tz_offset_seconds(tz) * NS_PER_SEC
    if frac.strip("0"):
        return TimeInterval(lower_ns=ns, upper_ns=ns + 1, clock_domain=clock)
    return TimeInterval(lower_ns=ns, upper_ns=ns + NS_PER_SEC, clock_domain=clock)


def parse_syslog_timestamp(text: str, assume_year: int,
                           clock: ClockDomain = ClockDomain.LOCAL_NAIVE) -> Optional[TimeInterval]:
    """Parse ``Dec 14 12:00:01`` (no year/zone) using the assumed year.

    The resulting interval spans one second.  The clock domain is recorded so
    that downstream analysis can account for its weaker reliability.
    """
    m = _SYSLOG_RE.match(text.strip())
    if not m:
        return None
    mon = _MONTHS.get(m.group("mon"))
    if mon is None:
        return None
    day = int(m.group("day"))
    hh, mm, ss = (int(x) for x in m.group("time").split(":"))
    try:
        dt = _dt.datetime(assume_year, mon, day, hh, mm, ss, tzinfo=_dt.timezone.utc)
    except ValueError:
        return None
    ns = _to_ns(dt)
    return TimeInterval(lower_ns=ns, upper_ns=ns + NS_PER_SEC, clock_domain=clock)


def parse_audit_timestamp(text: str) -> Optional[int]:
    m = _AUDIT_RE.search(text)
    if not m:
        return None
    sec = int(m.group("sec"))
    ms = int(m.group("ms").ljust(3, "0"))
    return sec * NS_PER_SEC + ms * 1_000_000


def parse_epoch_ns(value: int | str, unit: str = "ns") -> Optional[int]:
    try:
        v = int(value)
    except (TypeError, ValueError):
        return None
    if unit == "s":
        return v * NS_PER_SEC
    if unit == "ms":
        return v * 1_000_000
    if unit == "us":
        return v * 1_000
    return v


def parse_epoch_text(text: str, unit: str = "s") -> Optional[TimeInterval]:
    m = _EPOCH_RE.match(text.strip())
    if not m:
        return None
    sec = int(m.group("sec"))
    frac = (m.group("frac") or "").ljust(9, "0")[:9]
    ns = sec * NS_PER_SEC + int(frac)
    return TimeInterval(lower_ns=ns, upper_ns=ns + 1, clock_domain=ClockDomain.UTC)


def format_ns(ns: Optional[int]) -> str:
    if ns is None:
        return "UNKNOWN"
    dt = _dt.datetime.fromtimestamp(ns / NS_PER_SEC, tz=_dt.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def human_interval(iv: TimeInterval) -> str:
    lo = format_ns(iv.lower_ns)
    hi = format_ns(iv.upper_ns)
    return f"[{lo}, {hi})"


def utc_ns_from_struct(year: int, mon: int, day: int, hh: int, mm: int, ss: int) -> int:
    return calendar.timegm((year, mon, day, hh, mm, ss, 0, 0, 0)) * NS_PER_SEC
