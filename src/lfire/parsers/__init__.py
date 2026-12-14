"""Artifact parser registry."""
from __future__ import annotations

from typing import Callable

from .authlog import parse_authlog
from .auditd import parse_auditd
from .base import PARSER_VERSION, ParseContext, make_observation
from .cron import parse_cron_syslog, parse_crontab
from .fsmeta import parse_bodyfile, parse_fls_long
from .journald import parse_journald, parse_journald_json, parse_journald_short
from .passwd import parse_passwd, parse_shadow, parse_sudoers
from .systemd import parse_unit_file

PARSERS: dict[str, Callable[..., list]] = {
    "authlog": parse_authlog,
    "auditd": parse_auditd,
    "journald": parse_journald,
    "journald-json": parse_journald_json,
    "journald-short-iso": parse_journald_short,
    "crontab": parse_crontab,
    "cron-syslog": parse_cron_syslog,
    "systemd-unit": parse_unit_file,
    "passwd": parse_passwd,
    "shadow": parse_shadow,
    "sudoers": parse_sudoers,
    "bodyfile": parse_bodyfile,
    "fls-long": parse_fls_long,
}

__all__ = [
    "PARSER_VERSION", "ParseContext", "make_observation", "PARSERS",
    "parse_authlog", "parse_auditd", "parse_journald", "parse_journald_json",
    "parse_journald_short", "parse_crontab", "parse_cron_syslog",
    "parse_unit_file", "parse_passwd", "parse_shadow", "parse_sudoers",
    "parse_bodyfile", "parse_fls_long",
]
