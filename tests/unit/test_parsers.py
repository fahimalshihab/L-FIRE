"""Unit tests for artifact parsers and timestamp normalization."""
from __future__ import annotations

from lfire.models import ClockDomain
from lfire.parsers.authlog import parse_authlog
from lfire.parsers.auditd import parse_auditd
from lfire.parsers.cron import parse_crontab
from lfire.parsers.journald import parse_journald_json
from lfire.parsers.passwd import parse_passwd, parse_shadow, parse_sudoers
from lfire.parsers.systemd import parse_unit_file
from lfire.parsers.timeutil import (
    format_ns,
    parse_iso8601,
    parse_syslog_timestamp,
)

AUTH = """\
Dec 14 09:00:01 victim sshd[1]: Accepted publickey for alice from 203.0.113.7 port 50122 ssh2
Dec 14 09:01:10 victim sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id
Dec 14 09:02:00 victim sshd[4]: Failed password for invalid user mallory from 198.51.100.4 port 40000 ssh2
Dec 14 09:03:00 victim CRON[9]: (root) CMD (/usr/local/bin/backup.sh)
"""

AUDIT = """\
type=USER_AUTH msg=audit(1797238801.100:101): pid=1 uid=0 auid=1000 msg='op=PAM:authentication acct="alice" exe="/usr/sbin/sshd" res=success'
type=EXECVE msg=audit(1797238870.200:102): argc=2 a0="sudo" a1="id"
type=USER_AUTH msg=audit(1797238900.300:103): pid=9 uid=0 auid=1001 msg='op=PAM:authentication acct="bob" res=failed'
"""


def test_syslog_timestamp_interval():
    iv = parse_syslog_timestamp("Dec 14 09:00:01", 2026)
    assert iv is not None
    assert iv.clock_domain == ClockDomain.LOCAL_NAIVE
    assert iv.upper_ns - iv.lower_ns == 1_000_000_000


def test_iso_timestamp_fraction():
    iv = parse_iso8601("2026-12-14T09:00:01.123456789Z")
    assert iv is not None
    assert iv.upper_ns - iv.lower_ns == 1


def test_format_ns_unknown():
    assert format_ns(None) == "UNKNOWN"


def test_authlog_events():
    obs = parse_authlog(AUTH, ctx=None)
    assert len(obs) == 4
    hints = [o.normalized.get("hint_event_type") for o in obs]
    assert hints == ["authentication", "privilege_escalation",
                     "authentication_failure", "cron_execution"]
    assert obs[0].user == "alice"
    assert obs[1].normalized["command"].strip() == "/usr/bin/id"
    assert obs[2].normalized["invalid_user"] is True


def test_authlog_iso8601_and_systemd_started():
    text = (
        "2026-12-14T08:07:38.561753+00:00 lfire-vm1 sshd[961]: Accepted publickey for alice "
        "from 10.0.2.2 port 44812 ssh2: ED25519 SHA256:abc\n"
        "2026-12-14T08:07:40.135670+00:00 lfire-vm1 sudo:    alice : PWD=/home/alice ; "
        "USER=root ; COMMAND=/usr/bin/id\n"
        "2026-12-14T08:07:41.000000+00:00 lfire-vm1 systemd[1]: Started lfire-backup.service.\n"
    )
    obs = parse_authlog(text, ctx=None)
    assert [o.normalized.get("hint_event_type") for o in obs] == [
        "authentication", "privilege_escalation", "service_start"
    ]
    assert obs[0].user == "alice"
    assert obs[1].normalized["command"] == "/usr/bin/id"
    assert obs[2].normalized["unit"] == "lfire-backup.service"


def test_auditd_events():
    obs = parse_auditd(AUDIT)
    assert len(obs) == 3
    assert obs[0].normalized["record_type"] == "USER_AUTH"
    assert obs[0].normalized["hint_event_type"] == "authentication"
    assert obs[1].normalized["hint_event_type"] == "privilege_escalation"
    assert obs[1].normalized["command"] == "sudo id"
    assert obs[2].normalized["hint_event_type"] == "authentication_failure"
    # audit epoch 1797238801.1 -> exact ns
    assert obs[0].timestamp.lower_ns == 1797238801_100_000_000


def test_journald_json():
    import json

    line = json.dumps({
        "__REALTIME_TIMESTAMP": "1797238801100000",
        "_COMM": "sshd",
        "MESSAGE": "Accepted publickey for alice from 203.0.113.7 port 1 ssh2",
        "_SYSTEMD_UNIT": None,
    })
    obs = parse_journald_json(line)
    assert len(obs) == 1
    assert obs[0].normalized["hint_event_type"] == "authentication"
    assert obs[0].timestamp.lower_ns == 1797238801_100_000_000


def test_crontab_schedule():
    text = "# comment\n0 3 * * * /usr/local/bin/backup.sh\n"
    obs = parse_crontab(text)
    assert len(obs) == 1
    assert obs[0].normalized["hint_event_type"] == "cron_schedule"
    assert obs[0].normalized["schedule"] == "0 3 * * *"


def test_systemd_unit():
    text = "[Unit]\nDescription=x\n[Service]\nExecStart=/bin/true\nUser=root\n"
    obs = parse_unit_file(text)
    assert len(obs) == 1
    assert obs[0].normalized["exec_start"] == "/bin/true"
    assert obs[0].normalized["hint_event_type"] == "service_install"


def test_passwd_uid0_detection():
    text = "root:x:0:0:root:/root:/bin/bash\nevil:x:0:0::/home/evil:/bin/bash\n"
    obs = parse_passwd(text)
    assert len(obs) == 2
    assert obs[1].normalized["suspicious_uid0"] is True
    assert obs[1].normalized["hint_event_type"] == "account_change"


def test_shadow_last_change_interval():
    text = "alice:$6$hash:20480:0:99999:7:::\n"
    obs = parse_shadow(text)
    assert obs[0].timestamp.lower_ns == 20480 * 86400 * 1_000_000_000


def test_sudoers_nopasswd():
    text = "alice ALL=(ALL:ALL) NOPASSWD: ALL\n"
    obs = parse_sudoers(text)
    assert obs[0].normalized["nopasswd"] is True
