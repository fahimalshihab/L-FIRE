"""Bundled demonstration case."""
from __future__ import annotations

import tempfile
from pathlib import Path

from .pipeline import PipelineOptions, run_directory, write_reports

_AUTH = """\
Dec 14 09:00:01 victim sshd[1000]: Accepted publickey for alice from 203.0.113.7 port 50122 ssh2
Dec 14 09:01:10 victim sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id
Dec 14 09:02:00 victim sshd[1004]: Accepted password for bob from 203.0.113.9 port 50130 ssh2
"""

_AUDIT = """\
type=USER_AUTH msg=audit(1797238801.100:101): pid=1000 uid=0 auid=1000 msg='op=PAM:authentication acct="alice" exe="/usr/sbin/sshd" res=success'
type=EXECVE msg=audit(1797238870.200:102): argc=2 a0="sudo" a1="id"
type=USER_AUTH msg=audit(1797238920.300:103): pid=1004 uid=0 auid=1001 msg='op=PAM:authentication acct="bob" exe="/usr/sbin/sshd" res=success'
"""

_UNIT = """\
[Unit]
Description=Backup helper
[Service]
ExecStart=/usr/local/bin/backup.sh
User=root
Restart=always
"""

_CRON = """\
# m h dom mon dow command
0 3 * * * /usr/local/bin/backup.sh
"""


def run_demo(output: Path) -> int:
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "auth.log").write_text(_AUTH)
        (d / "audit.log").write_text(_AUDIT)
        (d / "evil.service").write_text(_UNIT)
        (d / "crontab").write_text(_CRON)
        options = PipelineOptions(profile=None)  # type: ignore[arg-type]
        from .models import CapabilityProfile

        options.profile = CapabilityProfile.A2_ROOT
        case, result = run_directory(d, options)
    written = write_reports(case, result, output, formats=("markdown", "json", "case"))
    print(f"case={case.case_id} observations={len(case.observations)} "
          f"events={len(case.events)} base_consistent={result.base_consistent}")
    for k, v in written.items():
        print(f"{k}: {v}")
    return 0
