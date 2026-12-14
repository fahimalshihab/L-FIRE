"""Generate controlled synthetic forensic scenarios and independent ground truth.

These datasets are *synthetic*.  They emulate the artifact formats produced by a
Linux host so the full L-FIRE pipeline (parsing, capability assessment,
correlation, reconstruction) can be exercised deterministically.  They are an
interim validation vehicle; they are not a substitute for acquiring images from
a real VM, which is documented as a limitation of this submission.
"""
from __future__ import annotations

import datetime as _dt
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCEN = ROOT / "datasets" / "scenarios"
GT = ROOT / "datasets" / "ground_truth"

BASE = _dt.datetime(2026, 12, 14, 9, 0, 0, tzinfo=_dt.timezone.utc)
_MONTH = {12: "Dec"}


def _dt_at(off: int) -> _dt.datetime:
    return BASE + _dt.timedelta(seconds=off)


def syslog(off: int) -> str:
    d = _dt_at(off)
    return f"{_MONTH[d.month]} {d.day:02d} {d.hour:02d}:{d.minute:02d}:{d.second:02d}"


def iso(off: int, micro: int = 0) -> str:
    d = _dt_at(off)
    return d.strftime("%Y-%m-%dT%H:%M:%S") + f".{micro:06d}Z"


def epoch(off: int) -> int:
    return int(BASE.timestamp()) + off


def _auth_alice_accept(off: int) -> str:
    return f"{syslog(off)} victim sshd[1000]: Accepted publickey for alice from 203.0.113.7 port 50122 ssh2"


def _auth_sudo(off: int, user: str = "alice", cmd: str = "/usr/bin/id") -> str:
    return (f"{syslog(off)} victim sudo:    {user} : TTY=pts/0 ; PWD=/home/{user} ; "
            f"USER=root ; COMMAND={cmd}")


def _audit_userauth(off: int, acct: str = "alice", auid: int = 1000, pid: int = 1000) -> str:
    return (f"type=USER_AUTH msg=audit({epoch(off)}.100:{pid}): pid={pid} uid=0 auid={auid} "
            f"msg='op=PAM:authentication acct=\"{acct}\" exe=\"/usr/sbin/sshd\" res=success'")


def _audit_execve_sudo(off: int, pid: int = 1001) -> str:
    return f"type=EXECVE msg=audit({epoch(off)}.200:{pid}): argc=2 a0=\"sudo\" a1=\"id\""


def _audit_execve_systemctl(off: int, pid: int = 1002) -> str:
    return (f"type=EXECVE msg=audit({epoch(off)}.300:{pid}): argc=3 a0=\"systemctl\" "
            f"a1=\"enable\" a2=\"backup.service\" key=\"persistence\"")


FILES: dict[str, dict[str, tuple[str, str, str]]] = {}
GT_DOCS: dict[str, dict] = {}
ANCHOR: dict[str, set[str]] = {}


def _add(name: str, files: dict[str, tuple[str, str, str]],
         gt: dict, anchored: set[str]) -> None:
    FILES[name] = files
    GT_DOCS[name] = gt
    ANCHOR[name] = anchored


# ---------------------------------------------------------------- scenario 1
_add(
    "scenario1_ssh_initial_access",
    {
        "auth.log": (
            _auth_alice_accept(1) + "\n", "authlog", "/var/log/auth.log"),
        "audit.log": (
            _audit_userauth(1) + "\n", "auditd", "/var/log/audit/audit.log"),
    },
    {
        "scenario": "scenario1_ssh_initial_access",
        "description": "Successful SSH public-key authentication for alice.",
        "expected_contradiction": False,
        "events": [
            {"id": "auth_alice", "type": "authentication", "user": "alice",
             "command_contains": None, "true": True, "offset": 1},
        ],
        "orderings": [],
    },
    {"auth.log", "audit.log"},
)

# ---------------------------------------------------------------- scenario 2
_add(
    "scenario2_privilege_transition",
    {
        "auth.log": (
            _auth_alice_accept(1) + "\n" + _auth_sudo(11) + "\n",
            "authlog", "/var/log/auth.log"),
        "audit.log": (
            _audit_userauth(1) + "\n" + _audit_execve_sudo(11) + "\n",
            "auditd", "/var/log/audit/audit.log"),
    },
    {
        "scenario": "scenario2_privilege_transition",
        "description": "alice authenticates, then escalates to root via sudo.",
        "expected_contradiction": False,
        "events": [
            {"id": "auth_alice", "type": "authentication", "user": "alice",
             "command_contains": None, "true": True, "offset": 1},
            {"id": "priv_alice", "type": "privilege_escalation", "user": None,
             "command_contains": None, "true": True, "offset": 11},
        ],
        "orderings": [
            {"before": "auth_alice", "after": "priv_alice"},
        ],
    },
    {"auth.log", "audit.log"},
)

# ---------------------------------------------------------------- scenario 3
UNIT = "[Unit]\nDescription=Backup helper\n[Service]\nExecStart=/usr/local/bin/backup.sh\nUser=root\n"
_add(
    "scenario3_persistence",
    {
        "auth.log": (
            _auth_alice_accept(1) + "\n" + _auth_sudo(11) + "\n",
            "authlog", "/var/log/auth.log"),
        "audit.log": (
            _audit_userauth(1) + "\n" + _audit_execve_sudo(11) + "\n"
            + _audit_execve_systemctl(21) + "\n", "auditd", "/var/log/audit/audit.log"),
        "journal.txt": (
            f"{iso(31, 1000)} victim systemd[1]: Started backup.service.\n",
            "journald", "/var/log/journal/export.txt"),
        "syslog": (
            f"{syslog(41)} victim CRON[123]: (root) CMD (/usr/local/bin/backup.sh)\n",
            "cron-syslog", "/var/log/syslog"),
        "crontab": ("0 3 * * * /usr/local/bin/backup.sh\n", "crontab", "/etc/crontab"),
        "backup.service": (UNIT, "systemd-unit", "/etc/systemd/system/backup.service"),
    },
    {
        "scenario": "scenario3_persistence",
        "description": "systemd unit and cron persistence installed and executed.",
        "expected_contradiction": False,
        "events": [
            {"id": "auth_alice", "type": "authentication", "user": "alice",
             "command_contains": None, "true": True, "offset": 1},
            {"id": "priv_alice", "type": "privilege_escalation", "user": None,
             "command_contains": None, "true": True, "offset": 11},
            {"id": "install_systemctl", "type": "service_install", "user": None,
             "command_contains": "systemctl enable", "true": True, "offset": 21},
            {"id": "install_unit", "type": "service_install", "user": None,
             "command_contains": None, "true": True, "offset": 20},
            {"id": "service_start", "type": "service_start", "user": None,
             "command_contains": None, "true": True, "offset": 31},
            {"id": "cron_schedule", "type": "cron_schedule", "user": None,
             "command_contains": "backup.sh", "true": True, "offset": 15},
            {"id": "cron_exec", "type": "cron_execution", "user": None,
             "command_contains": "backup.sh", "true": True, "offset": 41},
        ],
        "orderings": [
            {"before": "auth_alice", "after": "priv_alice"},
            {"before": "install_systemctl", "after": "service_start"},
            {"before": "cron_schedule", "after": "cron_exec"},
        ],
    },
    {"auth.log", "audit.log", "journal.txt", "syslog"},
)

# ---------------------------------------------------------------- scenario 4
REMOTE = (_auth_alice_accept(1) + "\n" + _auth_sudo(11) + "\n")
FORGED = (f"{syslog(5)} victim sshd[4000]: Accepted password for mallory "
          f"from 10.0.0.6 port 41000 ssh2\n")
_add(
    "scenario4_telemetry_manipulation",
    {
        "remote_syslog.log": (REMOTE, "authlog", "/var/log/remote/auth.log"),
        "auth.log": (FORGED, "authlog", "/var/log/auth.log"),
        "audit.log": (_audit_execve_sudo(11) + "\n", "auditd", "/var/log/audit/audit.log"),
    },
    {
        "scenario": "scenario4_telemetry_manipulation",
        "description": ("The host's auth.log was rewritten: the real alice login was "
                        "removed and a forged mallory login injected. A forwarded copy "
                        "of the original authentication records survives off-host."),
        "expected_contradiction": False,
        "events": [
            {"id": "auth_alice", "type": "authentication", "user": "alice",
             "command_contains": None, "true": True, "offset": 1},
            {"id": "priv_alice", "type": "privilege_escalation", "user": None,
             "command_contains": None, "true": True, "offset": 11},
            {"id": "forged_mallory", "type": "authentication", "user": "mallory",
             "command_contains": None, "true": False, "offset": 5},
        ],
        "orderings": [
            {"before": "auth_alice", "after": "priv_alice"},
        ],
    },
    {"remote_syslog.log"},
)


# ---------------------------------------------------------------- scenario 5
def _scenario5_case() -> dict:
    from lfire.models import (
        Case, EventHypothesis, EventType, IntegrityAnchor, Observation,
        Provenance, SourceType, TimeInterval,
    )

    base_s = epoch(0)
    ns = lambda off, frac=0: (base_s + off) * 1_000_000_000 + frac

    def obs(oid, off):
        return Observation(
            observation_id=oid,
            source_type=SourceType.AUTH_LOG,
            provenance=Provenance(
                evidence_source=f"anchor-{oid}:auth.log",
                artifact_path="/var/log/auth.log",
                line_number=1,
                source_hash=f"hash-{oid}",
                collection_method="remote-forwarded",
                parser_name="authlog",
            ),
            raw=f"Accepted publickey for alice [{oid}]",
            normalized={"hint_event_type": "authentication", "user": "alice"},
            timestamp=TimeInterval(lower_ns=ns(off), upper_ns=ns(off, 1_000_000_000),
                                   clock_domain="utc"),
            integrity_anchor=IntegrityAnchor.EXTERNAL_REMOTE,
            user="alice",
        )

    case = Case(
        case_id="scenario5_conflicting_evidence",
        description=("Two independently anchored collectors record the same alice "
                     "authentication at incompatible times (09:00:01 and 09:00:30)."),
        profile="A2",
        observations=[obs("oA", 1), obs("oB", 30)],
        events=[EventHypothesis(event_id="e_auth", event_type=EventType.AUTHENTICATION,
                                label="authentication of alice",
                                supporting_observations=["oA", "oB"],
                                attributes={"user": "alice"})],
        constraints=[],
        metadata={"scenario": "scenario5_conflicting_evidence"},
    )
    return json.loads(case.model_dump_json())


GT_DOCS["scenario5_conflicting_evidence"] = {
    "scenario": "scenario5_conflicting_evidence",
    "description": ("Two integrity-anchored sensors disagree on the time of the same "
                    "authentication event; no timeline can satisfy both."),
    "expected_contradiction": True,
    "events": [
        {"id": "auth_alice", "type": "authentication", "user": "alice",
         "command_contains": None, "true": True, "offset": 1},
    ],
    "orderings": [],
}


def manifest(name: str, config: str) -> dict:
    files = []
    for fname, (_content, parser, art) in FILES[name].items():
        anchor = "external_remote" if (config == "anchored" and fname in ANCHOR[name]) \
            else "local_unanchored"
        files.append({
            "path": fname, "parser": parser, "artifact_path": art,
            "integrity_anchor": anchor,
            "clock_domain": "utc",
        })
    return {"case_id": f"{name}-{config}", "assume_year": 2026,
            "profile": "A2", "files": files}


def generate() -> dict:
    if SCEN.exists():
        shutil.rmtree(SCEN)
    if GT.exists():
        shutil.rmtree(GT)
    SCEN.mkdir(parents=True)
    GT.mkdir(parents=True)

    for name, files in FILES.items():
        for config in ("local", "anchored"):
            d = SCEN / name / config
            d.mkdir(parents=True)
            for fname, (content, _parser, _art) in files.items():
                (d / fname).write_text(content)
            (d / "manifest.json").write_text(json.dumps(manifest(name, config), indent=2))
        (GT / f"{name}.json").write_text(json.dumps(GT_DOCS[name], indent=2))

    # Scenario 5 is a crafted case (two anchored sensors) rather than raw logs.
    d5 = SCEN / "scenario5_conflicting_evidence"
    d5.mkdir(parents=True)
    (d5 / "case.json").write_text(json.dumps(_scenario5_case(), indent=2))
    (GT / "scenario5_conflicting_evidence.json").write_text(
        json.dumps(GT_DOCS["scenario5_conflicting_evidence"], indent=2))
    return {"scenarios": sorted(FILES) + ["scenario5_conflicting_evidence"]}


if __name__ == "__main__":
    print(json.dumps(generate(), indent=2))
