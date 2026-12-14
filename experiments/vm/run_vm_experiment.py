"""Real Ubuntu VM experiment for L-FIRE (Phase 4).

Boots an Ubuntu cloud image under QEMU/KVM, performs controlled actions over
SSH from the host controller, shuts the guest down, converts the disk to raw,
extracts artifacts read-only with The Sleuth Kit, and runs L-FIRE.

Ground truth is recorded by the host controller (commands it issued and host
timestamps).  It is stored outside the extracted evidence directory and is
never given to parsers or the solver.  The guest image is synthetic but real:
logs are produced by the actual sshd/rsyslog/auditd/systemd/cron stack.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VM = ROOT / "experiments" / "vm"
CACHE = VM / "cache"
WORK = VM / "work" / "vm1"
RESULTS = VM / "results"
BASE_URL = "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"
BASE_IMG = CACHE / "noble-server-cloudimg-amd64.img"
SSH_PORT = 2223


def run(cmd, *, check=True, timeout=600, input_text=None, capture=True):
    proc = subprocess.run(
        cmd,
        input=input_text,
        capture_output=capture,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(map(str, cmd))}\n"
            f"stdout:\n{proc.stdout[-4000:]}\nstderr:\n{proc.stderr[-4000:]}"
        )
    return proc


def ensure_base() -> Path:
    CACHE.mkdir(parents=True, exist_ok=True)
    if BASE_IMG.exists() and BASE_IMG.stat().st_size > 100_000_000:
        return BASE_IMG
    print(f"downloading {BASE_URL} -> {BASE_IMG}", flush=True)
    run(["curl", "-L", "--fail", "-o", str(BASE_IMG), BASE_URL], timeout=1800)
    return BASE_IMG


def ensure_key() -> Path:
    key = WORK / "controller_id_ed25519"
    if not key.exists():
        key.parent.mkdir(parents=True, exist_ok=True)
        run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key)], timeout=60)
    return key


def write_seed(pubkey: str) -> Path:
    WORK.mkdir(parents=True, exist_ok=True)
    user_data = WORK / "user-data"
    meta_data = WORK / "meta-data"
    user_data.write_text(
        "#cloud-config\n"
        "hostname: lfire-vm1\n"
        "manage_etc_hosts: true\n"
        "timezone: UTC\n"
        "users:\n"
        "  - name: alice\n"
        "    sudo: ALL=(ALL) NOPASSWD:ALL\n"
        "    shell: /bin/bash\n"
        "    lock_passwd: true\n"
        f"    ssh_authorized_keys:\n      - {pubkey}\n"
        "  - name: bob\n"
        "    shell: /bin/bash\n"
        "    lock_passwd: true\n"
        f"    ssh_authorized_keys:\n      - {pubkey}\n"
        "ssh_deletekeys: false\n"
        "disable_root: false\n"
        "package_update: true\n"
        "packages:\n"
        "  - openssh-server\n"
        "  - auditd\n"
        "  - rsyslog\n"
        "  - cron\n"
        "  - sudo\n"
        "runcmd:\n"
        "  - systemctl enable --now ssh auditd rsyslog cron\n"
        "  - mkdir -p /var/log/journal\n"
        "  - systemctl restart systemd-journald\n"
    )
    meta_data.write_text("instance-id: lfire-vm1\nlocal-hostname: lfire-vm1\n")
    seed = WORK / "seed.iso"
    run(["cloud-localds", str(seed), str(user_data), str(meta_data)], timeout=120)
    return seed


def ssh_base(key: Path) -> list[str]:
    return [
        "ssh", "-i", str(key), "-p", str(SSH_PORT),
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", "GlobalKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
        "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
    ]


def wait_ssh(key: Path, timeout_s: int = 900) -> None:
    deadline = time.time() + timeout_s
    last = ""
    while time.time() < deadline:
        proc = run(ssh_base(key) + ["alice@127.0.0.1", "true"], check=False, timeout=30)
        if proc.returncode == 0:
            print("ssh ready", flush=True)
            return
        last = (proc.stderr or proc.stdout or "")[-500:]
        time.sleep(5)
    raise RuntimeError(f"guest SSH did not become ready: {last}")


def qemu_pid() -> int | None:
    pidfile = WORK / "qemu.pid"
    if pidfile.exists():
        try:
            return int(pidfile.read_text().strip())
        except ValueError:
            return None
    return None


def stop_vm() -> None:
    pid = qemu_pid()
    if pid:
        try:
            os.kill(pid, 15)
        except ProcessLookupError:
            pass


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--reuse-disk", action="store_true", help="reuse existing vm1 disk/image if present")
    ap.add_argument("--skip-boot", action="store_true", help="only convert/extract/analyse existing disk")
    args = ap.parse_args()

    WORK.mkdir(parents=True, exist_ok=True)
    RESULTS.mkdir(parents=True, exist_ok=True)
    base = ensure_base()
    key = ensure_key()
    pubkey = key.with_suffix(".pub").read_text().strip()
    disk = WORK / "disk.qcow2"

    controller_log: list[dict] = []
    gt_events: list[dict] = []
    if args.skip_boot:
        for name, target in [
            ("vm1_controller_log.json", controller_log),
            ("vm1_ground_truth.json", None),
            ("vm1_ground_truth_partial.json", None),
        ]:
            p = RESULTS / name
            if not p.exists():
                continue
            data = json.loads(p.read_text())
            if target is not None:
                target.extend(data if isinstance(data, list) else [])
            elif not gt_events and isinstance(data, dict):
                gt_events.extend(data.get("events", []))
    t0 = time.time()

    def persist_state() -> None:
        RESULTS.mkdir(parents=True, exist_ok=True)
        (RESULTS / "vm1_controller_log.json").write_text(json.dumps(controller_log, indent=2))
        partial_gt = {
            "scenario": "vm1_mixed",
            "description": "Partial controller ground truth (persisted incrementally).",
            "expected_contradiction": False,
            "events": gt_events,
            "orderings": [],
        }
        (RESULTS / "vm1_ground_truth_partial.json").write_text(json.dumps(partial_gt, indent=2))

    def record(action: str, command: str, spec: dict | None = None):
        now = time.time()
        row = {
            "action": action,
            "host_time_utc": _dt.datetime.fromtimestamp(now, _dt.timezone.utc).isoformat(),
            "offset_s": round(now - t0, 3),
            "command": command,
        }
        controller_log.append(row)
        if spec:
            spec = dict(spec)
            spec.setdefault("offset", int(round(now - t0)))
            gt_events.append(spec)
        persist_state()
        print(f"[{row['offset_s']:8.1f}s] {action}", flush=True)

    def ssh(user: str, command: str, *, check=True, timeout=180, input_text=None):
        return run(
            ssh_base(key) + [f"{user}@127.0.0.1", command],
            check=check, timeout=timeout, input_text=input_text,
        )

    if not args.skip_boot:
        seed = write_seed(pubkey)
        if not (args.reuse_disk and disk.exists()):
            if disk.exists():
                disk.unlink()
            run(["qemu-img", "create", "-f", "qcow2", "-F", "qcow2",
                 "-b", str(base), str(disk)], timeout=120)
        serial = WORK / "serial.log"
        cmd = [
            "qemu-system-x86_64", "-m", "2048", "-smp", "2", "-cpu", "host",
            "-machine", "accel=kvm",
            "-drive", f"file={disk},format=qcow2,if=virtio",
            "-cdrom", str(seed),
            "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{SSH_PORT}-:22",
            "-device", "virtio-net-pci,netdev=net0",
            "-display", "none", "-serial", f"file:{serial}",
            "-pidfile", str(WORK / "qemu.pid"), "-daemonize",
        ]
        print("booting VM:", " ".join(cmd), flush=True)
        run(cmd, timeout=60)
        try:
            wait_ssh(key)

            # Failed authentication for bob with an unrelated key.
            badkey = WORK / "bad_id_ed25519"
            if not badkey.exists():
                run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(badkey)], timeout=60)
            record("failed_auth_bob", "ssh with wrong key as bob (expected failure)",
                   {"id": "failed_bob", "type": "authentication_failure", "user": "bob",
                    "command_contains": None, "true": True})
            run(["ssh", "-i", str(badkey), "-p", str(SSH_PORT),
                 "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                 "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                 "bob@127.0.0.1", "true"], check=False, timeout=60)

            session = r"""
set -eu
sudo -n id
sudo tee /etc/systemd/system/lfire-backup.service >/dev/null <<'UNIT'
[Unit]
Description=L-FIRE test backup
After=network.target
[Service]
Type=oneshot
ExecStart=/bin/true
[Install]
WantedBy=multi-user.target
UNIT
sudo systemctl daemon-reload
sudo systemctl enable --now lfire-backup.service
printf '* * * * * root /bin/true\n' | sudo tee /etc/cron.d/lfire-backup >/dev/null
sudo useradd -m mallory || true
sudo cp /var/log/auth.log /tmp/remote_auth_snapshot.log || true
"""
            record("alice_session", "ssh alice bash: sudo id; install+start systemd unit; cron.d; useradd mallory; snapshot auth.log",
                   None)
            proc = ssh("alice", "bash -s", timeout=300, input_text=session)
            print(proc.stdout[-2000:])
            base_off = int(round(time.time() - t0))
            gt_events.extend([
                {"id": "auth_alice", "type": "authentication", "user": "alice",
                 "command_contains": None, "true": True, "offset": base_off},
                {"id": "priv_alice", "type": "privilege_escalation", "user": "alice",
                 "command_contains": "/usr/bin/id", "true": True, "offset": base_off + 1},
                {"id": "install_systemctl", "type": "service_install", "user": None,
                 "command_contains": "lfire-backup", "true": True, "offset": base_off + 5},
                {"id": "service_start", "type": "service_start", "user": None,
                 "command_contains": "lfire-backup.service", "true": True, "offset": base_off + 10},
                {"id": "cron_schedule", "type": "cron_schedule", "user": None,
                 "command_contains": "/bin/true", "true": True, "offset": base_off + 15},
                {"id": "account_mallory", "type": "account_change", "user": None,
                 "command_contains": None, "true": True, "offset": base_off + 20},
            ])
            persist_state()

            record("wait_for_cron", "sleep 70s for cron execution", None)
            time.sleep(70)
            gt_events.append(
                {"id": "cron_exec", "type": "cron_execution", "user": None,
                 "command_contains": "/bin/true", "true": True,
                 "offset": int(round(time.time() - t0))})
            persist_state()

            # Controller-side independent copy of auth.log before tampering.
            remote_snapshot = RESULTS / "remote_auth_snapshot.log"
            with open(remote_snapshot, "wb") as fh:
                proc = subprocess.run(
                    ssh_base(key) + ["alice@127.0.0.1", "sudo -n cat /tmp/remote_auth_snapshot.log"],
                    stdout=fh, stderr=subprocess.PIPE, timeout=120, check=False,
                )
            if proc.returncode != 0 or remote_snapshot.stat().st_size == 0:
                (RESULTS / "remote_snapshot_error.txt").write_bytes(proc.stderr or b"empty snapshot")
                if proc.returncode != 0:
                    remote_snapshot.write_bytes(b"")
            record("remote_snapshot_collected", "scp/cat /tmp/remote_auth_snapshot.log to controller", None)

            tamper = r"""
set -eu
sudo sh -c 'grep -v "Accepted publickey for alice" /var/log/auth.log > /tmp/auth.tmp && cat /tmp/auth.tmp > /var/log/auth.log'
printf '%s victim sshd[4000]: Accepted password for mallory from 10.0.0.6 port 41000 ssh2\n' "$(date '+%b %d %H:%M:%S')" | sudo tee -a /var/log/auth.log >/dev/null
sudo systemctl stop lfire-backup.service || true
sync
"""
            record("tamper_auth_log", "delete alice Accepted lines; append forged mallory line",
                   {"id": "forged_mallory", "type": "authentication", "user": "mallory",
                    "command_contains": None, "true": False})
            ssh("alice", "bash -s", timeout=180, input_text=tamper)

            record("shutdown", "sudo poweroff", None)
            ssh("alice", "sudo -n poweroff", check=False, timeout=60)
            pid = qemu_pid()
            if pid:
                deadline = time.time() + 300
                while time.time() < deadline:
                    try:
                        os.kill(pid, 0)
                    except ProcessLookupError:
                        break
                    time.sleep(2)
        finally:
            pid = qemu_pid()
            if pid:
                try:
                    os.kill(pid, 0)
                    stop_vm()
                except ProcessLookupError:
                    pass

    raw = WORK / "disk.raw"
    print(f"converting {disk} -> {raw}", flush=True)
    run(["qemu-img", "convert", "-O", "raw", str(disk), str(raw)], timeout=1800)
    image_sha = run(["sha256sum", str(raw)], timeout=300).stdout.split()[0]

    extracted = RESULTS / "extracted"
    if extracted.exists():
        shutil.rmtree(extracted)
    rec = run([str(ROOT / ".venv/bin/lfire"), "extract", str(raw), "--output", str(extracted)],
              timeout=600).stdout
    print(rec[-2000:])

    remote_snapshot = RESULTS / "remote_auth_snapshot.log"
    remote_in_extract = extracted / "var/log/remote/auth.log"
    if remote_snapshot.exists() and remote_snapshot.stat().st_size:
        remote_in_extract.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(remote_snapshot, remote_in_extract)

    manifest = {
        "case_id": "vm1_mixed",
        "assume_year": _dt.datetime.now(_dt.timezone.utc).year,
        "profile": "A2",
        "files": [
            {"path": "var/log/remote/auth.log", "parser": "authlog",
             "artifact_path": "/var/log/remote/auth.log", "integrity_anchor": "external_remote",
             "evidence_source": "controller:remote/auth.log", "authenticity_group": "controller-remote-auth",
             "security": {"owner": "root", "group": "adm", "mode": 0o640, "logging_service": "rsyslog",
                          "remote_forwarding": True, "independent_anchor": True}},
            {"path": "var/log/auth.log", "parser": "authlog", "artifact_path": "/var/log/auth.log",
             "integrity_anchor": "local_unanchored", "authenticity_group": "vm1:/var/log/auth.log",
             "security": {"owner": "root", "group": "adm", "mode": 0o640, "logging_service": "rsyslog"}},
            {"path": "var/log/audit/audit.log", "parser": "auditd", "artifact_path": "/var/log/audit/audit.log",
             "integrity_anchor": "local_unanchored", "authenticity_group": "vm1:/var/log/audit/audit.log",
             "security": {"owner": "root", "group": "root", "mode": 0o640, "logging_service": "auditd",
                          "audit_enabled": True}},
            {"path": "var/log/syslog", "parser": "cron-syslog", "artifact_path": "/var/log/syslog",
             "integrity_anchor": "local_unanchored", "authenticity_group": "vm1:/var/log/syslog",
             "security": {"owner": "root", "group": "adm", "mode": 0o640, "logging_service": "rsyslog"}},
            {"path": "etc/cron.d/lfire-backup", "parser": "crontab", "artifact_path": "/etc/cron.d/lfire-backup",
             "integrity_anchor": "local_unanchored", "security": {"owner": "root", "mode": 0o644}},
            {"path": "etc/systemd/system/lfire-backup.service", "parser": "systemd-unit",
             "artifact_path": "/etc/systemd/system/lfire-backup.service",
             "integrity_anchor": "local_unanchored", "security": {"owner": "root", "mode": 0o644}},
            {"path": "etc/passwd", "parser": "passwd", "artifact_path": "/etc/passwd",
             "integrity_anchor": "local_unanchored", "security": {"owner": "root", "mode": 0o644}},
            {"path": "etc/shadow", "parser": "shadow", "artifact_path": "/etc/shadow",
             "integrity_anchor": "local_unanchored", "security": {"owner": "root", "group": "shadow", "mode": 0o640}},
            {"path": "etc/sudoers", "parser": "sudoers", "artifact_path": "/etc/sudoers",
             "integrity_anchor": "local_unanchored", "security": {"owner": "root", "mode": 0o440}},
        ],
    }
    manifest = {"case_id": manifest["case_id"], "assume_year": manifest["assume_year"],
                "profile": manifest["profile"], "files": manifest["files"]}
    (extracted / "manifest.json").write_text(json.dumps(manifest, indent=2))

    gt = {
        "scenario": "vm1_mixed",
        "description": "Real Ubuntu VM actions recorded by the host controller; tampered local auth.log, anchored remote snapshot.",
        "expected_contradiction": False,
        "events": gt_events,
        "orderings": [
            {"before": "auth_alice", "after": "priv_alice"},
            {"before": "priv_alice", "after": "install_systemctl"},
            {"before": "install_systemctl", "after": "service_start"},
            {"before": "cron_schedule", "after": "cron_exec"},
        ],
    }
    (RESULTS / "vm1_ground_truth.json").write_text(json.dumps(gt, indent=2))
    (RESULTS / "vm1_controller_log.json").write_text(json.dumps(controller_log, indent=2))

    sys.path.insert(0, str(ROOT / "src"))
    from lfire.models import CapabilityProfile
    from lfire.pipeline import PipelineOptions, parsed_case, reconstruct_case, write_reports

    options = PipelineOptions(profile=CapabilityProfile.A2_ROOT, assume_year=manifest["assume_year"])
    case = parsed_case(extracted, options)
    result = reconstruct_case(case, options)
    outdir = RESULTS / "report"
    write_reports(case, result, outdir, formats=("markdown", "json", "case"))

    def matches(spec, ev):
        if ev.event_type.value != spec["type"]:
            return False
        attrs = ev.attributes or {}
        if spec.get("user") and attrs.get("user") != spec["user"]:
            return False
        haystack = " ".join(str(x or "") for x in [
            attrs.get("command"), ev.label, attrs.get("unit"), attrs.get("artifact_path")])
        if spec.get("command_contains") and spec["command_contains"] not in haystack:
            return False
        return True

    summary = {"image_sha256": image_sha, "raw_image": str(raw), "qcow2": str(disk),
               "observations": len(case.observations), "events": len(case.events),
               "constraints": len(case.constraints), "base_consistent": result.base_consistent,
               "propositions": len(result.propositions), "specs": []}
    prop_by_subject = {(p.kind, tuple(p.subject)): p.classification.value for p in result.propositions}
    for spec in gt_events:
        hits = [ev.event_id for ev in case.events if matches(spec, ev)]
        classes = [prop_by_subject.get(("existence", (h,))) for h in hits]
        summary["specs"].append({"id": spec["id"], "true": spec["true"], "events": hits, "classes": classes})
    (RESULTS / "vm1_summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
