# Real Ubuntu VM experiment (Phase 4, vm1_mixed)

## Setup

- Base image: Ubuntu 24.04 (Noble) cloud image, downloaded to
  `experiments/vm/cache/noble-server-cloudimg-amd64.img`.
- Hypervisor: QEMU/KVM, 2 vCPU, 2048 MiB, virtio disk overlay, user-mode
  networking with host SSH forwarding to port 2223.
- Guest configuration (cloud-init seed ISO): users `alice` (NOPASSWD sudo) and
  `bob`, passwordless key SSH for the controller, packages `openssh-server`,
  `auditd`, `rsyslog`, `cron`, `sudo`; services enabled at boot.
- Reproduction: `.venv/bin/python experiments/vm/run_vm_experiment.py`
  (add `--skip-boot` to re-extract/re-analyse the existing disk).

## Controller-side ground truth

The host controller records every action it issues (host UTC timestamps and
commands) in `experiments/vm/results/vm1_controller_log.json`.  Ground-truth
event specs are derived only from that controller log and are stored in
`experiments/vm/results/vm1_ground_truth.json`, outside the extracted evidence
directory.  The L-FIRE pipeline never reads those files.

Actions: failed bob authentication attempt; one alice SSH session running
`sudo id`, installing/enabling `lfire-backup.service`, writing
`/etc/cron.d/lfire-backup` (`* * * * * root /bin/true`), and `useradd mallory`;
a 70 s wait for cron; controller collection of a pre-tamper `auth.log` snapshot;
tampering of the guest-local `auth.log` (delete alice Accepted lines, append a
forged mallory line); guest shutdown.

## Acquisition and analysis

- Guest powered off by the controller; overlay converted read-only to raw with
  `qemu-img convert -O raw` (`experiments/vm/work/vm1/disk.raw`).
- Raw image SHA-256: `7dbc2d3579d7e85c4c117192edb37eaf5fc286fe91f54e0f669aa9638e4db80c`.
- GPT layout required selecting the largest partition (ext4 root at sector
  2099200).  `first_data_offset_bytes` was corrected accordingly; choosing the
  first (BIOS) partition fails with “Cannot determine file system type”.
- Artifacts extracted read-only with TSK (`fls`/`icat`) into
  `experiments/vm/results/extracted/`; the pre-tamper snapshot was analysed as
  the anchored remote copy (`/var/log/remote/auth.log`, `external_remote`).
- L-FIRE (A2) result: 1869 observations, 142 candidate events, 11 constraints after timed-prerequisite restriction,
  10153 propositions, trusted base consistent.  Report:
  `experiments/vm/results/report/report.md`.

## Outcome by ground-truth spec

| Spec | Matched event(s) | Classification | Reading |
|---|---|---|---|
| `failed_bob` | none | — | Miss: sshd logged a preauth disconnect, not a parser `Failed` hint. |
| `auth_alice` | remote-auth events | `ENTAILED` (remote copy) | Anchored remote evidence restores the login deleted locally. One audit duplicate is `UNSUPPORTED`. |
| `priv_alice` (`sudo id`) | remote sudo event | `ENTAILED` | Sudo escalation entailed from the anchored copy. |
| `install_systemctl` | unit-file event | `POSSIBLE` | Unit file is local/optional under A2; not entailed alone. |
| `service_start` | syslog Starting/Finished event | `UNSUPPORTED` | Negative result: whole-syslog source authenticity cannot be satisfied simultaneously for all deduped syslog events, so the matched event has no admissible support. |
| `cron_schedule` | `/etc/cron.d/lfire-backup` | `POSSIBLE` | Schedule present but optional under A2. |
| `account_mallory` | none as `account_change` | — | Miss: creation is visible as a sudo `useradd` privilege event; passwd is a state hint, not an account-change event. |
| `cron_exec` | syslog CRON event | `UNSUPPORTED` | Negative result under whole-syslog authenticity (see above). |
| `forged_mallory` (false) | local auth event | `UNSUPPORTED` | Correctly not entailed/possible as a finding; the forged local line forces no conclusion. |

## Parser defects found and fixed by this experiment

1. Ubuntu rsyslog writes ISO-8601 timestamps in `auth.log`; the original
   authlog parser only recognised traditional syslog timestamps.  Fixed in
   `src/lfire/parsers/authlog.py` (`_ISO_LINE_RE`, `parse_iso8601`).
2. systemd oneshot services log `Starting …`/`Finished …`, not only
   `Started …`.  Added Starting/Finished service-start hints.
3. Correlation dedup key now includes `unit`, so distinct service starts are
   not merged merely for sharing a time bucket.

## Limitations (must appear in the paper)

- One real VM scenario only; not a corpus.
- Source-scoped authenticity is conservative for large mixed logs: if
  correlation groups incompatible records from one file under one event, the
  whole source may become unauthenticatable and its events `UNSUPPORTED`.
  A future model needs within-source manipulation granularity or better dedup.
- `failed_bob` and `account_mallory` are parser/coverage misses, reported as
  such rather than converted into successes.
- The VM image is large (qcow2 ~521 MB, raw ~3.5 GB) and is kept under
  `experiments/vm/work/`; redistribute only the extracted artifacts, ground
  truth, hashes, and scripts unless the venue artifact policy permits images.


## Plaso baseline (bounded)

Plaso was not preinstalled.  The Kali apt package (`plaso` 20260119, binaries
`plaso-log2timeline`/`plaso-psort`) was installed with sudo supplied by the
operator; a pip install into a separate Python 3.13 venv also succeeds.
Bounded run on the extracted artifacts only (not the whole raw disk), apt tool shown:

```bash
plaso-log2timeline --storage_file /tmp/vm1.plaso \
  --parsers linux --timezone UTC --hashers none experiments/vm/results/extracted
plaso-psort -o l2tcsv -w experiments/vm/results/plaso_timeline.csv /tmp/vm1.plaso
```

Result: 1775 storage events (~12 s), exported to
`experiments/vm/results/plaso_timeline.csv`; mapped checks are in
`experiments/vm/results/plaso_summary.json`.  Plaso found alice SSH logins,
`sudo id`, `systemctl enable`, `useradd`, and the `/bin/true` cron run as
timeline entries.  It emitted no mallory SSH-login event for the forged naive-
timestamp line in a predominantly ISO-format `auth.log`, so the absence is a
parser/format outcome, not capability reasoning.  This bounded directory run
must not be presented as a whole-disk Plaso evaluation.
