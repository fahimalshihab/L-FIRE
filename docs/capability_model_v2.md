# Capability model v2

## Principle

A privilege label alone does not prove that a particular artifact could have
been manipulated.  Version 2 therefore assesses each observation from, in
order:

1. declared integrity anchor (strong anchors only if the investigation policy
   trusts declared anchors);
2. collected Linux security metadata (`ArtifactSecurity`: owner, group, mode,
   ACLs, Linux capabilities, immutable/append-only flags, logging service,
   audit enablement, remote forwarding/independence, clock-set capability);
3. the default source-type policy table.

Unknown metadata falls back to the source table.  Unknown provenance remains
optional under every profile.  An acquisition hash proves integrity relative
to acquisition only; it is never authenticity before acquisition.

## Profiles

| Profile | Meaning in the model |
|---|---|
| A0 | Unprivileged local user. Can write world-writable artifacts, own-user artifacts under the stated identity rule, and user-owned paths. |
| A1 | Sudo-level subject as constrained by the default policy. Can alter units/cron/account configuration and group-writable privileged artifacts; cannot rewrite root append-only telemetry unless `sudo_grants_root_telemetry=True` or a specific grant applies. |
| A2 | Root-equivalent subject. Can clear immutable/append-only flags when `root_can_clear_immutable=True`, can compromise local logging services, and can set the clock when that capability is in scope. |
| Custom | Investigation policy may add Linux-capability grants and source-table overrides. |

## Default source matrix (fallback when security metadata is absent)

| Source | A0 | A1 | A2 | Direct/indirect manipulation | Independent integrity? |
|---|---:|---:|---:|---|---|
| auth.log / auditd / journald | M | M | O | A2 direct write or local service compromise | No, unless sealed/remote |
| filesystem metadata | M | M | O | A2 direct metadata manipulation | No |
| systemd units | M | O | O | A1/A2 write under `/etc/systemd/system`; A1 often via sudo | No |
| cron | M | O | O | A1/A2 write system crontabs; user crontabs handled by path/owner metadata | No |
| passwd | M | O | O | A1/A2 account tools or direct edit | No |
| shadow / sudoers | M | M | O | A2 direct; A1 only if a specific sudoers grant is declared | No |
| unknown provenance | O | O | O | Unknown producer | No |
| strong anchor (`crypto_sealed`, `external_remote`, `immutable_media`) | M | M | M | Not host-writable by construction | Yes, as an analyst assumption |

`M` = mandatory, `O` = optional testimony.

## Security-metadata rules

Implemented in `src/lfire/evidence/capabilities.py::_security_decision`:

- `independent_anchor=True`: mandatory if anchors are trusted by policy;
  optional if `assume_anchors_honest=False`.
- `immutable=True`: mandatory for A0/A1; optional for A2 only when
  `root_can_clear_immutable=True`.
- `append_only=True`: mandatory for A0/A1 (unless A1 telemetry rewrite is
  explicitly granted); optional for clearing-root A2.
- Linux capabilities: default grants for `CAP_DAC_OVERRIDE`,
  `CAP_DAC_READ_SEARCH`, `CAP_LINUX_IMMUTABLE`, and `CAP_SYS_ADMIN` apply to
  A2.  `CapabilityPolicy.linux_capability_profiles` can grant a capability to
  A0/A1 for a specific host/service.
- World-writable mode (`mode & 0o002`): optional for every local profile.
- Owner/user path: A0 optional only for the attacker's own/user-owned path.
- Group-writable privileged group (`adm`, `systemd-journal`, `sudo`, `wheel`,
  `root`): optional for A1/A2.
- Write ACLs: optional for the named user under A0, or for A1/A2.
- `clock_set_capable=True`: optional under A2 because timestamps, not only
  record bytes, are manipulable.
- Local `logging_service` under A2: optional through service compromise,
  unless an independent anchor/collector applies.

## Worked examples

| Artifact metadata | A0 | A1 | A2 | Reason |
|---|---:|---:|---:|---|
| `/var/log/auth.log`, root:adm 0640, rsyslog, no anchor | M | M | O | A2 can rewrite/compromise local logging |
| Same, append-only | M | M | O* | survives A1; clearing root can remove flag |
| Same, immutable, root cannot clear (policy) | M | M | M | flag cannot be cleared in the declared model |
| `/etc/systemd/system/x.service`, root 0644 | M | O | O | A1 sudo can install units by default policy |
| `/var/spool/cron/crontabs/alice`, owner alice | O | O | O | user-owned crontab |
| Remote-forwarded auth log, independent collector | M | M | M | integrity independent of host |
| Declared `external_remote`, policy distrusts anchors | O | O | O | anchor is an untrusted declaration |
| Unknown source, no metadata | O | O | O | conservative fallback |

## Host configuration checks performed during the upgrade

On the development host (Kali), representative metadata agreed with the
fallback assumptions: `/etc/passwd` root:root 0644, `/etc/shadow` root:shadow
0640, `/etc/sudoers` root:root 0440, `/etc/crontab` root:root 0644,
`/var/log/journal` root:systemd-journal 2755, and `lsattr` showed no immutable
flag on `/etc/passwd`.  These are configuration observations, not proof for
target hosts.  Phase 4 must repeat equivalent checks inside the acquired VM
image and record deviations as ground-truth-adjacent collection metadata (not
solver input beyond the manifest).

## Tests

`tests/unit/test_capability_v2.py` covers world-writable artifacts, A1 vs A2
root telemetry, immutable/append-only handling, custom Linux-capability
grants, independent remote collection, distrusted declared anchors, unknown
provenance, and clock-set capability.

## Limitations

- ACL parsing is intentionally small: write ACL text is recognised, full POSIX
  ACL evaluation is not implemented.
- sudoers policy is not parsed.  A1 remains a declared assumption unless an
  investigation supplies a narrower/wider policy.
- Service compromise is modelled at profile level, not by auditing each
  daemon binary.
- VM-level validation of these defaults is Phase 4 work; until then the paper
  must describe the table as a declared default policy, not an empirical law.
