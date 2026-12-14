# Offline ext4 image experiment

## Purpose

Verify that L-FIRE can process a genuine ext4 filesystem image read-only, rather than only
directories of pre-extracted files.

## Construction

A 64 MiB raw image was created and formatted with `mkfs.ext4 -d` from a synthetic root
tree. The tree contained:

- `/var/log/remote/auth.log` (SSH login for alice, sudo command)
- `/var/log/auth.log` (forged login for mallory)
- `/var/log/audit/audit.log` (PAM authentication and two EXECVE records)
- `/etc/passwd`, `/etc/shadow`, `/etc/sudoers` (including an extra uid-0 account)
- `/etc/crontab`, `/etc/systemd/system/backup.service`

Image SHA-256:

```
a03377a8e14d7a5ac3dbe35458fb86567e0ae6d06bef2e573d96585ac611f5c6
```

This is a synthetic image built for pipeline validation, not a captured host.

## Commands

```bash
lfire inspect-image evidence.dd
lfire extract evidence.dd --output extracted
```

`mmls` reports no partition table because this is a volume image (filesystem at offset 0).
`inspect_image` treats that as "no partitions" and extraction falls back to offset 0.
`fls -r -m /` listed the tree and `icat` extracted eight artifacts by inode.

## Result

The manifest marked `/var/log/remote/auth.log` as `external_remote` and all other artifacts
as `local_unanchored`. Analysis under A2 produced:

- 16 observations, 10 candidate events;
- 2 mandatory observations (remote auth records), 14 optional;
- 55 propositions;
- entailed: existence of the remote authentication and the sudo escalation, and their
  ordering;
- no trusted contradiction;
- the local forged mallory login, the unit file, cron entry, and passwd/shadow records
  remained possible but not entailed;
- solve time about 0.08-0.10 s and peak memory below 60 MB.

A correlation defect found during this experiment was fixed: an unattributed privilege
escalation was being linked to "the nearest login", and an undated configuration artifact
was being linked to an arbitrary prior escalation. Both links are now only created when
the identity or timestamp needed to justify them is present. This is an example of the
image path surfacing an ambiguity that the directory-only tests did not.

## Limitations

The image has no journal export, no service-start record, no deleted files, and no real
attacker activity. Its timestamps were set when the files were written; filesystem
metadata is not used as evidence in this run. The experiment validates the acquisition and
extraction path and the capability-aware abstention behaviour, not real-world accuracy.
