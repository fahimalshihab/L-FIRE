# Threat model and assumptions

## Adversary

The adversary has obtained a Linux account and, at the time of the incident, one of three
capability levels:

| Profile | Capability | Typical means |
|---|---|---|
| A0 | unprivileged user | stolen or guessed credentials, user-level code execution |
| A1 | privileged user | sudo rights, setuid helper, service account with broad rights |
| A2 | root | local privilege escalation, kernel exploit, console access |

The adversary may read, create, modify, truncate, or delete any artifact that the
capability level permits, including authentication logs, audit records, journal files,
systemd units, cron entries, account databases, sudoers, and filesystem metadata. The
adversary may plant records for events that never happened (evidence counterfeiting) and
may remove records for events that did happen (evidence suppression). The adversary is
assumed not to control evidence that was exported off-host before compromise, nor media
that is write-once or cryptographically sealed at acquisition.

The adversary is not assumed to have:

- physical control over the acquisition process or the analyst's workstation;
- the ability to forge a strong integrity anchor (remote export, sealed storage,
  immutable media) without detection;
- a kernel implant that survives into the acquired image while hiding its own effects;
- the ability to alter the acquired image after hashing.

These exclusions bound the claims. L-FIRE reasons about what the evidence permits under a
declared capability; it does not prove that the image is free of kernel-level deception.

## Evidence assumptions

1. The image is acquired read-only and hashed; the hash is recorded before analysis.
2. Artifacts are parsed without executing attacker-controlled content.
3. Timestamps are interpreted in a declared clock domain. Naive syslog timestamps are
   resolved with an explicit year assumption and can be off by clock skew.
4. An acquisition hash proves integrity relative to the acquired bytes. It does not prove
   that the bytes were authentic before acquisition.
5. Absence of a record is not, by itself, evidence that an event did not occur.
6. Causal constraints are introduced only for documented technical dependencies; temporal
   proximity is never treated as causation.

## Trust classes

An observation is **mandatory** when its integrity anchor survives the declared
capability: `crypto_sealed`, `external_remote`, or `immutable_media`. Otherwise it is
**optional** testimony: it may be true, but the solver may set its authenticity false
without contradicting the trusted evidence.

The essential distinction is between:

- **manipulable** local artifacts (root-writable logs, units, cron, account databases);
- **independently anchored** artifacts (remote syslog, sealed audit export, write-once
  media);
- **hash-verified at acquisition**, which is a separate property and is not equated with
  pre-acquisition authenticity;
- **unknown** provenance, which is treated conservatively.

## What counts as a conclusion

A conclusion is a proposition about event existence or ordering. It is reported as
ENTAILED only when it holds in every trusted reconstruction, CONTRADICTED when the trusted
evidence excludes it, POSSIBLE when some admissible interpretation supports it, and
UNRESOLVED when the solver cannot decide or the trusted base is inconsistent. A
contradictory trusted base yields no timeline, only the conflict and its tracked core.
