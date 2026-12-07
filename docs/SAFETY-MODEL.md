# Stufy Safety Model

Stufy inspects security-sensitive keyring metadata. Keyring files can contain credentials, so all file-content handling must be treated as sensitive.

## Non-negotiable rules

- Never print, serialize, upload, or include real secret values in test logs.
- Never attach a user's keyring file to an issue, pull request, or generated report.
- Diagnose is read-only.
- The PoC only repairs generated synthetic data and writes its repaired output separately.
- The migration audit uses an in-memory fake backend and never invokes systemd.
- No live repair command is included.
- Unrecognized or ambiguous formats are inconclusive, not automatically corrupt.
- No historical root cause is asserted unless evidence directly establishes it.

## Evidence levels

- **Confirmed observation:** the tested property itself was directly observed.
- **PASS:** a modeled test invariant passed.
- **REVIEW:** a condition needs expert judgment or real integration testing.
- **FAIL:** an explicit modeled invariant failed.
- **Inconclusive:** evidence is insufficient or the format is unsupported.

These labels describe evidence quality, not overall machine security.

## Repair safety

The synthetic PoC has an intentionally narrow fixture format. It verifies that a generated multiline value is escaped and round-trips using Stufy's fixture decoder. It does not establish that every GNOME Keyring file is recoverable, nor does it invoke the real GLib parser or GNOME Keyring daemon.

A production repair feature would require a reviewed parser, independent validation with GLib/GNOME Keyring, backups, atomic replacement, strict format recognition, explicit user consent, and extensive tests against synthetic fixtures. It must fail closed on ambiguity.

## Report hygiene

Reports omit secret values and raw journal lines. They may still include file names, file sizes, permission modes, and sanitized event names. Review every report before publishing it.
