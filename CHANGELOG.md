# Changelog

## 0.2.3 — Journal Reliability & Evidence Accuracy

- Parses `journalctl -o json` as newline-delimited JSON, skips malformed/oversized records safely, and continues inspecting subsequent valid records.
- Reports per-boot physical lines, non-empty entries, valid JSON objects, malformed records, bounded malformed-line samples and unclassifiable `MESSAGE` fields.
- Distinguishes complete, partial, parse-error, inaccessible and unavailable journal coverage; malformed or truncated output is never presented as a clean journal.
- Caps journalctl output at 32 MiB per boot, boot-list probe output at 1 MiB and individual JSON records at 8 MiB.
- Adds regression coverage for malformed records between valid records, non-object JSON values, missing/non-string `MESSAGE`, oversized records, line-sample bounds and a fake-journalctl command integration test.
- Retains the three GNOME Keyring/PAM signature checks and secret/path sanitization.
- Updates report text, JSON schema documentation, samples, CI and release metadata to 0.2.3.

## 0.2.2 — Evidence Accuracy & Systemd Integration

- Added current/previous boot journal scopes, numeric boot-list validation and sanitized error states.
- Added no-follow keyring reads and symlink safety checks.
- Added provenance tracking for the pinned Omarchy PR branch and the separate December 3 discussion patch.
- Added isolated shell-fixture migration tests using fake systemd and recovery commands.
- Added read-only live user-systemd state inspection.
- Added atomic JSON reports with restrictive mode 0600.

## 0.2.1 — CLI and TUI Branding

- Added the requested Stufy ASCII logo to CLI help and the interactive TUI.
- Added `github.com/MrEchoFi` to CLI help and every TUI screen footer.
- Added branding and version regression tests.

## 0.2.0 — Stufy

- Renamed the project and CLI from KeyringGuard to Stufy.
- Added isolated systemd migration-state auditing.
- Added explicit PASS, REVIEW and FAIL evidence levels.
- Kept diagnosis read-only and the repair PoC restricted to generated synthetic data.
