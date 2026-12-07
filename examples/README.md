# Stufy v0.2.3 sample reports

These sanitized reports were generated from synthetic fixtures or the pinned Omarchy PR #16626 migration fixtures. The diagnosis sample uses an empty temporary home and therefore shows journal/keyring unavailability in the build environment; it is not a report from a user's laptop.

- `stufy-diagnosis-sample.json` — empty-home diagnosis, without real keyring contents.
- `stufy-poc-sample.json` — synthetic keyring corruption-and-repair verification.
- `stufy-model-audit-sample.json` — deterministic in-memory comparison of the pinned PR-head snapshot and the December 3 proposed patch.
- `stufy-shell-integration-sample.json` — reduced migration fixtures executed with fake commands in a temporary directory.

Audit samples intentionally report `FAIL` against the pinned PR-head fixture for injected service/socket mask command failures. These are audited fixture findings, not failed Stufy build or unit tests. The proposed patch is a reconstructed discussion fixture rather than a merged upstream commit. See the main README and `docs/MIGRATION-AUDIT.md` for provenance and limitations.
