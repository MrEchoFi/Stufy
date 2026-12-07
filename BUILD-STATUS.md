# Build and verification report — Stufy v0.2.3

Release: `0.2.3`  
Author attribution: `github.com/MrEchoFi`  
Build environment: Linux amd64, Go `go1.23.2`  
Go module: `github.com/MrEchoFi/stufy`  
External Go modules: none (standard library only)

## Release focus

Stufy v0.2.3 improves journal evidence reliability. `journalctl -o json` output is processed as newline-delimited JSON records. A malformed or oversized individual record is counted and skipped without preventing later valid records from being examined. The report exposes parser coverage counters and sanitized error codes, not raw journal message text.

The journal reader applies these bounds:

- Maximum individual NDJSON record: 8 MiB.
- Maximum journal output per boot: 32 MiB.
- Maximum boot-list probe output: 1 MiB.
- Maximum captured command stderr: 256 KiB.
- Maximum malformed line numbers retained in a report: 20.
- Maximum journal entries requested per boot: 5,000.

When the per-boot output cap is exceeded, that scope is rejected rather than treated as a healthy, complete result. Overlong individual records are drained through the next newline, counted, and skipped; parsing then resumes at the following record. Valid JSON objects whose `MESSAGE` field is absent or not a string are counted separately from malformed JSON.

## Automated source checks

The following checks passed against the staged v0.2.3 source:

| Check | Result |
|---|---|
| `gofmt` check | PASS |
| `go test -count=1 ./...` | PASS |
| `go test -race -count=1 ./...` | PASS |
| `go vet ./...` | PASS |
| `go test -cover ./internal/diagnose` | PASS — 80.8% statement coverage |
| GitHub Actions workflow YAML parse | PASS |

Journal regression coverage includes valid NDJSON records surrounding malformed entries, non-object JSON values, missing/non-string/null `MESSAGE` values, malformed-line sample caps, oversized-record skipping and resumption, output bounds, and an end-to-end fake-`journalctl` command test.

Coverage figure is for `internal/diagnose` only; this report does not claim a complete repository-wide coverage percentage.

## Release build and smoke checks

Both release binaries were rebuilt from this source tree with `CGO_ENABLED=0` and `-trimpath`:

- `dist/stufy-linux-amd64` — Linux x86_64, statically linked.
- `dist/stufy-linux-arm64` — Linux AArch64, statically linked.

The following release checks passed:

- `stufy version` returns `Stufy 0.2.3`.
- `stufy help` contains the requested ASCII branding and `github.com/MrEchoFi` attribution.
- Synthetic `stufy poc --json` returns `verified: true`.
- Model and shell audit JSON parse successfully and contain the expected pinned-PR-head findings (see audit scope below).
- Diagnosis JSON contains the v0.2.3 version and two boot-scope records.
- JSON report creation uses file mode `0600`.
- Read-only systemd JSON command returns a structured report. In this build container the user manager was unavailable, and Stufy reported it as unavailable rather than inferring unit states.
- TUI pseudo-terminal smoke test verified the logo, version, author attribution, and clean exit after `q`.
- `file` identifies both cross-build outputs as static Linux ELF executables; `ldd` reports the amd64 binary is not a dynamic executable.

## Migration audit fixtures

The audit deliberately distinguishes these artifacts:

1. Pinned Omarchy PR #16626 branch snapshot: `sattary/omarchy@91ff3e397b19f5a1a0581ea5bf07df4a8a3b1921`, file `migrations/1795886619.sh`, upstream Git blob SHA `179fcb98197782b4c6fb3956037b0d5ff1845a24`.
2. December 3 proposed patch in PR conversation comment `7377550510`. This is a reconstructed discussion fixture, not a merged commit or an updated PR branch.

Audit counts from this release:

| Audit | PASS | REVIEW | FAIL | Scenarios |
|---|---:|---:|---:|---:|
| In-memory model comparison | 6 | 7 | 2 | 15 |
| Bash shell-fixture integration | 12 | 10 | 2 | 24 |

The two FAIL cases in each PR-head audit are intentional injected failures: service-mask and socket-mask commands fail, but the pinned branch snapshot can still invoke the recovery helper. They are audit findings against the inspected migration fixture, not Stufy unit-test failures. The December 3 proposed patch is tested separately and passes those two mask-failure cases; other cases remain REVIEW.

Shell integration runs reduced/reconstructed migration fixtures in temporary directories with fake `systemctl`, `rm`, and recovery-helper executables placed first in `PATH`. Fixture hashes are local fixture hashes, not upstream Git blob hashes. The fake backend does not invoke the host systemd manager.

## Limitations and safety boundaries

- No claim of 100% accuracy or zero false positives is made.
- A malformed plaintext keyring candidate is a syntax observation; it does not prove the cause of a separate PAM unlock failure or identify the application that wrote it.
- Binary keyrings are identified by header only. Stufy does not decrypt them, validate their passwords, or extract saved items.
- No live keyring repair, rename, deletion, permission change, or password reset is implemented.
- `stufy diagnose` performs read-only keyring inspection and journal queries; reports omit raw log messages and secret values.
- `stufy audit --systemd` performs read-only current-user unit-state queries. It does not start, stop, mask, unmask, enable, disable, or reload units.
- Model and shell-fixture audits are not a real-systemd VM integration test. This release was not tested against a disposable VM user manager.
- Build-container journals and user systemd manager were unavailable; the smoke tests verified that Stufy reports these scopes as unavailable instead of claiming successful inspection.

## Relevant upstream context

- Omarchy PR #16626: https://github.com/omacom/omarchy/pull/16626
- December 3 proposed mask-failure patch discussion: https://github.com/omacom/omarchy/pull/16626#issuecomment-7377550510
- Pinned PR-head source: https://github.com/sattary/omarchy/blob/91ff3e397b19f5a1a0581ea5bf07df4a8a3b1921/migrations/1795886619.sh

Stufy is an independent diagnostic and test tool. Its results do not represent upstream approval, and any code contribution should be coordinated with the existing PR author.
