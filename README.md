# Stufy

Author: [github.com/MrEchoFi](https://github.com/MrEchoFi)

**Stufy is a Go-based Linux AppSec TUI and CLI for GNOME Keyring integrity diagnostics, journal evidence inspection, and systemd migration-safety auditing.**

Stufy is designed to report observations with explicit scope and limitations. It does not promise zero false positives, infer an unobserved root cause, extract secrets, or modify a user's live keyrings. It uses only the Go standard library.

> **Safety contract:** `diagnose` is read-only. `poc` repairs only generated synthetic data. `audit` compares pinned migration fixtures and runs them only with a fake `systemctl`, `rm`, and recovery command in a temporary directory. `audit --systemd` makes read-only queries to the current user's real systemd manager. No live keyring repair or real migration execution is included.

## Release v0.2.3

### What changed

- Journal inspection parses `journalctl -o json` as newline-delimited JSON, continues after malformed records, and reports valid/malformed record counts and bounded line-number samples.
- Journal output is memory-bounded (32 MiB per boot, 8 MiB per JSON line, 1 MiB for boot-list probing); truncated output is rejected rather than treated as healthy.
- Journal reports distinguish complete, partial, parse-error, inaccessible and unavailable coverage, and count records whose `MESSAGE` field cannot be classified.
- Journal probing validates that `journalctl --list-boots` produced a boot row. A response such as `No journal files were found` is reported as unavailable, not as an empty/healthy journal.
- Recognizes the three GNOME Keyring/PAM message signatures relevant to the reported Omarchy scenario and reports counts without raw log messages or file paths.
- Uses no-follow file opens for keyring files and the default alias, refuses to traverse a symlinked keyring directory, applies file-size limits, and emits no secret values.
- Separates the actual inspected Omarchy PR #16626 branch snapshot from the December 3 discussion patch. The branch snapshot and patch are different artifacts and are never conflated.
- Adds source provenance: pinned repository reference, upstream Git blob SHA, local fixture SHA-256 values, and notes explaining that the shell fixtures are reduced/reconstructed test artifacts rather than byte-identical upstream files.
- Adds shell-fixture integration tests that execute the migration scripts with fake commands in a temporary home/runtime directory. The fake systemd backend cannot call the host systemd manager.
- Adds a live, read-only user-systemd inspector (`stufy audit --systemd`) that records only unit state strings. It discards `show-environment` output.
- Adds cases for pre-existing persistent/runtime masks, manager unavailability, repair failures, restart failures, cleanup failures and the successful path.
- Writes JSON reports atomically with mode `0600`, replacing a report-path symlink rather than writing through it.
- Retains the Stufy ASCII logo and `github.com/MrEchoFi` attribution in CLI help and the TUI.

### Features

- Interactive terminal UI and CLI.
- Read-only GNOME Keyring metadata inspection: default alias, file names, sizes, permissions, format signatures, symlink handling and case-only filename collisions.
- Plaintext key-file syntax checks and line-number evidence for bare lines, including lines following a `secret=` property.
- Sanitized journal matching for:
  - `keyring was in an invalid or unrecognized format`
  - `gkr-pam: no password is available for user`
  - `gkr-pam: couldn't unlock the login keyring`
- Current and previous boot journal scope, with an explicit 5,000-entry limit per boot, parser accounting, and sanitization.
- Synthetic corruption-and-repair PoC using generated data and a separate output file.
- In-memory model comparison and shell-fixture migration audit for Omarchy PR #16626.
- Read-only live user-systemd unit-state inspection.
- JSON reports with restrictive file permissions.
- Linux amd64 and arm64 release builds.

## Commands

```bash
stufy                  # Open the interactive TUI
stufy help              # Show the logo, command help and author profile
stufy version           # Print the version

stufy diagnose          # Read-only keyring and journal diagnosis
stufy diagnose --json   # Sanitized JSON diagnosis
stufy diagnose --report stufy-diagnosis.json

stufy poc               # Synthetic corruption/repair PoC
stufy poc --keep        # Keep generated fixtures under ./artifacts
stufy poc --json        # JSON PoC result

stufy audit             # Compare in-memory PR-head and proposed-patch models
stufy audit --json
stufy audit --integration        # Execute reduced shell fixtures using fake commands
stufy audit --integration --json
stufy audit --systemd             # Read-only live user-systemd unit status
stufy audit --systemd --json
stufy audit --report audit.json   # Atomic JSON report, mode 0600
```

`audit --integration` and `audit` can return exit status `1` when a scenario is classified `FAIL`. For the PR-head fixture this is an expected audit finding: the inspected source snapshot ignores a failed runtime-mask operation and can still invoke the recovery helper. It is not a Go build or test failure. The December 3 proposed discussion patch is reported separately.

## Diagnosis behavior and accuracy

Stufy recognizes the GNOME Keyring binary header and a plaintext key-file candidate beginning with `[keyring]`. It does not decrypt binary keyrings, validate their passwords, or establish whether any saved item is recoverable. Plaintext syntax analysis reports line numbers and whether malformed lines appear after a `secret=` property; this is consistent with malformed multiline secret data, but does not prove which application wrote it.

The journal reader:

1. Locates `journalctl` and probes `journalctl --list-boots --no-pager`.
2. Verifies that the boot listing includes a numeric boot-index row; no journal files or no boot rows are classified as unavailable.
3. Reads at most the most recent 5,000 entries from boot `0` and boot `-1` as JSON while requesting `MESSAGE`; journalctl may still include mandatory cursor/timestamp/boot metadata. Stufy decodes only `MESSAGE` and discards the other fields.
4. Counts the supported signatures without retaining or outputting raw messages.
5. Reports `inspected`, `partial`, `inaccessible-or-error`, or `unavailable` and gives each scope its own status and error code.

A missing journal, insufficient permissions, a missing previous boot, rotated logs, the record limit, or unsupported `journalctl` options can limit coverage. **No matching signature is not proof that the system is healthy.** See [journal evidence semantics](docs/EVIDENCE-AND-JOURNAL.md) and the [journal parser regression plan](docs/JOURNAL-REGRESSION-TESTS.md).

## Migration audit: provenance and scope

Stufy evaluates two distinct artifacts related to Omarchy PR #16626:

1. **PR-head snapshot:** `sattary/omarchy`, commit `91ff3e397b19f5a1a0581ea5bf07df4a8a3b1921`, file `migrations/1795886619.sh`, upstream Git blob SHA `179fcb98197782b4c6fb3956037b0d5ff1845a24`.
2. **December 3 proposed patch:** a discussion comment on PR #16626 (`issuecomment-7377550510`), not a merged commit and not proof of the current PR branch implementation.

Stufy embeds reduced/reconstructed shell fixtures that preserve the relevant control flow. The SHA-256 values in the report identify those local fixtures; they are **not** the upstream Git blob SHA and do not claim byte-for-byte source identity. The report prints the pinned upstream URL and both fixture hashes.

- `stufy audit` runs deterministic Go behavioral models.
- `stufy audit --integration` executes the embedded Bash fixtures in temporary directories. Fake `systemctl`, `rm`, and `omarchy-keyring-repair` commands are placed first in a minimal child `PATH`. The real host systemd manager and keyring directory are not accessed.
- `stufy audit --systemd` queries the current user's real systemd manager using only `show-environment`, `is-active`, and `is-enabled`. Environment values are discarded; no unit state is changed. This is observation, not migration validation.

The shell-fixture audit is **not** a real-systemd VM integration test. A maintainer/contributor must run the current migration in a disposable VM before treating runtime behavior as established. See [migration audit details](docs/MIGRATION-AUDIT.md) and [systemd testing boundaries](docs/SYSTEMD-AUDIT.md).

## Evidence statuses

- **PASS:** the stated invariant held in the named model or fake-command shell fixture.
- **REVIEW:** the outcome needs maintainer judgment or a real-systemd VM test. It is not a confirmed vulnerability.
- **FAIL:** the named fixture violated the stated invariant.
- **Confirmed observation:** a property was directly observed (for example, a keyring-looking text file contains bare lines).
- **Inconclusive:** the tool lacks enough evidence or cannot inspect the target safely.

A PASS in a fake backend does not certify the actual systemd manager, distro packaging, or a live user's keyring.

## Build and test

Requirements: Go 1.23+, Bash, Linux for the full diagnostic and shell-fixture paths.

```bash
gofmt -w .
go test -count=1 ./...
go test -race -count=1 ./...
go vet ./...
go build -trimpath -o build/stufy .
```

Cross-build release binaries:

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o dist/stufy-linux-amd64 .
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o dist/stufy-linux-arm64 .
```

No external Go modules are required. See [contribution and testing instructions](CONTRIBUTING.md).

Sample outputs generated by this release are available in [`examples/`](examples/README.md). Audit examples intentionally contain `FAIL` findings for the pinned PR-head behavior under injected mask failures; these are audit findings, not Stufy test failures.

## Privacy and safety

- Keyring contents and secret values are never included in reports.
- Raw journal lines, usernames embedded in journal messages, and absolute journal file paths are not exported.
- Reports can contain keyring file names, sizes, modes, event counts, unit names, and line numbers; review them before publishing.
- Diagnosis reads the keyring-looking files only; it never writes, renames, deletes or changes their permissions.
- Symlinks are not followed for the keyring directory, alias, or keyring files.
- No live repair is included. The synthetic PoC repairs generated files only.
- `audit --systemd` is read-only. `audit --integration` runs fakes inside a temporary directory.

## Omarchy contribution context

Stufy is intended to provide independent reproduction evidence and regression cases relevant to Omarchy's GNOME Keyring recovery work. Check the current PR head and discussion before submitting anything; coordinate with the existing PR author and avoid duplicate patches. Share only sanitized reports and clearly state which checks were fake-backend, shell-fixture, or real-VM tests.

- [Omarchy PR #16626](https://github.com/omacom/omarchy/pull/16626)
- [December 3 proposed mask-failure patch discussion](https://github.com/omacom/omarchy/pull/16626#issuecomment-7377550510)
- [Pinned PR-head migration source](https://github.com/sattary/omarchy/blob/91ff3e397b19f5a1a0581ea5bf07df4a8a3b1921/migrations/1795886619.sh)

## License

MIT. See [LICENSE](LICENSE).
