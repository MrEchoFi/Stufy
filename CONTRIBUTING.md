# Contributing to Stufy

Thanks for helping improve Stufy.

## Development checks

```bash
gofmt -w .
go test -count=1 ./...
go test -race -count=1 ./...
go vet ./...
go build -trimpath -o build/stufy .
```

The migration shell-fixture integration tests require Bash and standard Linux utilities. They use fake commands and temporary directories; they must not be changed to call the host user's systemd manager.

For journal changes, read `docs/EVIDENCE-AND-JOURNAL.md` and `docs/JOURNAL-REGRESSION-TESTS.md`. Add cases for malformed records followed by valid records, missing/non-string `MESSAGE`, oversized records, partial coverage, and privacy of report output. Use the fake `journalctl` integration test; do not make ordinary unit tests depend on the host journal.

## Security-sensitive changes

- Never emit actual passwords, tokens, secret values, raw journal lines, or keyring file contents.
- Keep diagnosis read-only.
- Keep the synthetic PoC restricted to generated fixtures.
- Do not add a live systemd migration or live keyring repair command without a separate design and safety review.
- Treat unknown formats, access failures, partial journal coverage and ambiguous states as inconclusive/review-required.
- Add regression coverage for errors, cleanup, symlinks, output permissions and interrupted operations.
- Distinguish in-memory model tests, shell-fixture tests, read-only live observations and actual disposable-VM integration tests.

## Omarchy-related work

Before changing an upstream-related fixture:

1. Fetch the latest PR head and the exact migration file.
2. Record the commit, path and source blob SHA.
3. Check recent PR comments for proposed changes that are not yet on the branch.
4. Keep branch snapshots and discussion patches as separate named fixtures.
5. Preserve the local fixture SHA-256 and document any reduction/reconstruction.
6. Ask the current PR author before proposing overlapping code.
7. Do not attach real keyring files or raw journal logs.

## Reports

Review sanitized reports before publishing. Reports may still disclose local filenames and environment details. Never publish a user's keyring files.
