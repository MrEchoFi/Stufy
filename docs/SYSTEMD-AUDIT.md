# Systemd audit modes and integration boundaries

Stufy has three different audit modes. They intentionally provide different levels of evidence.

## 1. `stufy audit`: deterministic Go model

This compares two explicitly named candidates:

- the inspected PR-head migration snapshot;
- the December 3 discussion patch.

It invokes no shell and no systemd commands. It is useful for quickly checking the stated invariants and showing why the two candidates must not be conflated.

## 2. `stufy audit --integration`: shell fixtures with fake commands

This mode executes reduced/reconstructed Bash fixtures using a temporary home, temporary runtime directory and minimal child environment. The fake `systemctl`, `rm`, and `omarchy-keyring-repair` commands are placed first in `PATH`.

The suite covers:

- service-mask failure;
- socket-mask failure and rollback;
- pre-existing runtime mask;
- pre-existing persistent mask;
- unavailable user manager;
- stop failure;
- recovery-helper failure and EXIT cleanup;
- unmask failure with direct file-removal fallback;
- failure of both cleanup removal mechanisms;
- restart failure;
- normal success path.

Every candidate is tested separately, producing 24 scenario results. A `FAIL` against the PR-head snapshot is a finding about the pinned fixture, not a failure of Stufy's own test suite.

### Provenance

The PR-head snapshot is pinned to:

- repository: `sattary/omarchy`;
- commit: `91ff3e397b19f5a1a0581ea5bf07df4a8a3b1921`;
- path: `migrations/1795886619.sh`;
- upstream Git blob SHA: `179fcb98197782b4c6fb3956037b0d5ff1845a24`.

The fixture is a reduced behavior transcription, not a byte-identical copy of the upstream file. Its own SHA-256 identifies the local fixture.

The proposed patch fixture is reconstructed from the PR-head migration plus the December 3 discussion diff at [issuecomment-7377550510](https://github.com/omacom/omarchy/pull/16626#issuecomment-7377550510). It is not an upstream commit and is not represented as merged.

## 3. `stufy audit --systemd`: live read-only inspection

This mode queries the real current user's systemd manager using only:

- `systemctl --user show-environment` (stdout is discarded);
- `systemctl --user is-active` for the keyring service and socket;
- `systemctl --user is-enabled` for the keyring service and socket.

The report stores only recognized state strings, query statuses, and a conclusion that explicitly says this is not a migration-safety certification. It does not issue start, stop, mask, unmask, enable, disable, reload, or daemon-reload operations.

`masked` and `masked-runtime` are kept distinct. Systemd documents these as separate `is-enabled` states; `is-active` may also report `maintenance` or `refreshing` on supported versions ([systemctl manual](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)). A unit may have a persistent mask or a runtime mask. The tool does not assume that a pre-existing runtime mask belongs to the migration under test.

## Real-systemd VM testing is still required

The shell-fixture tests do not prove runtime manager behavior, unit search path semantics, systemd cache behavior, or distro-specific service activation. Before submitting a claim about the real migration, use a disposable VM with a disposable user account and no personal keyring data. Capture:

- exact VM image and systemd version;
- unit files and their initial state;
- whether each mask is persistent or runtime;
- command exit status and state before/after;
- whether repair was invoked;
- cleanup result and service/socket activation state.

Do not run the actual recovery migration against the developer's everyday desktop or real GNOME Keyring collection. Stufy deliberately does not execute it automatically.

## Interpretation

- `PASS` means the specific model or fake-shell invariant held.
- `REVIEW` means the scenario is ambiguous or requires a real user manager/VM.
- `FAIL` means the named fixture violated the explicit invariant.

A `PASS` from a fake backend must never be described as a real-systemd integration pass.
