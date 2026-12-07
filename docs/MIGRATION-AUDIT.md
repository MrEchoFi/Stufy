# Omarchy migration-safety audit

## Purpose

The audit targets the masking, stopping, recovery and cleanup sequence discussed in Omarchy PR #16626. Stufy pins and evaluates the inspected branch snapshot separately from a proposed discussion patch; it does not assume the discussion patch has been applied to the branch.

## Pinned references

- PR: [omacom/omarchy #16626](https://github.com/omacom/omarchy/pull/16626)
- Branch snapshot: [sattary/omarchy at 91ff3e397b19f5a1a0581ea5bf07df4a8a3b1921](https://github.com/sattary/omarchy/blob/91ff3e397b19f5a1a0581ea5bf07df4a8a3b1921/migrations/1795886619.sh)
- Source file: `migrations/1795886619.sh`
- Upstream source blob SHA: `179fcb98197782b4c6fb3956037b0d5ff1845a24`
- Proposed patch discussion: [December 3 issue comment](https://github.com/omacom/omarchy/pull/16626#issuecomment-7377550510)

The local shell fixtures are reduced/reconstructed behavioral artifacts. Their SHA-256 values identify the embedded fixture bytes, not the upstream source blob.

## Commands

```bash
stufy audit
stufy audit --json
stufy audit --integration
stufy audit --integration --json
stufy audit --systemd
stufy audit --systemd --json
```

## Main scenarios

The fake-command shell tests inject:

- failed service or socket runtime mask;
- existing runtime or persistent masks;
- unavailable user manager;
- stop failure;
- recovery-helper failure;
- unmask failure with direct runtime mask file fallback;
- failure of both unmask and direct removal;
- unit restart failure;
- normal completion.

The PR-head snapshot ignores a failed `mask --runtime` command in the inspected source. The December 3 patch checks the command and aborts on failure. That difference is intentionally visible in the audit output.

The proposed discussion patch does not explicitly special-case `masked-runtime`; in the fixture, attempting `mask --runtime` against an existing runtime mask fails closed. This is marked `REVIEW`, because maintainers must decide whether a pre-existing runtime mask should be accepted as already satisfying the precondition or cause an abort.

When the user-manager `show-environment` query fails, both source candidates retain an outer conditional and continue to the repair command. Stufy marks this `REVIEW`; it does not assume the daemon cannot be active or socket-activated.

The migration suppresses some cleanup and restart errors. Stufy marks forced cleanup/restart failures `REVIEW` rather than asserting a real manager's final state from a fake backend.

## Report semantics

- `PASS`: this test fixture met its exact assertion.
- `REVIEW`: the test exposed an ambiguity or behavior requiring maintainer/VM judgment.
- `FAIL`: the selected snapshot violated a stated invariant.

The command can return exit status `1` if any scenario is `FAIL`. This is expected when the pinned PR-head fixture fails the injected mask-failure scenario; it does not mean Stufy failed to build or its Go tests failed.
