# Stufy

**Linux Keyring Integrity & Systemd Migration-Safety TUI**

Stufy is an open-source Linux diagnostic tool written in Go. It helps
you inspect GNOME Keyring-related files and journal evidence, understand
possible keyring configuration problems, and review the safety of
selected systemd migration workflows.

It provides an interactive terminal interface as well as command-line
and JSON output for users who prefer scripts or structured reports.

> **Important:** Stufy is a diagnostic and auditing tool. It does not
> automatically repair your real keyrings. Its proof-of-concept (PoC)
> operates on generated synthetic data, not your live keyring files.

[![Latest
Release](https://img.shields.io/github/v/release/MrEchoFi/Stufy?display_name=tag)](https://github.com/MrEchoFi/Stufy/releases)
[![License](https://img.shields.io/github/license/MrEchoFi/Stufy)](https://github.com/MrEchoFi/Stufy)

------------------------------------------------------------------------

## Contents

-   [Why Stufy?](#why-stufy)
-   [What Stufy can do](#what-stufy-can-do)
-   [Demo video](#demo-video)
-   [Installation](#installation)
-   [Quick start](#quick-start)
-   [Commands](#commands)
-   [Understanding the results](#understanding-the-results)
-   [Safety and privacy](#safety-and-privacy)
-   [System requirements](#system-requirements)
-   [Troubleshooting](#troubleshooting)
-   [Development and testing](#development-and-testing)
-   [Limitations](#limitations)
-   [Upstream Validation and Recognition](#upstream-validation-and-recognition)
-   [Contributing](#contributing)
-   [Author](#author)

------------------------------------------------------------------------

## Why Stufy?

Linux keyring problems can be confusing. A login prompt, an unreadable
keyring file, or a journal message may have several possible
explanations. Systemd migration scripts can also fail in ways that are
difficult to reproduce safely.

Stufy brings useful checks into one terminal application:

-   Inspect keyring-related files without printing secret values.
-   Identify suspicious file-format and filename-casing conditions.
-   Review relevant GNOME Keyring and PAM journal messages.
-   See whether journal inspection was complete or limited.
-   Exercise selected migration-safety scenarios in isolated test
    fixtures.
-   Export structured JSON or a human-readable report.

Stufy is designed to make evidence easier to understand. It
distinguishes observed findings from possible explanations instead of
claiming that every warning proves a particular root cause.

## What Stufy can do

### Keyring diagnostics

The `diagnose` command performs read-only checks that can include:

-   Keyring file candidates and their detected formats.
-   Basic file and permission information.
-   The default keyring alias and related filename-casing conditions.
-   Relevant GNOME Keyring and PAM messages from the system journal.
-   Journal parsing statistics, including malformed or oversized
    records.
-   An indication when the available journal inspection is partial or
    unavailable.

Stufy does not display keyring passwords, secret values, or stored item
contents in its diagnostic output.

### Synthetic proof of concept

The `poc` command demonstrates selected parser and diagnostic behavior
using generated synthetic data. It is intended for learning and
reproducible testing.

It does **not** attempt to repair, rewrite, or otherwise modify a real
GNOME Keyring.

### Systemd migration-safety audit

The `audit` command evaluates selected systemd migration behavior. Its
integration fixtures use temporary test environments and fake
`systemctl` commands to exercise scenarios such as:

-   Service or socket masking failures.
-   Cleanup and restoration paths.
-   Runtime-mask handling.
-   Restart and manager-availability outcomes.

The integration audit can compare a pinned upstream migration snapshot
with a separately reconstructed discussion patch. A reconstructed
discussion patch is not the same thing as an upstream merged commit.

The `--systemd` mode performs read-only queries against the current
user's systemd manager. It does not apply changes to services or
sockets.

------------------------------------------------------------------------

## Demo video

The short screen recording & screenshot of TUI, below demonstrates Stufy's terminal workflow,
including launching the application, checking its version, viewing the
help output, and opening the interactive interface.

**Screen Record:**


https://github.com/user-attachments/assets/5adcc00a-abd9-496c-b4aa-331656d93b73




If Git hosting interface does not render the player, use the
[direct demo video link](stufy_screcord.mp4).

**TUI Interface**


<img width="1404" height="638" alt="TUI_Stufy" src="https://github.com/user-attachments/assets/d6e3b667-52b0-44dd-abf0-7335346605db" />



------------------------------------------------------------------------

## Installation

### Option 1: Download a prebuilt Linux binary

Prebuilt binaries are published on the [Stufy Releases
page](https://github.com/MrEchoFi/Stufy/releases).

  Linux architecture   Release asset
  -------------------- ----------------------------
  x86_64 / AMD64       `stufy-linux-amd64`
  ARM64 / AArch64      `stufy-linux-arm64`

#### Install automatically (recommended)

This script detects your CPU architecture, downloads the matching v0.2.3
binary, and installs it in `~/.local/bin`. It does not require root
privileges.

``` bash
set -eu

VERSION="v0.2.3"
REPO="MrEchoFi/Stufy"

case "$(uname -m)" in
  x86_64|amd64)
    ARCH="amd64"
    ;;
  aarch64|arm64)
    ARCH="arm64"
    ;;
  *)
    echo "Unsupported architecture: $(uname -m)"
    exit 1
    ;;
esac

ASSET="stufy-${VERSION}-linux-${ARCH}"
URL="https://github.com/${REPO}/releases/download/${VERSION}/${ASSET}"
INSTALL_DIR="${HOME}/.local/bin"

mkdir -p "$INSTALL_DIR"
curl -fL "$URL" -o "${INSTALL_DIR}/stufy"
chmod 755 "${INSTALL_DIR}/stufy"

echo "Stufy installed to ${INSTALL_DIR}/stufy"
"${INSTALL_DIR}/stufy" version
```

If `stufy` is not found when you open a new terminal, make sure
`~/.local/bin` is on your `PATH`. For Bash or Zsh, you can add this line
to your shell startup file:

``` bash
export PATH="$HOME/.local/bin:$PATH"
```

Then reload your shell configuration or open a new terminal.

#### Install manually

1.  Open the [Releases
    page](https://github.com/MrEchoFi/Stufy/releases).
2.  Download the binary matching your architecture.
3.  Open a terminal in the download directory.
4.  Make the binary executable and run it.

Example for x86_64:

``` bash
chmod +x stufy-linux-amd64
./stufy-linux-amd64 version
```

Example for ARM64:

``` bash
chmod +x stufy-linux-arm64
./stufy-linux-arm64 version
```

### Option 2: Run without installing

You can run the downloaded binary directly from its current directory:

``` bash
chmod +x ./stufy-linux-amd64
./stufy-linux-amd64
```

Choose the ARM64 filename instead if you are using an ARM64 system.

------------------------------------------------------------------------

## Quick start

Once Stufy is installed, open a terminal and run:

``` bash
stufy
```

This opens the interactive terminal interface.

For a first diagnostic, run:

``` bash
stufy diagnose
```

To check the installed version:

``` bash
stufy version
```

To see the built-in help:

``` bash
stufy help
```

### A simple first-use workflow

1.  Run `stufy` to open the interactive interface.
2.  Choose the diagnostic option to inspect keyring-related evidence.
3.  Review any findings and their evidence carefully.
4.  If you need machine-readable output, run `stufy diagnose --json`.
5.  If you are reviewing migration behavior, use `stufy audit` and read
    its scope and limitations before interpreting the results.

------------------------------------------------------------------------

## Commands

  -----------------------------------------------------------------------
  Command                             Description
  ----------------------------------- -----------------------------------
  `stufy`                             Open the interactive terminal
                                      interface.

  `stufy help`                        Display command help and safety
                                      notes.

  `stufy version`                     Display the installed version.

  `stufy diagnose`                    Run read-only keyring and journal
                                      diagnostics.

  `stufy diagnose --json`             Print diagnostic results as JSON.

  `stufy poc`                         Run the synthetic proof-of-concept
                                      demonstration.

  `stufy poc --keep`                  Keep the generated synthetic PoC
                                      workspace for inspection.

  `stufy audit`                       Run the migration-safety audit.

  `stufy audit --json`                Print audit results as JSON.

  `stufy audit --report`              Generate a human-readable audit
                                      report.

  `stufy audit --integration`         Run isolated migration integration
                                      fixtures using fake systemd
                                      commands.

  `stufy audit --systemd`             Perform read-only checks against
                                      the current user's systemd manager.
  -----------------------------------------------------------------------

Run `stufy help` on your installed version for the authoritative list of
available commands and options.

### JSON output

Use JSON output when you want to save results, process them with another
tool, or inspect fields in a structured format.

``` bash
stufy diagnose --json
stufy audit --json
```

You can redirect the output to a file:

``` bash
stufy diagnose --json > stufy-diagnosis.json
stufy audit --json > stufy-audit.json
```

Review reports before sharing them. Although Stufy is designed not to
emit secret values, diagnostic output can still reveal local paths,
usernames, host details, and system configuration.

------------------------------------------------------------------------

## Understanding the results

Stufy reports evidence and status information. Interpret findings in
context.

-   **Finding:** A condition Stufy observed and considers relevant to
    the diagnostic or audit.
-   **Evidence:** The file metadata, parser result, journal signature,
    or test outcome supporting a finding.
-   **Partial journal coverage:** Stufy could not inspect the complete
    requested journal range, for example because a configured record
    limit was reached.
-   **Review:** A scenario that deserves manual review or additional
    validation. It is not automatically proof of a defect.
-   **Pass / Fail:** The outcome of a specific test fixture or check,
    not a guarantee about every possible real-system state.

A journal message is evidence that a message was logged; it does not, by
itself, prove the underlying cause. Likewise, an audit result from a
fake-command fixture should not be treated as a real-systemd integration
test.

------------------------------------------------------------------------

## Safety and privacy

Stufy is designed to favor inspection over modification.

  -----------------------------------------------------------------------
  Area                                Behavior
  ----------------------------------- -----------------------------------
  Live keyring diagnostics            Read-only.

  Secret values                       Not intentionally displayed in
                                      diagnostic output.

  Synthetic PoC                       Uses generated test data; does not
                                      repair live keyrings.

  Integration audit                   Uses isolated fixtures and fake
                                      `systemctl` commands.

  Systemd inspection                  `audit --systemd` performs
                                      read-only queries.

  Automatic repair                    Not provided.
  -----------------------------------------------------------------------

### Before sharing diagnostic output

Diagnostic reports may contain information about your machine, such as
usernames, filesystem paths, hostnames, package versions, and service
state.

Before posting output publicly:

-   Review it for personal or environment-specific information.
-   Redact usernames, private paths, hostnames, and other identifying
    details where appropriate.
-   Never upload your actual keyring files or share keyring passwords.
-   Share only the diagnostic output needed to explain the issue.

**Do not delete, rename, overwrite, or manually edit keyring files based
only on a Stufy finding.** Make a backup and understand the recovery
procedure before making changes to a real keyring.

------------------------------------------------------------------------

## System requirements

-   Linux.
-   A supported prebuilt architecture: x86_64 (AMD64) or ARM64
    (AArch64).
-   A terminal emulator.
-   `curl` for the automatic installation method.
-   GNOME Keyring and systemd are relevant to the checks that inspect
    those components; available findings depend on the host environment
    and journal permissions.

The prebuilt binaries do not require you to install Go just to run
Stufy.

------------------------------------------------------------------------

## Troubleshooting

### `stufy: command not found`

Check that the binary is installed and executable:

``` bash
ls -l "$HOME/.local/bin/stufy"
```

Check whether the install directory is on your `PATH`:

``` bash
printf '%s\n' "$PATH"
```

If necessary, add `~/.local/bin` to your shell's `PATH` as described in
the installation section.

### `Permission denied`

Make the downloaded binary executable:

``` bash
chmod +x "$HOME/.local/bin/stufy"
```

### `Exec format error`

You may have downloaded a binary for a different CPU architecture. Check
your architecture:

``` bash
uname -m
```

Download the matching AMD64 or ARM64 release asset.

### Journal results are incomplete or unavailable

Journal access depends on the host's journal configuration, permissions,
and the limits applied by Stufy. A partial result means the report
should not be interpreted as a complete history. Review the coverage
information in the output.

------------------------------------------------------------------------

## Development and testing

Stufy is written in Go.

To work on the source code, install a compatible Go toolchain, clone the
repository, and run the project checks:

``` bash
git clone https://github.com/MrEchoFi/Stufy.git
cd Stufy

go test ./...
go vet ./...
```

For additional race detection:

``` bash
go test -race ./...
```

The project's tests include parser and diagnostic tests, plus isolated
shell-fixture tests for selected migration behaviors. These fixtures are
useful for repeatable testing, but they are not a substitute for
validation in a disposable virtual machine running a real systemd user
manager.

Please run the test suite before submitting changes.

------------------------------------------------------------------------

## Limitations

Stufy is an evidence-oriented diagnostic and testing tool, not a
universal keyring repair utility or a formal verification system.

-   It does not automatically repair live keyrings.
-   Journal inspection is bounded; a report may cover only part of the
    available history.
-   Findings depend on the files, logs, permissions, and system state
    visible at inspection time.
-   Fake-command integration fixtures do not reproduce every behavior of
    a real systemd manager.
-   Real-systemd VM integration testing has not been completed for every
    migration scenario.
-   A `Review` finding requires human assessment; it should not be
    interpreted as a confirmed vulnerability or defect without further
    validation.

------------------------------------------------------------------------

## Upstream Validation and Recognition

Stufy has been used for independent diagnostic and migration-safety validation related to [Omarchy PR #16626](https://github.com/omacom/omarchy/pull/16626), which addresses GNOME Keyring multiline-secret corruption.

During this investigation:

- The issue was independently reproduced on Omarchy 4.0.6.
- Stufy was used to exercise synthetic systemd service and socket masking-failure scenarios.
- The pinned migration implementation reproduced the masking failure cases in the isolated fixtures.
- The proposed masking fix passed the corresponding injected failure cases.

The Omarchy maintainer, [@sattary](https://github.com/sattary), publicly acknowledged the independent reproduction and Stufy validation in the [PR discussion](https://github.com/omacom/omarchy/pull/16626#issuecomment-7481035385).

The resulting upstream masking fix was committed in [517ba7b](https://github.com/omacom/omarchy/commit/517ba7b96bac7ec7c7fe2dc294c3a111fa4ece53).

**Scope and attribution:** Stufy is an independent community tool, not an official Omarchy component. Its migration fixtures use fake systemd commands and do not replace real-systemd VM testing. The upstream implementation was authored by the Omarchy maintainer.

## Contributing

Contributions, bug reports, reproducible test cases, and documentation
improvements are welcome.

Before opening an issue:

1.  Check whether the issue has already been reported.
2.  Describe your Linux distribution and relevant component versions.
3.  Include the exact Stufy command you ran.
4.  Share the relevant sanitized output.
5.  Explain what you expected and what happened instead.

For security-sensitive reports, avoid posting secrets, keyring files,
passwords, or unredacted personal system information in a public issue.

------------------------------------------------------------------------

## Author

**MrEchoFi**

-   GitHub: [@MrEchoFi](https://github.com/MrEchoFi)
-   Project repository:
    [MrEchoFi/Stufy](https://github.com/MrEchoFi/Stufy)
-   Releases: [Download
    Stufy](https://github.com/MrEchoFi/Stufy/releases)

------------------------------------------------------------------------

*Stufy --- inspect the evidence, understand the risk, and keep system
changes deliberate.*
