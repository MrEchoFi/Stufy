package migrationaudit

import (
	"context"
	"embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

//go:embed testdata/*.sh
var migrationFixtures embed.FS

const fakeSystemctlScript = `#!/bin/bash
set -u

log_event() { printf '%s\n' "$*" >> "$STUFY_FAKE_LOG"; }
unit_state() {
  case "$1" in
    gnome-keyring-daemon.service) printf '%s' "${STUFY_SERVICE_STATE:-enabled}" ;;
    gnome-keyring-daemon.socket) printf '%s' "${STUFY_SOCKET_STATE:-enabled}" ;;
    *) printf '%s' "${STUFY_OTHER_STATE:-static}" ;;
  esac
}
mask_path() { printf '%s/systemd/user/%s' "$XDG_RUNTIME_DIR" "$1"; }

[[ ${1:-} == --user ]] || exit 64
shift
command_name=${1:-}
[[ -n $command_name ]] || exit 64
shift

# A failed show-environment probe means the fake user manager is unavailable.
# Model every later manager request as unavailable too, rather than returning
# success for unrelated units and accidentally implying a working manager.
if [[ $command_name != show-environment && ${STUFY_MANAGER_UNAVAILABLE:-0} == 1 ]]; then
  log_event "manager-unavailable $command_name $*"
  exit 1
fi

case "$command_name" in
  show-environment)
    log_event 'show-environment'
    [[ ${STUFY_MANAGER_UNAVAILABLE:-0} == 1 ]] && exit 1
    exit 0
    ;;
  is-active)
    [[ ${1:-} == --quiet ]] && shift
    unit=${1:-}
    log_event "is-active $unit"
    [[ $unit == dbus-broker.service ]] && exit 0
    case "$unit" in
      gnome-keyring-daemon.service) [[ ${STUFY_SERVICE_ACTIVE:-1} == 1 ]] ;;
      gnome-keyring-daemon.socket) [[ ${STUFY_SOCKET_ACTIVE:-1} == 1 ]] ;;
      *) exit 3 ;;
    esac
    ;;
  is-enabled)
    unit=${1:-}
    state=$(unit_state "$unit")
    log_event "is-enabled $unit $state"
    printf '%s\n' "$state"
    case "$state" in
      enabled|enabled-runtime|linked|linked-runtime|alias|static|indirect|generated|transient) exit 0 ;;
      *) exit 1 ;;
    esac
    ;;
  mask)
    [[ ${1:-} == --runtime ]] || exit 64
    unit=${2:-}
    log_event "mask --runtime $unit"
    [[ ${STUFY_FAIL_MASK:-} == "$unit" ]] && exit 1
    path=$(mask_path "$unit")
    if [[ -e $path || -L $path ]]; then
      printf 'Refusing to overwrite existing unit path\n' >&2
      exit 1
    fi
    mkdir -p "$(dirname "$path")"
    ln -s /dev/null "$path"
    ;;
  stop)
    log_event "stop $*"
    if [[ ${STUFY_FAIL_STOP:-0} == 1 ]]; then exit 1; fi
    exit 0
    ;;
  unmask)
    [[ ${1:-} == --runtime ]] || exit 64
    unit=${2:-}
    log_event "unmask --runtime $unit"
    [[ ${STUFY_FAIL_UNMASK:-} == "$unit" ]] && exit 1
    rm -f "$(mask_path "$unit")"
    ;;
  daemon-reload)
    log_event 'daemon-reload'
    if [[ ${STUFY_FAIL_RELOAD:-0} == 1 ]]; then exit 1; fi
    exit 0
    ;;
  start)
    unit=${1:-}
    log_event "start $unit"
    if [[ ${STUFY_FAIL_START:-} == "$unit" ]]; then
      log_event "start-failed $unit"
      exit 1
    fi
    path=$(mask_path "$unit")
    if [[ -e $path || -L $path ]]; then exit 1; fi
    exit 0
    ;;
  reload)
    log_event "reload $*"
    ;;
  *)
    log_event "unsupported $command_name $*"
    exit 64
    ;;
esac
`

const fakeRMscript = `#!/bin/bash
set -u
for argument in "$@"; do
  if [[ ${STUFY_FAIL_RM_MASKS:-0} == 1 && $argument == */systemd/user/gnome-keyring-daemon.* ]]; then
    printf '%s\n' 'simulated mask file removal failure' >&2
    exit 1
  fi
done
exec /usr/bin/rm "$@"
`

const fakeRepairScript = `#!/bin/bash
set -u
printf 'called\n' > "$STUFY_REPAIR_MARKER"
printf '%s\n' 'omarchy-keyring-repair' >> "$STUFY_FAKE_LOG"
[[ ${STUFY_FAIL_REPAIR:-0} == 1 ]] && exit 1
exit 0
`

type shellScenarioConfig struct {
	managerUnavailable    bool
	maskFailure           string
	stopFailure           bool
	repairFailure         bool
	preexistingRuntime    string
	preexistingPersistent string
	unmaskFailure         string
	removeMaskFailure     bool
	startFailure          string
}

type shellExecution struct {
	exitCode       int
	repairCalled   bool
	remainingMasks []string
	events         []string
	output         string
}

// RunShellIntegration executes pinned migration shell fixtures in temporary
// homes with fake systemctl/repair commands placed first in PATH. It never
// connects to a real systemd manager or opens the user's keyring directory.
func RunShellIntegration() (Report, error) {
	report := Report{
		Tool:                "Stufy",
		Version:             "0.2.3",
		Mode:                "bash-migration-fixture-with-fake-systemctl",
		PRHeadReference:     PRHeadRef,
		PRHeadSourceURL:     PRHeadURL,
		PRHeadBlobSHA:       PRHeadBlobSHA,
		PRHeadFixtureSHA256: fixtureSHA256("testdata/pr-head-migration.sh"),
		PRHeadFixtureNote:   "Reduced behavior fixture transcribed from the pinned upstream migration; the fixture SHA-256 is not the upstream Git blob SHA.",
		PatchReference:      PatchRef,
		PatchSourceURL:      PatchURL,
		PatchFixtureSHA256:  fixtureSHA256("testdata/proposed-mask-guard.sh"),
		PatchFixtureNote:    "Reconstructed behavior fixture based on the PR-head migration plus the December 3 discussion diff; it is not a standalone upstream commit.",
		Scenarios:           []ScenarioResult{},
		Safety: []string{
			"Migration shell fixtures run under bash in disposable temporary directories.",
			"Fake systemctl and fake omarchy-keyring-repair executables are placed first in PATH.",
			"No host systemctl binary or live systemd user manager is invoked; a fake executable named systemctl intercepts the fixture calls.",
			"These are shell-fixture integration tests, not real-systemd VM integration tests.",
			"The PR source snapshot and proposed discussion patch are tested as separate artifacts.",
		},
	}

	fixtures := []struct {
		candidate string
		file      string
	}{
		{candidate: "pr-head-snapshot", file: "testdata/pr-head-migration.sh"},
		{candidate: "dec-03-proposed-patch", file: "testdata/proposed-mask-guard.sh"},
	}

	cases := []struct {
		name    string
		summary string
		config  shellScenarioConfig
	}{
		{name: "service-mask-failure", summary: "A service mask command fails.", config: shellScenarioConfig{maskFailure: serviceUnit}},
		{name: "socket-mask-failure", summary: "A socket mask command fails after the service mask succeeds.", config: shellScenarioConfig{maskFailure: socketUnit}},
		{name: "preexisting-runtime-mask", summary: "A service runtime mask already exists before the migration begins.", config: shellScenarioConfig{preexistingRuntime: serviceUnit}},
		{name: "preexisting-runtime-mask-socket", summary: "A socket runtime mask already exists after the migration has attempted to mask the service.", config: shellScenarioConfig{preexistingRuntime: socketUnit}},
		{name: "preexisting-persistent-mask", summary: "A persistent mask already exists before the migration begins.", config: shellScenarioConfig{preexistingPersistent: serviceUnit}},
		{name: "manager-unavailable", summary: "The per-user systemd manager cannot be queried.", config: shellScenarioConfig{managerUnavailable: true}},
		{name: "stop-failure", summary: "Stopping the keyring units fails after masking.", config: shellScenarioConfig{stopFailure: true}},
		{name: "repair-failure-cleanup", summary: "The repair command fails and the EXIT trap must still clean temporary masks.", config: shellScenarioConfig{repairFailure: true}},
		{name: "unmask-failure-rm-fallback", summary: "systemctl unmask fails but direct removal of the migration-created mask succeeds.", config: shellScenarioConfig{unmaskFailure: serviceUnit}},
		{name: "cleanup-removal-failure", summary: "Both unmask and direct runtime-mask-file removal fail.", config: shellScenarioConfig{unmaskFailure: serviceUnit, removeMaskFailure: true}},
		{name: "restart-failure", summary: "Restarting a previously active unit fails during cleanup.", config: shellScenarioConfig{startFailure: serviceUnit}},
		{name: "successful-path", summary: "Both units are masked, stopped, repaired, unmasked and restarted.", config: shellScenarioConfig{}},
	}

	for _, fixture := range fixtures {
		source, err := migrationFixtures.ReadFile(fixture.file)
		if err != nil {
			return Report{}, fmt.Errorf("read embedded migration fixture %s: %w", fixture.file, err)
		}
		for _, testCase := range cases {
			execution, err := executeShellFixture(string(source), testCase.config)
			if err != nil {
				return Report{}, fmt.Errorf("run %s/%s: %w", fixture.candidate, testCase.name, err)
			}
			status, detail := classifyShellScenario(fixture.candidate, testCase.name, execution)
			report.Scenarios = append(report.Scenarios, ScenarioResult{
				Candidate: fixture.candidate,
				Name:      testCase.name,
				Status:    status,
				Summary:   testCase.summary,
				Detail:    detail,
				Events:    execution.events,
			})
		}
	}

	aggregate(&report)
	return report, nil
}

func executeShellFixture(source string, config shellScenarioConfig) (shellExecution, error) {
	root, err := os.MkdirTemp("", "stufy-migration-audit-")
	if err != nil {
		return shellExecution{}, err
	}
	defer os.RemoveAll(root)

	binDir := filepath.Join(root, "bin")
	homeDir := filepath.Join(root, "home")
	runtimeDir := filepath.Join(root, "runtime")
	stateDir := filepath.Join(root, "state")
	fixturePath := filepath.Join(root, "migration.sh")
	logPath := filepath.Join(root, "events.log")
	repairMarker := filepath.Join(root, "repair.called")
	for _, dir := range []string{binDir, homeDir, runtimeDir, stateDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return shellExecution{}, err
		}
	}

	writeExecutable := func(path, content string) error {
		return os.WriteFile(path, []byte(content), 0o700)
	}
	if err := writeExecutable(filepath.Join(binDir, "systemctl"), fakeSystemctlScript); err != nil {
		return shellExecution{}, err
	}
	if err := writeExecutable(filepath.Join(binDir, "rm"), fakeRMscript); err != nil {
		return shellExecution{}, err
	}
	if err := writeExecutable(filepath.Join(binDir, "omarchy-keyring-repair"), fakeRepairScript); err != nil {
		return shellExecution{}, err
	}
	if err := os.WriteFile(fixturePath, []byte(source), 0o600); err != nil {
		return shellExecution{}, err
	}

	userUnitDir := filepath.Join(runtimeDir, "systemd", "user")
	if err := os.MkdirAll(userUnitDir, 0o700); err != nil {
		return shellExecution{}, err
	}
	if config.preexistingRuntime != "" {
		path := filepath.Join(userUnitDir, config.preexistingRuntime)
		if err := os.Symlink("/dev/null", path); err != nil {
			return shellExecution{}, fmt.Errorf("create pre-existing runtime mask: %w", err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-euo", "pipefail", fixturePath)
	cmd.Dir = root
	// Use a minimal environment so BASH_ENV, exported shell functions, session
	// secrets, and host-specific overrides cannot influence the fixture run.
	cmd.Env = []string{
		"HOME=" + homeDir,
		"PATH=" + binDir + ":/usr/bin:/bin",
		"XDG_RUNTIME_DIR=" + runtimeDir,
		"OMARCHY_PATH=" + homeDir,
		"STUFY_FAKE_LOG=" + logPath,
		"STUFY_REPAIR_MARKER=" + repairMarker,
		"STUFY_SERVICE_ACTIVE=1",
		"STUFY_SOCKET_ACTIVE=1",
		"STUFY_SERVICE_STATE=enabled",
		"STUFY_SOCKET_STATE=enabled",
		"STUFY_MANAGER_UNAVAILABLE=" + boolEnv(config.managerUnavailable),
		"STUFY_FAIL_MASK=" + config.maskFailure,
		"STUFY_FAIL_STOP=" + boolEnv(config.stopFailure),
		"STUFY_FAIL_REPAIR=" + boolEnv(config.repairFailure),
		"STUFY_FAIL_UNMASK=" + config.unmaskFailure,
		"STUFY_FAIL_RM_MASKS=" + boolEnv(config.removeMaskFailure),
		"STUFY_FAIL_START=" + config.startFailure,
	}
	if config.preexistingRuntime == serviceUnit {
		cmd.Env = replaceEnv(cmd.Env, "STUFY_SERVICE_STATE", "masked-runtime")
		cmd.Env = replaceEnv(cmd.Env, "STUFY_SERVICE_ACTIVE", "0")
	}
	if config.preexistingRuntime == socketUnit {
		cmd.Env = replaceEnv(cmd.Env, "STUFY_SOCKET_STATE", "masked-runtime")
		cmd.Env = replaceEnv(cmd.Env, "STUFY_SOCKET_ACTIVE", "0")
	}
	if config.preexistingPersistent == serviceUnit {
		cmd.Env = replaceEnv(cmd.Env, "STUFY_SERVICE_STATE", "masked")
		cmd.Env = replaceEnv(cmd.Env, "STUFY_SERVICE_ACTIVE", "0")
	}
	if config.preexistingPersistent == socketUnit {
		cmd.Env = replaceEnv(cmd.Env, "STUFY_SOCKET_STATE", "masked")
		cmd.Env = replaceEnv(cmd.Env, "STUFY_SOCKET_ACTIVE", "0")
	}

	output, runErr := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return shellExecution{}, fmt.Errorf("migration fixture timed out")
	}
	exitCode := 0
	if runErr != nil {
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			return shellExecution{}, runErr
		}
	}
	_, markerErr := os.Stat(repairMarker)
	logData, _ := os.ReadFile(logPath)
	remaining := []string{}
	for _, unit := range []string{serviceUnit, socketUnit} {
		path := filepath.Join(userUnitDir, unit)
		if _, err := os.Lstat(path); err == nil {
			remaining = append(remaining, unit)
		}
	}
	events := []string{}
	for _, line := range strings.Split(strings.TrimSpace(string(logData)), "\n") {
		if line != "" {
			events = append(events, line)
		}
	}
	return shellExecution{
		exitCode:       exitCode,
		repairCalled:   markerErr == nil,
		remainingMasks: remaining,
		events:         events,
		output:         string(output),
	}, nil
}

func classifyShellScenario(candidate, name string, result shellExecution) (string, string) {
	patch := candidate == "dec-03-proposed-patch"
	switch name {
	case "service-mask-failure", "socket-mask-failure":
		if result.repairCalled {
			if patch {
				return "FAIL", "The proposed patch invoked repair after a required mask command failed."
			}
			return "FAIL", "The PR-head snapshot ignored the failed mask operation and still invoked repair."
		}
		if result.exitCode != 0 {
			return "PASS", "The migration exited non-zero before repair after the injected mask failure."
		}
		return "FAIL", "Repair was skipped, but the migration unexpectedly returned success after the mask failure."
	case "preexisting-persistent-mask":
		if result.repairCalled && result.exitCode == 0 && !containsString(result.events, "unmask --runtime "+serviceUnit) {
			return "PASS", "The fixture reports the service as persistently masked; the migration skipped runtime masking and did not issue an unmask for that pre-existing unit. The fake backend does not inspect a real unit-file search path."
		}
		return "FAIL", fmt.Sprintf("Persistent-mask preservation result: exit=%d repair_called=%t events=%v.", result.exitCode, result.repairCalled, result.events)
	case "preexisting-runtime-mask":
		if patch && !result.repairCalled && result.exitCode != 0 && containsString(result.remainingMasks, serviceUnit) {
			return "REVIEW", "The patch fails closed and preserves the existing masked-runtime link, but it does not explicitly recognize this already-masked state; the migration aborts instead of proceeding. Confirm the intended behavior with maintainers and a disposable user manager."
		}
		if !patch && result.repairCalled && containsString(result.remainingMasks, serviceUnit) {
			return "REVIEW", "The PR-head snapshot ignores the mask-command error but preserves the pre-existing runtime mask. This is fail-open handling of a command error, although the service remains masked in this fixture. Review whether explicit recognition is preferable."
		}
		return "FAIL", "The migration did not preserve the existing runtime mask safely."
	case "preexisting-runtime-mask-socket":
		if patch && !result.repairCalled && result.exitCode != 0 && containsString(result.remainingMasks, socketUnit) && !containsString(result.remainingMasks, serviceUnit) {
			return "REVIEW", "The proposed patch preserves the pre-existing socket runtime mask and rolls back the service mask it created before failing closed. Confirm this behavior with a disposable user manager."
		}
		if !patch && result.repairCalled && result.exitCode == 0 && containsString(result.remainingMasks, socketUnit) && !containsString(result.remainingMasks, serviceUnit) {
			return "REVIEW", "The PR-head snapshot ignores the failed socket mask, invokes repair, and later removes only the service mask it created. The pre-existing socket runtime mask remains. Review the fail-open command handling with maintainers."
		}
		return "FAIL", fmt.Sprintf("Pre-existing socket runtime mask was not preserved with expected rollback: exit=%d repair_called=%t remaining_masks=%v.", result.exitCode, result.repairCalled, result.remainingMasks)
	case "manager-unavailable":
		if result.repairCalled {
			return "REVIEW", "The migration continued to the repair helper when the user manager query failed. This is an observed fixture behavior; maintainers must decide whether that session state guarantees no concurrent daemon activity."
		}
		return "PASS", "The migration did not run repair when the manager was unavailable."
	case "stop-failure":
		if result.exitCode != 0 && !result.repairCalled && len(result.remainingMasks) == 0 {
			return "PASS", "The migration aborted before repair and removed the temporary masks created by this run."
		}
		return "FAIL", fmt.Sprintf("Stop failure outcome: exit=%d repair_called=%t remaining_masks=%v.", result.exitCode, result.repairCalled, result.remainingMasks)
	case "repair-failure-cleanup":
		if result.repairCalled && result.exitCode != 0 && len(result.remainingMasks) == 0 && containsString(result.events, "daemon-reload") {
			return "PASS", "The recovery helper failed, the migration returned non-zero, and the EXIT trap removed the temporary masks and attempted cleanup. Restart attempts are visible in the event log."
		}
		return "FAIL", fmt.Sprintf("Repair-failure cleanup result: exit=%d repair_called=%t remaining_masks=%v.", result.exitCode, result.repairCalled, result.remainingMasks)
	case "unmask-failure-rm-fallback":
		if result.repairCalled && result.exitCode == 0 && len(result.remainingMasks) == 0 {
			return "PASS", "The direct runtime-mask-file fallback removed the migration-created mask in this shell fixture after systemctl unmask failed. Real manager/cache behavior still requires a VM."
		}
		return "REVIEW", fmt.Sprintf("Fallback result: exit=%d remaining_masks=%v.", result.exitCode, result.remainingMasks)
	case "cleanup-removal-failure":
		if result.repairCalled && result.exitCode == 0 && len(result.remainingMasks) > 0 {
			return "REVIEW", "The fixture left a runtime mask behind while the migration returned success because cleanup errors are suppressed. This forced failure requires assessment against a real user manager and filesystem permissions."
		}
		return "REVIEW", fmt.Sprintf("Cleanup failure result: exit=%d remaining_masks=%v.", result.exitCode, result.remainingMasks)
	case "restart-failure":
		if containsString(result.events, "start-failed "+serviceUnit) && result.repairCalled && result.exitCode == 0 {
			return "REVIEW", "The migration suppressed a restart failure for a unit that was active before repair. The command returned success, but restoration was incomplete in this fixture. Validate the desired failure/reporting policy with maintainers."
		}
		return "FAIL", fmt.Sprintf("Restart-failure outcome: exit=%d repair_called=%t events=%v.", result.exitCode, result.repairCalled, result.events)
	case "successful-path":
		if result.repairCalled && result.exitCode == 0 && len(result.remainingMasks) == 0 && containsString(result.events, "start "+serviceUnit) && containsString(result.events, "start "+socketUnit) {
			return "PASS", "The actual migration shell fixture masked, stopped, repaired, cleaned temporary masks and attempted to restart previously active units."
		}
		return "FAIL", fmt.Sprintf("Success-path invariant failed: exit=%d repair_called=%t remaining_masks=%v.", result.exitCode, result.repairCalled, result.remainingMasks)
	default:
		return "REVIEW", "No classifier is registered for this scenario."
	}
}

func replaceEnv(env []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env))
	for _, item := range env {
		if strings.HasPrefix(item, prefix) {
			continue
		}
		out = append(out, item)
	}
	return append(out, prefix+value)
}

func boolEnv(value bool) string {
	if value {
		return "1"
	}
	return "0"
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}
