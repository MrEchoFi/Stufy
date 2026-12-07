package migrationaudit

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

const liveQueryTimeout = 3 * time.Second

type UnitObservation struct {
	Name          string `json:"name"`
	Active        string `json:"active"`
	Enabled       string `json:"enabled"`
	ActiveStatus  string `json:"active_query_status"`
	EnabledStatus string `json:"enabled_query_status"`
}

type LiveSystemdReport struct {
	Tool       string            `json:"tool"`
	Version    string            `json:"version"`
	ObservedAt time.Time         `json:"observed_at"`
	Mode       string            `json:"mode"`
	Manager    string            `json:"user_manager_status"`
	Units      []UnitObservation `json:"units"`
	Commands   []string          `json:"read_only_commands"`
	Safety     []string          `json:"safety"`
	Conclusion string            `json:"conclusion"`
}

type liveInspector interface {
	Available() bool
	ShowEnvironment() error
	IsActive(unit string) (string, error)
	IsEnabled(unit string) (string, error)
}

type systemctlInspector struct {
	path string
}

func newSystemctlInspector() liveInspector {
	path, err := exec.LookPath("systemctl")
	if err != nil {
		return systemctlInspector{}
	}
	return systemctlInspector{path: path}
}

func (s systemctlInspector) Available() bool { return s.path != "" }

// ShowEnvironment discards stdout because it contains user environment values.
func (s systemctlInspector) ShowEnvironment() error {
	if s.path == "" {
		return fmt.Errorf("systemctl-unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), liveQueryTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.path, "--user", "show-environment")
	cmd.Env = withEnvForSystemd(os.Environ())
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("timeout")
		}
		return fmt.Errorf("user-manager-unavailable")
	}
	return nil
}

func (s systemctlInspector) IsActive(unit string) (string, error) {
	return s.query("is-active", unit)
}

func (s systemctlInspector) IsEnabled(unit string) (string, error) {
	return s.query("is-enabled", unit)
}

func (s systemctlInspector) query(operation, unit string) (string, error) {
	if s.path == "" {
		return "unknown", fmt.Errorf("systemctl-unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), liveQueryTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.path, "--user", operation, unit)
	cmd.Env = withEnvForSystemd(os.Environ())
	cmd.Stderr = io.Discard
	output, _ := cmd.Output()
	if ctx.Err() != nil {
		return "unknown", fmt.Errorf("timeout")
	}
	state := strings.TrimSpace(string(output))
	if state == "" {
		return "unknown", fmt.Errorf("query-failed")
	}
	if operation == "is-active" {
		if !oneOf(state, "active", "inactive", "failed", "activating", "deactivating", "maintenance", "reloading", "refreshing") {
			return "unknown", fmt.Errorf("unrecognized-state")
		}
		// is-active returns a non-zero exit code for ordinary inactive/failed
		// states. The documented state string is still a valid observation.
		return state, nil
	}
	if !oneOf(state, "enabled", "enabled-runtime", "linked", "linked-runtime", "alias", "masked", "masked-runtime", "static", "indirect", "disabled", "generated", "transient", "bad", "not-found") {
		return "unknown", fmt.Errorf("unrecognized-state")
	}
	return state, nil
}

func withEnvForSystemd(environment []string) []string {
	result := make([]string, 0, len(environment)+2)
	for _, entry := range environment {
		if strings.HasPrefix(entry, "LC_ALL=") || strings.HasPrefix(entry, "SYSTEMD_COLORS=") {
			continue
		}
		result = append(result, entry)
	}
	return append(result, "LC_ALL=C", "SYSTEMD_COLORS=0")
}

func oneOf(value string, values ...string) bool {
	for _, candidate := range values {
		if value == candidate {
			return true
		}
	}
	return false
}

// RunLiveReadOnly inspects the current user's systemd state. It never issues
// start, stop, mask, unmask, enable, disable, reload, or daemon-reload commands.
func RunLiveReadOnly() LiveSystemdReport {
	return runLiveReadOnly(newSystemctlInspector())
}

func runLiveReadOnly(inspector liveInspector) LiveSystemdReport {
	report := LiveSystemdReport{
		Tool:       "Stufy",
		Version:    "0.2.3",
		ObservedAt: time.Now().UTC(),
		Mode:       "live-read-only-user-systemd-inspection",
		Manager:    "unavailable",
		Units:      []UnitObservation{},
		Commands: []string{
			"systemctl --user show-environment (stdout discarded)",
			"systemctl --user is-active gnome-keyring-daemon.service",
			"systemctl --user is-enabled gnome-keyring-daemon.service",
			"systemctl --user is-active gnome-keyring-daemon.socket",
			"systemctl --user is-enabled gnome-keyring-daemon.socket",
		},
		Safety: []string{
			"This mode queries the real current-user systemd manager but performs read-only status operations only.",
			"The output of show-environment is discarded and never stored in the report.",
			"No start, stop, mask, unmask, enable, disable, reload, or daemon-reload action is issued.",
			"Unknown or failed queries remain unknown; Stufy does not infer unit state from missing output.",
		},
	}

	if inspector == nil || !inspector.Available() {
		report.Conclusion = "systemctl is unavailable; no live user-manager state was inspected."
		return report
	}
	if err := inspector.ShowEnvironment(); err != nil {
		report.Conclusion = "The current user's systemd manager could not be queried; unit states were not inspected."
		return report
	}
	report.Manager = "available"

	for _, unit := range []string{serviceUnit, socketUnit} {
		observation := UnitObservation{Name: unit, Active: "unknown", Enabled: "unknown"}
		if state, err := inspector.IsActive(unit); err == nil {
			observation.Active = state
			observation.ActiveStatus = "observed"
		} else {
			observation.ActiveStatus = safeLiveError(err)
		}
		if state, err := inspector.IsEnabled(unit); err == nil {
			observation.Enabled = state
			observation.EnabledStatus = "observed"
		} else {
			observation.EnabledStatus = safeLiveError(err)
		}
		report.Units = append(report.Units, observation)
	}

	allObserved := true
	for _, unit := range report.Units {
		if unit.ActiveStatus != "observed" || unit.EnabledStatus != "observed" {
			allObserved = false
		}
	}
	if allObserved {
		report.Conclusion = "The current user-manager unit states were read successfully. This is an observation, not a migration-safety certification."
	} else {
		report.Conclusion = "The user manager is available, but one or more unit-state queries were inconclusive. Review the per-query statuses."
	}
	return report
}

func safeLiveError(err error) string {
	if err == nil {
		return "observed"
	}
	switch err.Error() {
	case "timeout":
		return "timeout"
	case "systemctl-unavailable":
		return "systemctl-unavailable"
	case "unrecognized-state":
		return "unrecognized-state"
	default:
		return "query-failed"
	}
}

func PrintLiveText(report LiveSystemdReport, out interface{ Write([]byte) (int, error) }) {
	fmt.Fprintln(out, "STUFY — LIVE USER-SYSTEMD STATE (READ-ONLY)")
	fmt.Fprintln(out, "──────────────────────────────────────────────────────────────────────")
	fmt.Fprintf(out, "Observed: %s\n", report.ObservedAt.Format(time.RFC3339))
	fmt.Fprintf(out, "Manager:  %s\n\n", report.Manager)
	if len(report.Units) == 0 {
		fmt.Fprintln(out, "No unit states were queried.")
	}
	for _, unit := range report.Units {
		fmt.Fprintf(out, "%s\n", unit.Name)
		fmt.Fprintf(out, "  Active:  %s (%s)\n", unit.Active, unit.ActiveStatus)
		fmt.Fprintf(out, "  Enabled: %s (%s)\n", unit.Enabled, unit.EnabledStatus)
	}
	fmt.Fprintln(out, "\nCONCLUSION")
	fmt.Fprintln(out, " "+report.Conclusion)
	fmt.Fprintln(out, "\nSAFETY")
	for _, item := range report.Safety {
		fmt.Fprintln(out, " • "+item)
	}
}
