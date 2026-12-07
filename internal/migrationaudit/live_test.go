package migrationaudit

import (
	"errors"
	"strings"
	"testing"
)

type fakeLiveInspector struct {
	available  bool
	managerErr error
	active     map[string]string
	enabled    map[string]string
	queryErr   map[string]error
}

func (f fakeLiveInspector) Available() bool        { return f.available }
func (f fakeLiveInspector) ShowEnvironment() error { return f.managerErr }
func (f fakeLiveInspector) IsActive(unit string) (string, error) {
	if err := f.queryErr["active:"+unit]; err != nil {
		return "", err
	}
	return f.active[unit], nil
}
func (f fakeLiveInspector) IsEnabled(unit string) (string, error) {
	if err := f.queryErr["enabled:"+unit]; err != nil {
		return "", err
	}
	return f.enabled[unit], nil
}

func TestLiveReadOnlyReportsUnitStatesAndDoesNotStoreEnvironment(t *testing.T) {
	inspector := fakeLiveInspector{
		available: true,
		active:    map[string]string{serviceUnit: "maintenance", socketUnit: "active"},
		enabled:   map[string]string{serviceUnit: "masked-runtime", socketUnit: "enabled"},
	}
	report := runLiveReadOnly(inspector)
	if report.Manager != "available" || len(report.Units) != 2 {
		t.Fatalf("unexpected live report: %#v", report)
	}
	if report.Units[0].Active != "maintenance" || report.Units[0].Enabled != "masked-runtime" {
		t.Fatalf("unexpected service state: %#v", report.Units[0])
	}
	encoded := strings.Join(report.Safety, " ") + report.Conclusion
	if strings.Contains(encoded, "SECRET=") {
		t.Fatal("environment values must never appear in reports")
	}
}

func TestLiveReadOnlyDoesNotQueryUnitsWhenManagerUnavailable(t *testing.T) {
	inspector := fakeLiveInspector{available: true, managerErr: errors.New("user-manager-unavailable")}
	report := runLiveReadOnly(inspector)
	if report.Manager != "unavailable" || len(report.Units) != 0 {
		t.Fatalf("unexpected manager-unavailable result: %#v", report)
	}
}

func TestLiveReadOnlyLeavesFailedQueriesUnknown(t *testing.T) {
	inspector := fakeLiveInspector{
		available: true,
		active:    map[string]string{serviceUnit: "active", socketUnit: "active"},
		enabled:   map[string]string{serviceUnit: "enabled", socketUnit: "enabled"},
		queryErr:  map[string]error{"active:" + serviceUnit: errors.New("secret-bearing-command-error")},
	}
	report := runLiveReadOnly(inspector)
	if report.Units[0].Active != "unknown" || report.Units[0].ActiveStatus != "query-failed" {
		t.Fatalf("failed state query was not kept unknown: %#v", report.Units[0])
	}
	for _, unit := range report.Units {
		if strings.Contains(unit.ActiveStatus, "secret-bearing") || strings.Contains(unit.EnabledStatus, "secret-bearing") {
			t.Fatal("raw command errors must not be copied into the report")
		}
	}
}

func TestLiveReadOnlyDoesNotClaimSafetyCertification(t *testing.T) {
	inspector := fakeLiveInspector{
		available: true,
		active:    map[string]string{serviceUnit: "inactive", socketUnit: "inactive"},
		enabled:   map[string]string{serviceUnit: "masked", socketUnit: "masked"},
	}
	report := runLiveReadOnly(inspector)
	if !strings.Contains(report.Conclusion, "not a migration-safety certification") {
		t.Fatalf("conclusion overstates the result: %q", report.Conclusion)
	}
}
