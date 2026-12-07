package migrationaudit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

const (
	serviceUnit   = "gnome-keyring-daemon.service"
	socketUnit    = "gnome-keyring-daemon.socket"
	PRHeadRef     = "sattary/omarchy@91ff3e397b19f5a1a0581ea5bf07df4a8a3b1921:migrations/1795886619.sh"
	PatchRef      = "Omarchy PR #16626 conversation comment 7377550510 (2026-12-03)"
	PRHeadURL     = "https://github.com/sattary/omarchy/blob/91ff3e397b19f5a1a0581ea5bf07df4a8a3b1921/migrations/1795886619.sh"
	PRHeadBlobSHA = "179fcb98197782b4c6fb3956037b0d5ff1845a24"
	PatchURL      = "https://github.com/omacom/omarchy/pull/16626#issuecomment-7377550510"
)

type ScenarioResult struct {
	Candidate string   `json:"candidate"`
	Name      string   `json:"name"`
	Status    string   `json:"status"`
	Summary   string   `json:"summary"`
	Events    []string `json:"events,omitempty"`
	Detail    string   `json:"detail,omitempty"`
}

type Report struct {
	Tool                string           `json:"tool"`
	Version             string           `json:"version"`
	Mode                string           `json:"mode"`
	PRHeadReference     string           `json:"pr_head_reference"`
	PRHeadSourceURL     string           `json:"pr_head_source_url"`
	PRHeadBlobSHA       string           `json:"pr_head_blob_sha"`
	PRHeadFixtureSHA256 string           `json:"pr_head_fixture_sha256"`
	PRHeadFixtureNote   string           `json:"pr_head_fixture_note"`
	PatchReference      string           `json:"patch_reference"`
	PatchSourceURL      string           `json:"patch_source_url"`
	PatchFixtureSHA256  string           `json:"patch_fixture_sha256"`
	PatchFixtureNote    string           `json:"patch_fixture_note"`
	Scenarios           []ScenarioResult `json:"scenarios"`
	Passed              int              `json:"passed"`
	Review              int              `json:"review_required"`
	Failed              int              `json:"failed"`
	Conclusion          string           `json:"conclusion"`
	Safety              []string         `json:"safety"`
}

type fakeConfig struct {
	managerAvailable bool
	active           map[string]bool
	enabled          map[string]string
	maskFailure      string
	stopFailure      bool
	repairFailure    bool
	unmaskFailure    string
	removeFailure    string
	startFailure     string
}

type fakeBackend struct {
	cfg         fakeConfig
	events      []string
	repairCalls int
	masked      map[string]bool
}

func newFakeBackend(cfg fakeConfig) *fakeBackend {
	return &fakeBackend{cfg: cfg, events: []string{}, masked: map[string]bool{}}
}

func (f *fakeBackend) record(event string) { f.events = append(f.events, event) }
func (f *fakeBackend) ShowEnvironment() error {
	f.record("systemctl --user show-environment")
	if !f.cfg.managerAvailable {
		return fmt.Errorf("simulated user manager unavailable")
	}
	return nil
}
func (f *fakeBackend) IsActive(unit string) bool {
	f.record("is-active " + unit)
	return f.cfg.active[unit]
}
func (f *fakeBackend) IsEnabled(unit string) string {
	f.record("is-enabled " + unit)
	if state := f.cfg.enabled[unit]; state != "" {
		return state
	}
	return "disabled"
}
func (f *fakeBackend) MaskRuntime(unit string) error {
	f.record("mask --runtime " + unit)
	if unit == f.cfg.maskFailure {
		return fmt.Errorf("simulated mask failure for %s", unit)
	}
	if f.cfg.enabled[unit] == "masked-runtime" || f.cfg.enabled[unit] == "masked" || f.masked[unit] {
		return fmt.Errorf("runtime mask path already exists for %s", unit)
	}
	f.masked[unit] = true
	return nil
}
func (f *fakeBackend) Stop(service, socket string) error {
	f.record("stop " + service + " " + socket)
	if f.cfg.stopFailure {
		return fmt.Errorf("simulated stop failure")
	}
	return nil
}
func (f *fakeBackend) UnmaskRuntime(unit string) error {
	f.record("unmask --runtime " + unit)
	if unit == f.cfg.unmaskFailure {
		return fmt.Errorf("simulated unmask failure for %s", unit)
	}
	delete(f.masked, unit)
	return nil
}
func (f *fakeBackend) RemoveRuntimeMask(unit string) error {
	f.record("remove runtime mask file " + unit)
	if unit == f.cfg.removeFailure {
		return fmt.Errorf("simulated runtime mask file removal failure for %s", unit)
	}
	delete(f.masked, unit)
	return nil
}
func (f *fakeBackend) DaemonReload() error {
	f.record("daemon-reload")
	return nil
}
func (f *fakeBackend) Start(unit string) error {
	f.record("start " + unit)
	if unit == f.cfg.startFailure {
		return fmt.Errorf("simulated start failure for %s", unit)
	}
	return nil
}
func (f *fakeBackend) Repair() error {
	f.record("omarchy-keyring-repair")
	f.repairCalls++
	if f.cfg.repairFailure {
		return fmt.Errorf("simulated repair failure")
	}
	return nil
}

type candidateRun struct {
	backend       *fakeBackend
	repairCalled  bool
	runErr        error
	cleanupErrors []string
}

// runPRHeadSnapshot models the migration source present in the inspected PR
// branch snapshot. In that snapshot, a failed runtime mask is ignored by the
// loop; the migration can continue to stop units and invoke repair.
func runPRHeadSnapshot(cfg fakeConfig) candidateRun {
	b := newFakeBackend(cfg)
	managerAvailable := b.ShowEnvironment() == nil
	active := map[string]bool{}
	newRuntimeMasks := []string{}

	if managerAvailable {
		active[serviceUnit] = b.IsActive(serviceUnit)
		active[socketUnit] = b.IsActive(socketUnit)
		for _, unit := range []string{serviceUnit, socketUnit} {
			state := b.IsEnabled(unit)
			if state == "masked" {
				continue
			}
			if err := b.MaskRuntime(unit); err == nil {
				newRuntimeMasks = append(newRuntimeMasks, unit)
			}
		}
		if err := b.Stop(serviceUnit, socketUnit); err != nil {
			cleanupErrors := cleanup(b, newRuntimeMasks, active)
			return candidateRun{backend: b, runErr: err, cleanupErrors: cleanupErrors}
		}
	}

	runErr := b.Repair()
	var cleanupErrors []string
	if managerAvailable {
		cleanupErrors = cleanup(b, newRuntimeMasks, active)
	}
	return candidateRun{backend: b, repairCalled: b.repairCalls > 0, runErr: runErr, cleanupErrors: cleanupErrors}
}

// runProposedPatch models the explicit fail-closed mask-check added in the
// December 3 PR discussion. This is a discussion patch snapshot, not proof that
// the patch has been merged or deployed in the PR branch.
func runProposedPatch(cfg fakeConfig) candidateRun {
	b := newFakeBackend(cfg)
	managerAvailable := b.ShowEnvironment() == nil
	active := map[string]bool{}
	newRuntimeMasks := []string{}

	if managerAvailable {
		active[serviceUnit] = b.IsActive(serviceUnit)
		active[socketUnit] = b.IsActive(socketUnit)
		for _, unit := range []string{serviceUnit, socketUnit} {
			state := b.IsEnabled(unit)
			if state == "masked" {
				continue
			}
			if err := b.MaskRuntime(unit); err != nil {
				cleanupErrors := cleanup(b, newRuntimeMasks, active)
				return candidateRun{backend: b, runErr: fmt.Errorf("failed to mask %s: %w", unit, err), cleanupErrors: cleanupErrors}
			}
			newRuntimeMasks = append(newRuntimeMasks, unit)
		}
		if err := b.Stop(serviceUnit, socketUnit); err != nil {
			cleanupErrors := cleanup(b, newRuntimeMasks, active)
			return candidateRun{backend: b, runErr: fmt.Errorf("failed to stop keyring units: %w", err), cleanupErrors: cleanupErrors}
		}
	}

	runErr := b.Repair()
	var cleanupErrors []string
	if managerAvailable {
		cleanupErrors = cleanup(b, newRuntimeMasks, active)
	}
	return candidateRun{backend: b, repairCalled: b.repairCalls > 0, runErr: runErr, cleanupErrors: cleanupErrors}
}

func cleanup(b *fakeBackend, newlyMasked []string, active map[string]bool) []string {
	var problems []string
	for _, unit := range newlyMasked {
		if err := b.UnmaskRuntime(unit); err != nil {
			problems = append(problems, err.Error())
		}
		if err := b.RemoveRuntimeMask(unit); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if err := b.DaemonReload(); err != nil {
		problems = append(problems, err.Error())
	}
	if active[socketUnit] {
		if err := b.Start(socketUnit); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if active[serviceUnit] {
		if err := b.Start(serviceUnit); err != nil {
			problems = append(problems, err.Error())
		}
	}
	return problems
}

func baseConfig() fakeConfig {
	return fakeConfig{
		managerAvailable: true,
		active:           map[string]bool{serviceUnit: true, socketUnit: true},
		enabled:          map[string]string{serviceUnit: "enabled", socketUnit: "enabled"},
	}
}

func fixtureSHA256(name string) string {
	data, err := migrationFixtures.ReadFile(name)
	if err != nil {
		return "unavailable"
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func Run() Report {
	report := Report{
		Tool:                "Stufy",
		Version:             "0.2.3",
		Mode:                "deterministic-migration-model-comparison",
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
			"This command runs deterministic Go models only; it does not execute systemctl or a migration shell script.",
			"PR branch snapshot behavior and the December 3 discussion patch are reported separately.",
			"The model is not proof of behavior on a live systemd user manager; use `stufy audit --integration` for a fake-systemctl shell fixture test.",
			"No real keyring files, credentials, passwords, or tokens are read or modified.",
		},
	}

	add := func(candidate, name, summary, status, detail string, events []string) {
		report.Scenarios = append(report.Scenarios, ScenarioResult{
			Candidate: candidate, Name: name, Summary: summary, Status: status,
			Detail: detail, Events: append([]string(nil), events...),
		})
	}

	var status, detail string

	// Exact inspected PR branch snapshot: its mask loop ignores a failed mask.
	for _, tc := range []struct {
		name string
		unit string
	}{
		{name: "service-mask-failure", unit: serviceUnit},
		{name: "socket-mask-failure", unit: socketUnit},
	} {
		cfg := baseConfig()
		cfg.maskFailure = tc.unit
		run := runPRHeadSnapshot(cfg)
		status := "FAIL"
		detail := "The branch snapshot continued to invoke repair after a runtime-mask operation failed."
		if !run.repairCalled {
			status = "PASS"
			detail = "Repair did not run after the failed mask."
		}
		add("pr-head-snapshot", tc.name, "Check whether the PR branch snapshot fails closed when a required runtime mask fails.", status, detail, run.backend.events)
	}

	cfg := baseConfig()
	cfg.managerAvailable = false
	run := runPRHeadSnapshot(cfg)
	add("pr-head-snapshot", "manager-unavailable", "Check behavior when the per-user systemd manager cannot be queried.", "REVIEW", "The snapshot proceeds to repair when show-environment fails. Whether this context guarantees that the daemon cannot be active or socket-activated requires maintainer and runtime review.", run.backend.events)

	cfg = baseConfig()
	cfg.enabled[serviceUnit] = "masked-runtime"
	cfg.active[serviceUnit] = false
	run = runPRHeadSnapshot(cfg)
	add("pr-head-snapshot", "preexisting-runtime-mask", "Check behavior when the service already has a runtime mask.", "REVIEW", "The snapshot does not recognize masked-runtime as a pre-existing mask; systemctl mask may fail because the runtime mask path already exists. The failure is ignored. The existing mask is not added to the cleanup list in this model.", run.backend.events)

	cfg = baseConfig()
	cfg.enabled[socketUnit] = "masked-runtime"
	cfg.active[socketUnit] = false
	run = runPRHeadSnapshot(cfg)
	add("pr-head-snapshot", "preexisting-runtime-mask-socket", "Check behavior when the socket already has a runtime mask after the service mask is attempted.", "REVIEW", "The snapshot ignores the socket mask error and can continue to repair; the pre-existing socket mask remains while the temporary service mask is cleaned up in this model.", run.backend.events)

	cfg = baseConfig()
	cfg.stopFailure = true
	run = runPRHeadSnapshot(cfg)
	status = "PASS"
	detail = "The stop failure aborts before repair and the modeled cleanup runs."
	if run.repairCalled || len(run.backend.masked) != 0 {
		status = "FAIL"
		detail = "The modeled stop-failure path invoked repair or leaked a temporary mask."
	}
	add("pr-head-snapshot", "stop-failure-cleanup", "Check abort and cleanup when stopping units fails.", status, detail, run.backend.events)

	// Proposed fail-closed patch from the PR discussion.
	for _, tc := range []struct {
		name string
		unit string
	}{
		{name: "service-mask-failure", unit: serviceUnit},
		{name: "socket-mask-failure-rolls-back-service", unit: socketUnit},
	} {
		cfg = baseConfig()
		cfg.maskFailure = tc.unit
		run = runProposedPatch(cfg)
		status = "PASS"
		detail = "The proposed patch aborts before repair and removes only temporary masks created by this migration."
		if run.repairCalled || len(run.backend.masked) != 0 {
			status = "FAIL"
			detail = "The proposed patch invoked repair or left a temporary mask in the model."
		}
		add("dec-03-proposed-patch", tc.name, "Check fail-closed mask handling in the proposed discussion patch.", status, detail, run.backend.events)
	}

	cfg = baseConfig()
	cfg.enabled[serviceUnit] = "masked-runtime"
	cfg.active[serviceUnit] = false
	run = runProposedPatch(cfg)
	status = "REVIEW"
	detail = "The proposed patch tries to create a runtime mask when is-enabled reports masked-runtime. With an existing runtime mask path, the operation is expected to fail closed and skip repair, but the patch does not explicitly recognize that state. Confirm exact behavior with a disposable user manager."
	if run.repairCalled || !containsEvent(run.backend.events, "mask --runtime "+serviceUnit) {
		status = "FAIL"
		detail = "The proposed patch did not fail closed for a pre-existing runtime-mask path in the model."
	}
	add("dec-03-proposed-patch", "preexisting-runtime-mask", "Check handling of an administrator-created service masked-runtime state.", status, detail, run.backend.events)

	cfg = baseConfig()
	cfg.enabled[socketUnit] = "masked-runtime"
	cfg.active[socketUnit] = false
	run = runProposedPatch(cfg)
	status = "REVIEW"
	detail = "The proposed patch preserves the pre-existing socket runtime mask and rolls back the service mask created earlier in the sequence. Confirm the intended handling with maintainers and a disposable user manager."
	if run.repairCalled || !containsEvent(run.backend.events, "mask --runtime "+socketUnit) || len(run.backend.masked) != 0 {
		status = "FAIL"
		detail = "The proposed patch did not fail closed and roll back the newly created service mask when the pre-existing socket runtime mask caused a mask failure."
	}
	add("dec-03-proposed-patch", "preexisting-runtime-mask-socket", "Check handling of an administrator-created socket masked-runtime state after service masking.", status, detail, run.backend.events)

	cfg = baseConfig()
	cfg.managerAvailable = false
	run = runProposedPatch(cfg)
	add("dec-03-proposed-patch", "manager-unavailable", "Check behavior when the per-user systemd manager cannot be queried.", "REVIEW", "The discussion patch retains the outer show-environment conditional and proceeds to repair when that query fails. Confirm whether that fallback is safe in the target login/session lifecycle.", run.backend.events)

	cfg = baseConfig()
	cfg.stopFailure = true
	run = runProposedPatch(cfg)
	status = "PASS"
	detail = "The stop failure aborts before repair and removes newly created temporary masks."
	if run.repairCalled || len(run.backend.masked) != 0 {
		status = "FAIL"
		detail = "Repair ran or a temporary mask remained after stop failure."
	}
	add("dec-03-proposed-patch", "stop-failure-cleanup", "Check abort and cleanup when stopping units fails.", status, detail, run.backend.events)

	cfg = baseConfig()
	cfg.repairFailure = true
	run = runProposedPatch(cfg)
	status = "PASS"
	detail = "Cleanup ran after the repair command returned an error."
	if !run.repairCalled || len(run.backend.masked) != 0 {
		status = "FAIL"
		detail = "Cleanup did not complete after repair failure."
	}
	add("dec-03-proposed-patch", "repair-failure-cleanup", "Check cleanup after the repair helper fails.", status, detail, run.backend.events)

	cfg = baseConfig()
	cfg.unmaskFailure = socketUnit
	run = runProposedPatch(cfg)
	add("dec-03-proposed-patch", "unmask-fallback", "Check the discussion patch's unmask plus direct runtime-mask-file fallback.", "REVIEW", "The model records a direct file-removal fallback after unmask failure. Only a shell fixture and disposable user manager can validate the real path and systemd reload semantics.", run.backend.events)

	cfg = baseConfig()
	run = runProposedPatch(cfg)
	status = "PASS"
	detail = "Repair ran on the success path, temporary masks were cleaned up, and previously active units were restarted in the model."
	if !run.repairCalled || len(run.backend.masked) != 0 || run.runErr != nil {
		status = "FAIL"
		detail = "The modeled success path did not complete its repair and cleanup invariants."
	}
	add("dec-03-proposed-patch", "successful-path-cleanup", "Check normal repair and restoration of previously active units.", status, detail, run.backend.events)

	aggregate(&report)
	return report
}

func aggregate(report *Report) {
	report.Passed, report.Review, report.Failed = 0, 0, 0
	for _, scenario := range report.Scenarios {
		switch scenario.Status {
		case "PASS":
			report.Passed++
		case "REVIEW":
			report.Review++
		default:
			report.Failed++
		}
	}
	switch {
	case report.Failed > 0:
		report.Conclusion = "The modeled PR branch snapshot has one or more failed safety invariants. The proposed discussion patch is evaluated separately; neither result is live-systemd verification."
	case report.Review > 0:
		report.Conclusion = "No modeled invariant failed in the proposed patch scenarios, but review-required conditions remain. Do not interpret this as upstream approval or live-systemd verification."
	default:
		report.Conclusion = "All modeled scenarios passed; runtime integration and maintainer review are still required."
	}
}

func containsEvent(events []string, want string) bool {
	for _, event := range events {
		if event == want {
			return true
		}
	}
	return false
}

func PrintText(report Report, out interface{ Write([]byte) (int, error) }) {
	fmt.Fprintln(out, "STUFY — SYSTEMD MIGRATION SAFETY AUDIT")
	fmt.Fprintln(out, "──────────────────────────────────────────────────────────────────────")
	fmt.Fprintln(out, "Mode:", report.Mode)
	fmt.Fprintln(out, "PR branch snapshot:", report.PRHeadReference)
	fmt.Fprintln(out, "PR source blob SHA:", report.PRHeadBlobSHA)
	fmt.Fprintln(out, "PR source:", report.PRHeadSourceURL)
	fmt.Fprintln(out, "PR reduced fixture SHA-256:", report.PRHeadFixtureSHA256)
	fmt.Fprintln(out, "PR fixture note:", report.PRHeadFixtureNote)
	fmt.Fprintln(out, "Proposed patch:", report.PatchReference)
	fmt.Fprintln(out, "Patch discussion:", report.PatchSourceURL)
	fmt.Fprintln(out, "Patch fixture SHA-256:", report.PatchFixtureSHA256)
	fmt.Fprintln(out, "Patch fixture note:", report.PatchFixtureNote)
	switch report.Mode {
	case "bash-migration-fixture-with-fake-systemctl":
		fmt.Fprintln(out, "Execution: Bash migration fixtures with fake systemctl and repair executables; no live systemd manager")
	default:
		fmt.Fprintln(out, "Execution: deterministic Go model; no live systemd calls")
	}
	fmt.Fprintln(out)
	lastCandidate := ""
	index := 0
	for _, scenario := range report.Scenarios {
		if scenario.Candidate != lastCandidate {
			lastCandidate = scenario.Candidate
			index = 0
			fmt.Fprintln(out, "CANDIDATE:", strings.ToUpper(strings.ReplaceAll(lastCandidate, "-", " ")))
			fmt.Fprintln(out)
		}
		index++
		fmt.Fprintf(out, "%d. [%s] %s\n", index, scenario.Status, scenario.Name)
		fmt.Fprintln(out, "   "+scenario.Summary)
		if scenario.Detail != "" {
			label := "Evidence: "
			if scenario.Status == "REVIEW" {
				label = "Review: "
			} else if scenario.Status == "FAIL" {
				label = "Failure: "
			}
			fmt.Fprintln(out, "   "+label+scenario.Detail)
		}
	}
	fmt.Fprintln(out)
	fmt.Fprintf(out, "SUMMARY: PASS=%d REVIEW=%d FAIL=%d\n", report.Passed, report.Review, report.Failed)
	fmt.Fprintln(out, report.Conclusion)
	fmt.Fprintln(out, "Safety:")
	for _, line := range report.Safety {
		fmt.Fprintln(out, " • "+line)
	}
}

func SortedScenarioNames(report Report) []string {
	names := make([]string, 0, len(report.Scenarios))
	for _, scenario := range report.Scenarios {
		names = append(names, scenario.Candidate+":"+scenario.Name)
	}
	sort.Strings(names)
	return names
}
