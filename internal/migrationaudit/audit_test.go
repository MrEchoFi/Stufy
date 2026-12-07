package migrationaudit

import "testing"

func TestModelComparesPRHeadAndDiscussionPatchSeparately(t *testing.T) {
	report := Run()
	if report.Tool != "Stufy" || report.Version != "0.2.3" {
		t.Fatalf("unexpected tool metadata: %s %s", report.Tool, report.Version)
	}
	if report.Mode != "deterministic-migration-model-comparison" {
		t.Fatalf("unexpected mode: %s", report.Mode)
	}
	if len(report.Scenarios) < 10 {
		t.Fatalf("expected comparison scenarios, got %d", len(report.Scenarios))
	}
	foundPRFail, foundPatchPass := false, false
	for _, scenario := range report.Scenarios {
		if scenario.Candidate == "pr-head-snapshot" && scenario.Name == "service-mask-failure" && scenario.Status == "FAIL" {
			foundPRFail = true
		}
		if scenario.Candidate == "dec-03-proposed-patch" && scenario.Name == "service-mask-failure" && scenario.Status == "PASS" {
			foundPatchPass = true
		}
	}
	if !foundPRFail || !foundPatchPass {
		t.Fatalf("did not distinguish PR head from discussion patch: %#v", report.Scenarios)
	}
	if report.Failed == 0 || report.Review == 0 {
		t.Fatalf("expected failed PR-head and review-required cases, got pass=%d review=%d fail=%d", report.Passed, report.Review, report.Failed)
	}
	if report.PRHeadBlobSHA != PRHeadBlobSHA || report.PRHeadFixtureNote == "" || report.PatchFixtureNote == "" {
		t.Fatalf("source provenance metadata is incomplete: %#v", report)
	}
}

func TestMaskRuntimeCollisionFailsClosedInProposedPatchModel(t *testing.T) {
	cfg := baseConfig()
	cfg.enabled[serviceUnit] = "masked-runtime"
	cfg.active[serviceUnit] = false
	run := runProposedPatch(cfg)
	if run.repairCalled {
		t.Fatal("repair must not run after a pre-existing runtime mask makes mask --runtime fail")
	}
	if !containsEvent(run.backend.events, "mask --runtime "+serviceUnit) {
		t.Fatal("expected proposed patch to attempt the runtime mask")
	}
	if containsEvent(run.backend.events, "unmask --runtime "+socketUnit) {
		t.Fatal("socket was not newly masked; cleanup should not unmask it")
	}
}

func TestPRHeadSnapshotIgnoresMaskFailureButDiscussionPatchAborts(t *testing.T) {
	cfg := baseConfig()
	cfg.maskFailure = serviceUnit
	prRun := runPRHeadSnapshot(cfg)
	patchRun := runProposedPatch(cfg)
	if !prRun.repairCalled {
		t.Fatal("PR-head snapshot fixture should demonstrate that failed mask is ignored")
	}
	if patchRun.repairCalled {
		t.Fatal("proposed patch should not repair after mask failure")
	}
}

func TestUnavailableManagerRemainsReviewRequired(t *testing.T) {
	report := Run()
	found := 0
	for _, scenario := range report.Scenarios {
		if scenario.Name == "manager-unavailable" {
			if scenario.Status != "REVIEW" {
				t.Fatalf("manager unavailable status = %s, want REVIEW", scenario.Status)
			}
			found++
		}
	}
	if found != 2 {
		t.Fatalf("expected manager-unavailable review for both candidates, got %d", found)
	}
}

func TestShellIntegrationUsesTwoFixturesAndNoLiveSystemd(t *testing.T) {
	report, err := RunShellIntegration()
	if err != nil {
		t.Fatal(err)
	}
	if report.Mode != "bash-migration-fixture-with-fake-systemctl" {
		t.Fatalf("unexpected integration mode: %s", report.Mode)
	}
	if len(report.Scenarios) != 24 {
		t.Fatalf("expected 24 shell scenarios, got %d", len(report.Scenarios))
	}
	for _, scenario := range report.Scenarios {
		if len(scenario.Events) == 0 {
			t.Errorf("scenario %s/%s has no event log", scenario.Candidate, scenario.Name)
		}
	}
}

func TestShellIntegrationExposesMaskFailureDifference(t *testing.T) {
	report, err := RunShellIntegration()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, scenario := range report.Scenarios {
		got[scenario.Candidate+":"+scenario.Name] = scenario.Status
	}
	if got["pr-head-snapshot:service-mask-failure"] != "FAIL" {
		t.Fatalf("PR-head service mask failure = %q, want FAIL; report=%#v", got["pr-head-snapshot:service-mask-failure"], report.Scenarios)
	}
	if got["dec-03-proposed-patch:service-mask-failure"] != "PASS" {
		t.Fatalf("patch service mask failure = %q, want PASS", got["dec-03-proposed-patch:service-mask-failure"])
	}
	if got["pr-head-snapshot:socket-mask-failure"] != "FAIL" || got["dec-03-proposed-patch:socket-mask-failure"] != "PASS" {
		t.Fatalf("socket mask outcomes mismatch: %#v", got)
	}
}

func TestShellIntegrationPreservesPreexistingSocketRuntimeMask(t *testing.T) {
	report, err := RunShellIntegration()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, scenario := range report.Scenarios {
		got[scenario.Candidate+":"+scenario.Name] = scenario.Status
	}
	if got["pr-head-snapshot:preexisting-runtime-mask-socket"] != "REVIEW" {
		t.Fatalf("PR-head pre-existing socket mask = %q, want REVIEW", got["pr-head-snapshot:preexisting-runtime-mask-socket"])
	}
	if got["dec-03-proposed-patch:preexisting-runtime-mask-socket"] != "REVIEW" {
		t.Fatalf("proposed patch pre-existing socket mask = %q, want REVIEW", got["dec-03-proposed-patch:preexisting-runtime-mask-socket"])
	}
}

func TestShellIntegrationMarksManagerAndCleanupLimitsAsReview(t *testing.T) {
	report, err := RunShellIntegration()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, scenario := range report.Scenarios {
		got[scenario.Candidate+":"+scenario.Name] = scenario.Status
	}
	for _, candidate := range []string{"pr-head-snapshot", "dec-03-proposed-patch"} {
		if got[candidate+":manager-unavailable"] != "REVIEW" {
			t.Errorf("%s manager-unavailable = %q", candidate, got[candidate+":manager-unavailable"])
		}
		if got[candidate+":cleanup-removal-failure"] != "REVIEW" {
			t.Errorf("%s cleanup-removal-failure = %q", candidate, got[candidate+":cleanup-removal-failure"])
		}
	}
}

func TestShellIntegrationMarksSuppressedRestartFailureAsReview(t *testing.T) {
	report, err := RunShellIntegration()
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []string{"pr-head-snapshot", "dec-03-proposed-patch"} {
		found := false
		for _, scenario := range report.Scenarios {
			if scenario.Candidate == candidate && scenario.Name == "restart-failure" {
				found = true
				if scenario.Status != "REVIEW" {
					t.Errorf("%s restart-failure = %q, want REVIEW", candidate, scenario.Status)
				}
			}
		}
		if !found {
			t.Errorf("missing restart-failure scenario for %s", candidate)
		}
	}
}

func TestShellIntegrationCoversPersistentMasksAndRepairFailure(t *testing.T) {
	report, err := RunShellIntegration()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"pr-head-snapshot:preexisting-persistent-mask":      "PASS",
		"dec-03-proposed-patch:preexisting-persistent-mask": "PASS",
		"pr-head-snapshot:repair-failure-cleanup":           "PASS",
		"dec-03-proposed-patch:repair-failure-cleanup":      "PASS",
	}
	for _, scenario := range report.Scenarios {
		key := scenario.Candidate + ":" + scenario.Name
		if expected, ok := want[key]; ok {
			if scenario.Status != expected {
				t.Errorf("%s = %q, want %q: %s", key, scenario.Status, expected, scenario.Detail)
			}
			delete(want, key)
		}
	}
	for missing := range want {
		t.Errorf("missing shell scenario %s", missing)
	}
}
