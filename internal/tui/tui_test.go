package tui

import (
	"bytes"
	"strings"
	"testing"
)

func TestHomeScreenShowsStufyV021LogoAuthorAndAuditMenu(t *testing.T) {
	var out bytes.Buffer
	if err := render(model{screen: screenHome}, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"▄█████", "Version 0.2.3", "Compare migration models", "github.com/MrEchoFi"} {
		if !strings.Contains(text, want) {
			t.Fatalf("home screen missing %q", want)
		}
	}
}

func TestAuditScreenStatesThatItIsIsolated(t *testing.T) {
	var out bytes.Buffer
	if err := render(model{screen: screenAudit}, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"SYSTEMD MIGRATION SAFETY AUDIT", "no live systemd calls", "REVIEW"} {
		if !strings.Contains(text, want) {
			t.Fatalf("audit screen missing %q", want)
		}
	}
}

func TestAuthorIsVisibleOnSubscreens(t *testing.T) {
	var out bytes.Buffer
	if err := render(model{screen: screenSafety}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "github.com/MrEchoFi") {
		t.Fatal("TUI safety screen does not display the author address")
	}
}

func TestShellAuditScreenShowsFakeSystemdScope(t *testing.T) {
	var out bytes.Buffer
	if err := render(model{screen: screenShellAudit}, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"SHELL-FIXTURE MIGRATION INTEGRATION", "fake systemctl", "PR HEAD SNAPSHOT", "DEC 03 PROPOSED PATCH"} {
		if !strings.Contains(text, want) {
			t.Fatalf("shell audit screen missing %q", want)
		}
	}
}

func TestLiveSystemdScreenStatesReadOnlyBoundary(t *testing.T) {
	var out bytes.Buffer
	if err := render(model{screen: screenLiveSystemd}, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"LIVE USER-SYSTEMD INSPECTION (READ-ONLY)", "No start, stop, mask", "github.com/MrEchoFi"} {
		if !strings.Contains(text, want) {
			t.Fatalf("live systemd screen missing %q", want)
		}
	}
}
