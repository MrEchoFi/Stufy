package diagnose

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestInspectTextFlagsBareLineAfterSecret(t *testing.T) {
	data := []byte("[keyring]\ndisplay-name=Test\n\n[1]\nitem-type=0\ndisplay-name=Fixture\nsecret=first\nsecond\nctime=1\nmtime=1\n")
	got := inspectText(data)
	if !reflect.DeepEqual(got.malformedLines, []int{8}) {
		t.Fatalf("malformed lines = %v, want [8]", got.malformedLines)
	}
	if !reflect.DeepEqual(got.bareAfterSecret, []int{8}) {
		t.Fatalf("bare-after-secret lines = %v, want [8]", got.bareAfterSecret)
	}
}

func TestInspectTextAcceptsOrdinaryKeyFileLines(t *testing.T) {
	data := []byte("# comment\n[keyring]\ndisplay-name=Test\n\n[1]\nitem-type=0\nsecret=single-line\nctime=1\nmtime=1\n")
	got := inspectText(data)
	if len(got.malformedLines) != 0 {
		t.Fatalf("unexpected malformed lines: %v", got.malformedLines)
	}
}

func TestSafeAlias(t *testing.T) {
	valid := []string{"Default_Keyring", "login", "default-keyring_1", "keyringx"}
	for _, value := range valid {
		if !safeAlias(value) {
			t.Errorf("safeAlias(%q) = false, want true", value)
		}
	}
	invalid := []string{"", "..", "../outside", "nested/name", `nested\\name`, " bad", "bad "}
	for _, value := range invalid {
		if safeAlias(value) {
			t.Errorf("safeAlias(%q) = true, want false", value)
		}
	}
}

func TestRunReportsCaseCollisionAndSanitizesContents(t *testing.T) {
	home := t.TempDir()
	keyDir := filepath.Join(home, ".local", "share", "keyrings")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "default"), []byte("Default_Keyring\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	textKeyring := "[keyring]\ndisplay-name=Test\n\n[1]\nitem-type=0\ndisplay-name=Safe Storage\nsecret=secret-value-do-not-leak\ncontinuation-value\nctime=1\nmtime=1\n"
	if err := os.WriteFile(filepath.Join(keyDir, "Default_keyring.keyring"), []byte(textKeyring), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "Default_Keyring.keyring"), []byte("GnomeKeyring\n\r\x00binary-payload"), 0o600); err != nil {
		t.Fatal(err)
	}

	report, err := Run(home)
	if err != nil {
		t.Fatal(err)
	}
	if report.ActiveKeyring != "Default_Keyring.keyring" {
		t.Fatalf("active keyring = %q", report.ActiveKeyring)
	}
	foundCollision, foundSyntax := false, false
	for _, finding := range report.Findings {
		if finding.ID == "KEYRING_CASE_COLLISION" {
			foundCollision = true
		}
		if finding.ID == "POSSIBLE_MULTILINE_SECRET_CORRUPTION" {
			foundSyntax = true
		}
	}
	if !foundCollision || !foundSyntax {
		t.Fatalf("expected collision and multiline findings; got %#v", report.Findings)
	}
	for _, file := range report.Files {
		if file.Name == "Default_keyring.keyring" {
			if len(file.BareLines) != 1 || file.BareLines[0] != 8 {
				t.Fatalf("bare line numbers = %v", file.BareLines)
			}
		}
	}
	encoded, err := jsonMarshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if bytesContains(encoded, []byte("secret-value-do-not-leak")) || bytesContains(encoded, []byte("continuation-value")) {
		t.Fatal("report leaked keyring secret content")
	}
}

func jsonMarshal(v any) ([]byte, error) {
	return json.Marshal(v)
}

func bytesContains(haystack, needle []byte) bool {
	return bytes.Contains(haystack, needle)
}

func TestPrintTextShowsNDJSONCoverageAndMalformedLineSamples(t *testing.T) {
	report := Report{
		GeneratedAt:     time.Now().UTC(),
		ToolVersion:     "0.2.3",
		Platform:        "linux/amd64",
		KeyringLocation: "~/.local/share/keyrings",
		JournalStatus:   "partial",
		JournalScopes: []JournalScopeReport{{
			Boot: "current", Status: "partial", ParseMode: "ndjson",
			LinesRead: 4, EntriesRead: 3, RecordsScanned: 2,
			MalformedRecords: 1, MalformedLineNumbers: []int{2},
			MessagesUnavailable: 0, Limit: 5000, ErrorCode: "malformed-json-records",
		}},
		JournalSignals: []JournalSignal{},
		Files:          []FileReport{},
		Findings:       []Finding{},
	}
	var output bytes.Buffer
	PrintText(&output, report)
	text := output.String()
	for _, want := range []string{
		"parser=ndjson", "lines=4 entries=3 valid=2 malformed=1",
		"malformed line samples: [2]", "malformed-json-records",
		"Journal coverage is incomplete",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text report does not contain %q:\n%s", want, text)
		}
	}
}

func TestRunReportsCurrentStufyVersion(t *testing.T) {
	report, err := Run(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if report.ToolVersion != "0.2.3" {
		t.Fatalf("tool version = %q, want 0.2.3", report.ToolVersion)
	}
}

func TestRunDoesNotFollowKeyringDirectorySymlink(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()
	outsideDir := filepath.Join(outside, "keyrings")
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "default"), []byte("external-alias\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "external.keyring"), []byte("[keyring]\nsecret=do-not-read\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keyDir := filepath.Join(home, ".local", "share", "keyrings")
	if err := os.MkdirAll(filepath.Dir(keyDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, keyDir); err != nil {
		t.Fatal(err)
	}

	report, err := runWithJournal(home, &fakeJournalReader{available: false})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Files) != 0 || report.DefaultAlias != "" {
		t.Fatalf("Stufy traversed a symlinked keyring directory: %#v", report)
	}
	found := false
	for _, finding := range report.Findings {
		if finding.ID == "KEYRING_DIRECTORY_SYMLINK" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing directory-symlink finding: %#v", report.Findings)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte("do-not-read")) || bytes.Contains(encoded, []byte("external-alias")) {
		t.Fatal("report disclosed content from symlink target")
	}
}

func TestRunDoesNotFollowDefaultAliasOrKeyringFileSymlinks(t *testing.T) {
	home := t.TempDir()
	keyDir := filepath.Join(home, ".local", "share", "keyrings")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside-secret.txt")
	if err := os.WriteFile(outside, []byte("external-secret-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(keyDir, "default")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(keyDir, "link.keyring")); err != nil {
		t.Fatal(err)
	}

	report, err := runWithJournal(home, &fakeJournalReader{available: false})
	if err != nil {
		t.Fatal(err)
	}
	foundAlias, foundKeyring := false, false
	for _, finding := range report.Findings {
		foundAlias = foundAlias || finding.ID == "DEFAULT_ALIAS_SYMLINK"
	}
	for _, file := range report.Files {
		if file.Name == "link.keyring" && file.IsSymlink && file.Syntax == "not-followed" {
			foundKeyring = true
		}
	}
	if !foundAlias || !foundKeyring {
		t.Fatalf("symlink handling missing; findings=%#v files=%#v", report.Findings, report.Files)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte("external-secret-content")) {
		t.Fatal("report disclosed content from symlink target")
	}
}
