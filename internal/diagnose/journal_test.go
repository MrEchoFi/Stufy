package diagnose

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeJournalReader struct {
	available bool
	probeErr  error
	outputs   map[string][]byte
	errors    map[string]error
	calls     []string
}

func (f *fakeJournalReader) Available() bool { return f.available }
func (f *fakeJournalReader) Probe() error    { return f.probeErr }

func (f *fakeJournalReader) ReadBoot(boot string, limit int) ([]byte, error) {
	f.calls = append(f.calls, fmt.Sprintf("%s:%d", boot, limit))
	if err := f.errors[boot]; err != nil {
		return nil, err
	}
	return f.outputs[boot], nil
}

func journalJSON(message string) []byte {
	quoted, _ := jsonMarshalString(message)
	return []byte(`{"MESSAGE":` + quoted + `}` + "\n")
}

func jsonMarshalString(value string) (string, error) {
	b, err := json.Marshal(value)
	return string(b), err
}

func TestJournalReaderFindsKnownSignalsAcrossCurrentAndPreviousBoot(t *testing.T) {
	reader := &fakeJournalReader{
		available: true,
		outputs: map[string][]byte{
			"0": append(
				journalJSON("gkr-pam: no password is available for user"),
				journalJSON("gkr-pam: couldn't unlock the login keyring")...,
			),
			"-1": journalJSON("keyring was in an invalid or unrecognized format: /home/private/.local/share/keyrings/secret-name.keyring"),
		},
	}

	signals, scopes, status := readJournalSignals(reader)
	if status != "inspected" {
		t.Fatalf("journal status = %q, want inspected", status)
	}
	if len(scopes) != 2 || scopes[0].Status != "inspected" || scopes[1].Status != "inspected" {
		t.Fatalf("unexpected scopes: %#v", scopes)
	}
	got := map[string]JournalSignal{}
	for _, signal := range signals {
		got[signal.ID] = signal
	}
	if got["PAM_PASSWORD_UNAVAILABLE"].CurrentBootCount != 1 {
		t.Fatalf("current-boot password signal = %#v", got["PAM_PASSWORD_UNAVAILABLE"])
	}
	if got["PAM_UNLOCK_FAILED"].CurrentBootCount != 1 {
		t.Fatalf("current-boot unlock signal = %#v", got["PAM_UNLOCK_FAILED"])
	}
	if got["INVALID_KEYRING_FORMAT"].PreviousBootCount != 1 {
		t.Fatalf("previous-boot format signal = %#v", got["INVALID_KEYRING_FORMAT"])
	}
	encoded := fmt.Sprintf("%#v", signals)
	if strings.Contains(encoded, "/home/private") || strings.Contains(encoded, "secret-name") {
		t.Fatalf("journal paths leaked into signal report: %s", encoded)
	}
	if len(reader.calls) != 2 || reader.calls[0] != "0:5000" || reader.calls[1] != "-1:5000" {
		t.Fatalf("unexpected journal reads: %#v", reader.calls)
	}
}

func TestJournalReaderReportsPartialWhenPreviousBootUnavailable(t *testing.T) {
	reader := &fakeJournalReader{
		available: true,
		outputs:   map[string][]byte{"0": journalJSON("gkr-pam: no password is available for user")},
		errors:    map[string]error{"-1": errors.New("boot-not-available")},
	}
	signals, scopes, status := readJournalSignals(reader)
	if status != "partial" {
		t.Fatalf("status = %q, want partial", status)
	}
	if scopes[1].ErrorCode != "boot-not-available" {
		t.Fatalf("previous boot error = %q", scopes[1].ErrorCode)
	}
	if len(signals) != 1 || signals[0].Count != 1 {
		t.Fatalf("signals = %#v", signals)
	}
}

func TestJournalReaderDoesNotCallUnavailableReader(t *testing.T) {
	reader := &fakeJournalReader{available: false}
	signals, scopes, status := readJournalSignals(reader)
	if status != "unavailable" || len(signals) != 0 {
		t.Fatalf("unexpected unavailable result: %s %#v", status, signals)
	}
	if len(reader.calls) != 0 {
		t.Fatalf("unavailable reader was called: %#v", reader.calls)
	}
	if len(scopes) != 2 || scopes[0].ErrorCode != "journalctl-unavailable" {
		t.Fatalf("unexpected scopes: %#v", scopes)
	}
}

func TestJournalReaderDoesNotTreatMissingJournalStoreAsHealthyEmptyJournal(t *testing.T) {
	reader := &fakeJournalReader{available: true, probeErr: errors.New("no-journal-data")}
	signals, scopes, status := readJournalSignals(reader)
	if status != "unavailable" || len(signals) != 0 {
		t.Fatalf("unexpected no-journal result: %s %#v", status, signals)
	}
	if scopes[0].ErrorCode != "no-journal-data" {
		t.Fatalf("scope error = %q, want no-journal-data", scopes[0].ErrorCode)
	}
	if len(reader.calls) != 0 {
		t.Fatalf("ReadBoot called despite failed probe: %#v", reader.calls)
	}
}

func TestJournalReaderReportsMalformedRecordsAndContinuesParsing(t *testing.T) {
	output := append([]byte{}, journalJSON("before malformed record")...)
	output = append(output, []byte("{not-json}\n")...)
	output = append(output, journalJSON("gkr-pam: no password is available for user")...)
	reader := &fakeJournalReader{available: true, outputs: map[string][]byte{"0": output, "-1": {}}}

	signals, scopes, status := readJournalSignals(reader)
	if status != "partial" {
		t.Fatalf("status = %q, want partial", status)
	}
	if scopes[0].Status != "partial" || scopes[0].ErrorCode != "malformed-json-records" {
		t.Fatalf("unexpected current scope: %#v", scopes[0])
	}
	if scopes[0].RecordsScanned != 2 || scopes[0].MalformedRecords != 1 || scopes[0].EntriesRead != 3 {
		t.Fatalf("unexpected parser accounting: %#v", scopes[0])
	}
	if len(scopes[0].MalformedLineNumbers) != 1 || scopes[0].MalformedLineNumbers[0] != 2 {
		t.Fatalf("malformed line samples = %#v, want [2]", scopes[0].MalformedLineNumbers)
	}
	found := map[string]JournalSignal{}
	for _, signal := range signals {
		found[signal.ID] = signal
	}
	if found["PAM_PASSWORD_UNAVAILABLE"].CurrentBootCount != 1 {
		t.Fatalf("valid record after malformed JSON was not parsed: %#v", found)
	}
}

func TestScanJournalJSONCountsMissingAndNonStringMessagesWithoutCallingThemMalformed(t *testing.T) {
	input := []byte("{}\n" + `{"MESSAGE": [65, 66, 67]}` + "\n" + `{"MESSAGE": null}` + "\n" + `{"MESSAGE": 17}` + "\n" + `{"MESSAGE": "gkr-pam: no password is available for user"}` + "\n")
	result := scanJournalJSON(bytes.NewReader(input))
	if result.RecordsScanned != 5 || result.MalformedRecords != 0 {
		t.Fatalf("unexpected valid-record accounting: %#v", result)
	}
	if result.MessagesUnavailable != 4 {
		t.Fatalf("messages unavailable = %d, want 2", result.MessagesUnavailable)
	}
	if result.Signals["PAM_PASSWORD_UNAVAILABLE"] != 1 {
		t.Fatalf("signal count = %#v", result.Signals)
	}
}

func TestScanJournalJSONRejectsNonObjectJSONRecords(t *testing.T) {
	input := []byte("null\n[]\n" + `"string"` + "\n" + `{"MESSAGE":"ok"}` + "\n")
	result := scanJournalJSON(bytes.NewReader(input))
	if result.RecordsScanned != 1 || result.MalformedRecords != 3 {
		t.Fatalf("unexpected non-object accounting: %#v", result)
	}
	if len(result.MalformedLineNumbers) != 3 || result.MalformedLineNumbers[0] != 1 || result.MalformedLineNumbers[2] != 3 {
		t.Fatalf("unexpected malformed line numbers: %#v", result.MalformedLineNumbers)
	}
}

func TestScanJournalJSONCapsMalformedLineSamples(t *testing.T) {
	var input bytes.Buffer
	for i := 0; i < journalMaxLineSamples+7; i++ {
		input.WriteString("not-json\n")
	}
	result := scanJournalJSON(&input)
	if result.MalformedRecords != journalMaxLineSamples+7 {
		t.Fatalf("malformed count = %d", result.MalformedRecords)
	}
	if len(result.MalformedLineNumbers) != journalMaxLineSamples || !result.MalformedLineNumbersTruncated {
		t.Fatalf("line sample cap not enforced: %#v", result)
	}
}

func TestScanJournalJSONSkipsOversizedRecordAndContinuesWithoutLeakingContent(t *testing.T) {
	input := append([]byte(journalJSON("record before oversized line")), []byte(`{"MESSAGE":"`)...)
	input = append(input, bytes.Repeat([]byte("x"), journalMaxJSONLineBytes+1)...)
	input = append(input, []byte(`"}`+"\n")...)
	input = append(input, journalJSON("gkr-pam: no password is available for user")...)

	result := scanJournalJSON(bytes.NewReader(input))
	if result.ErrorCode != "journal-record-too-large" || result.MalformedRecords != 1 || result.OversizedRecords != 1 {
		t.Fatalf("oversized record was not reported: %#v", result)
	}
	if result.RecordsScanned != 2 || result.Signals["PAM_PASSWORD_UNAVAILABLE"] != 1 {
		t.Fatalf("parser did not continue after oversized record: %#v", result)
	}
	if len(result.MalformedLineNumbers) != 1 || result.MalformedLineNumbers[0] != 2 {
		t.Fatalf("unexpected oversized line sample: %#v", result.MalformedLineNumbers)
	}
	if strings.Contains(fmt.Sprintf("%#v", result), "xxxxxxxx") {
		t.Fatal("oversized record contents leaked into parser result")
	}
}

func TestReadJournalSignalsReportsParseErrorWhenNoScopeHasUsableRecords(t *testing.T) {
	reader := &fakeJournalReader{available: true, outputs: map[string][]byte{"0": []byte("not-json\n"), "-1": []byte("also-not-json\n")}}
	_, scopes, status := readJournalSignals(reader)
	if status != "parse-error" {
		t.Fatalf("status = %q, want parse-error", status)
	}
	if scopes[0].Status != "parse-error" || scopes[1].Status != "parse-error" {
		t.Fatalf("unexpected scope statuses: %#v", scopes)
	}
}

func TestJournalFindingsIncludeBootCountsWithoutRawMessage(t *testing.T) {
	signals := []JournalSignal{{ID: "PAM_PASSWORD_UNAVAILABLE", Count: 2, CurrentBootCount: 1, PreviousBootCount: 1}}
	findings := journalFindings(signals, nil)
	if len(findings) != 1 || findings[0].ID != "PAM_AUTOMATIC_UNLOCK_UNAVAILABLE" {
		t.Fatalf("unexpected findings: %#v", findings)
	}
	joined := strings.Join(findings[0].Evidence, " ")
	if !strings.Contains(joined, "current boot=1") || !strings.Contains(joined, "previous boot=1") {
		t.Fatalf("evidence missing boot split: %q", joined)
	}
}

func TestRunWithJournalReaderSurfacesPreviouslyMissedPAMAndFormatSignals(t *testing.T) {
	home := t.TempDir()
	keyDir := filepath.Join(home, ".local", "share", "keyrings")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "default"), []byte("selected\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "selected.keyring"), []byte("GnomeKeyring\n\r\x00placeholder"), 0o600); err != nil {
		t.Fatal(err)
	}

	reader := &fakeJournalReader{
		available: true,
		outputs: map[string][]byte{
			"0": append(
				journalJSON("gkr-pam: no password is available for user"),
				journalJSON("gkr-pam: couldn't unlock the login keyring")...,
			),
			"-1": journalJSON("keyring was in an invalid or unrecognized format: /home/private/.local/share/keyrings/old.keyring"),
		},
	}
	report, err := runWithJournal(home, reader)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, finding := range report.Findings {
		found[finding.ID] = true
	}
	for _, id := range []string{"JOURNAL_INVALID_KEYRING_FORMAT", "PAM_AUTOMATIC_UNLOCK_UNAVAILABLE"} {
		if !found[id] {
			t.Errorf("expected finding %s; report had %#v", id, report.Findings)
		}
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte("/home/private")) || bytes.Contains(encoded, []byte("old.keyring")) {
		t.Fatal("raw journal path leaked into diagnostic report")
	}
	if report.JournalSignals[0].CurrentBootCount+report.JournalSignals[0].PreviousBootCount != report.JournalSignals[0].Count {
		t.Fatalf("signal boot counts do not sum: %#v", report.JournalSignals[0])
	}
}

func TestJournalProbeRejectsNoJournalMessageEvenWhenCommandSucceeds(t *testing.T) {
	for _, output := range [][]byte{
		[]byte("No journal files were found.\n"),
		[]byte("No boot found.\n"),
		[]byte("IDX BOOT ID FIRST ENTRY LAST ENTRY\n"),
	} {
		if err := classifyJournalProbe(output, nil, nil, false); err == nil || err.Error() != "no-journal-data" {
			t.Errorf("classifyJournalProbe(%q) = %v, want no-journal-data", output, err)
		}
	}
}

func TestJournalProbeAcceptsBootRowsAndRejectsPermissionDenied(t *testing.T) {
	valid := []byte("IDX BOOT ID FIRST ENTRY LAST ENTRY\n  0 8b9b0000000000000000000000000000 Mon 2026-12-07 12:00:00 +06 Mon 2026-12-07 14:00:00 +06\n")
	if err := classifyJournalProbe(valid, nil, nil, false); err != nil {
		t.Fatalf("valid boot listing rejected: %v", err)
	}
	if err := classifyJournalProbe(nil, []byte("Failed to open journal: Permission denied"), errors.New("exit status 1"), false); err == nil || err.Error() != "permission-denied" {
		t.Fatalf("permission failure = %v, want permission-denied", err)
	}
}

func TestJournalProbeReportsTimeoutBeforeOtherErrors(t *testing.T) {
	if err := classifyJournalProbe(nil, []byte("Permission denied"), errors.New("exit status 1"), true); err == nil || err.Error() != "timeout" {
		t.Fatalf("timeout classification = %v, want timeout", err)
	}
}

func TestBoundedBufferCapsRetainedOutputAndMarksTruncation(t *testing.T) {
	var buffer boundedBuffer
	buffer.limit = 5
	if n, err := buffer.Write([]byte("abc")); err != nil || n != 3 {
		t.Fatalf("first write = %d, %v", n, err)
	}
	if n, err := buffer.Write([]byte("defgh")); err != nil || n != 5 {
		t.Fatalf("second write = %d, %v", n, err)
	}
	if got := buffer.String(); got != "abcde" {
		t.Fatalf("buffer retained %q, want %q", got, "abcde")
	}
	if !buffer.truncated {
		t.Fatal("buffer did not mark truncated output")
	}
}

func TestSystemJournalReaderParsesNDJSONFromFakeJournalctl(t *testing.T) {
	dir := t.TempDir()
	fakeJournalctl := filepath.Join(dir, "journalctl")
	script := `#!/bin/bash
set -euo pipefail
if [[ " $* " == *" --list-boots "* ]]; then
  printf 'IDX BOOT ID FIRST ENTRY LAST ENTRY\n'
  printf '  0 0123456789abcdef0123456789abcdef Mon 2026-12-07 10:00:00 +00 Mon 2026-12-07 10:10:00 +00\n'
  exit 0
fi
boot=""
while (($#)); do
  if [[ $1 == --boot ]]; then boot=$2; shift 2; else shift; fi
done
case "$boot" in
  0)
    printf '{"MESSAGE":"first current record"}\n'
    printf 'malformed-current-record\n'
    printf '{"MESSAGE":"gkr-pam: no password is available for user"}\n'
    ;;
  -1)
    printf '{"MESSAGE":"keyring was in an invalid or unrecognized format"}\n'
    ;;
  *) exit 64 ;;
esac
`
	if err := os.WriteFile(fakeJournalctl, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	reader := systemJournalReader{path: fakeJournalctl}
	if err := reader.Probe(); err != nil {
		t.Fatalf("fake journal boot probe failed: %v", err)
	}
	current, err := reader.ReadBoot("0", 17)
	if err != nil {
		t.Fatalf("fake current-boot read failed: %v", err)
	}
	previous, err := reader.ReadBoot("-1", 17)
	if err != nil {
		t.Fatalf("fake previous-boot read failed: %v", err)
	}
	currentScan := scanJournalJSON(bytes.NewReader(current))
	previousScan := scanJournalJSON(bytes.NewReader(previous))
	if currentScan.RecordsScanned != 2 || currentScan.MalformedRecords != 1 {
		t.Fatalf("unexpected current-boot scan: %#v", currentScan)
	}
	if currentScan.Signals["PAM_PASSWORD_UNAVAILABLE"] != 1 {
		t.Fatalf("valid record after malformed line was not retained: %#v", currentScan.Signals)
	}
	if previousScan.RecordsScanned != 1 || previousScan.Signals["INVALID_KEYRING_FORMAT"] != 1 {
		t.Fatalf("unexpected previous-boot scan: %#v", previousScan)
	}
}
