package diagnose

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	journalEntryLimit          = 5000
	journalTimeout             = 8 * time.Second
	journalMaxJSONLineBytes    = 8 * 1024 * 1024
	journalMaxOutputBytes      = 32 * 1024 * 1024
	journalMaxProbeOutputBytes = 1 * 1024 * 1024
	journalMaxStderrBytes      = 256 * 1024
	journalMaxLineSamples      = 20
)

// JournalReader is intentionally narrow so journal parsing can be regression-
// tested without depending on a host journal or exposing raw log records.
type JournalReader interface {
	Available() bool
	Probe() error
	ReadBoot(boot string, limit int) ([]byte, error)
}

type systemJournalReader struct {
	path string
}

func newSystemJournalReader() JournalReader {
	path, err := exec.LookPath("journalctl")
	if err != nil {
		return systemJournalReader{}
	}
	return systemJournalReader{path: path}
}

func (r systemJournalReader) Available() bool { return r.path != "" }

// classifyJournalProbe distinguishes a usable boot listing from journalctl's
// no-store/no-boot messages, including versions that exit successfully while
// printing those messages to stdout. A non-empty header alone is not proof that
// any boot's records can be queried.
func classifyJournalProbe(stdout, stderr []byte, commandErr error, timedOut bool) error {
	if timedOut {
		return errors.New("timeout")
	}
	message := strings.ToLower(string(stdout) + "\n" + string(stderr))
	switch {
	case strings.Contains(message, "permission denied"), strings.Contains(message, "access denied"):
		return errors.New("permission-denied")
	case strings.Contains(message, "no journal files were found"), strings.Contains(message, "no boot found"), strings.Contains(message, "no journal boot entry"):
		return errors.New("no-journal-data")
	}
	if commandErr != nil {
		return errors.New("journal-probe-failed")
	}
	if !hasBootListingEntry(stdout) {
		return errors.New("no-journal-data")
	}
	return nil
}

func hasBootListingEntry(output []byte) bool {
	scanner := bufio.NewScanner(bytes.NewReader(output))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		if _, err := strconv.Atoi(fields[0]); err == nil {
			return true
		}
	}
	return false
}

func (r systemJournalReader) Probe() error {
	if r.path == "" {
		return errors.New("journalctl-unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), journalTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.path, "--list-boots", "--no-pager")
	cmd.Env = withEnv(os.Environ(), "LC_ALL", "C")
	var stdout boundedBuffer
	stdout.limit = journalMaxProbeOutputBytes
	var stderr boundedBuffer
	stderr.limit = journalMaxStderrBytes
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		return errors.New("timeout")
	}
	if stdout.truncated {
		return errors.New("journal-probe-output-too-large")
	}
	return classifyJournalProbe(stdout.Bytes(), stderr.Bytes(), err, false)
}

func (r systemJournalReader) ReadBoot(boot string, limit int) ([]byte, error) {
	if r.path == "" {
		return nil, errors.New("journalctl-unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), journalTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.path,
		"--boot", boot,
		"--no-pager",
		"--output=json",
		"--output-fields=MESSAGE",
		"--lines", fmt.Sprint(limit),
	)
	cmd.Env = withEnv(os.Environ(), "LC_ALL", "C")
	var stdout boundedBuffer
	stdout.limit = journalMaxOutputBytes
	var stderr boundedBuffer
	stderr.limit = journalMaxStderrBytes
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		return nil, errors.New("timeout")
	}
	if stdout.truncated {
		return nil, errors.New("journal-output-too-large")
	}
	if err != nil {
		message := strings.ToLower(stderr.String())
		switch {
		case strings.Contains(message, "permission denied"), strings.Contains(message, "access denied"):
			return nil, errors.New("permission-denied")
		case strings.Contains(message, "no journal files were found"), strings.Contains(message, "no journal boot entry"), strings.Contains(message, "no boot found"):
			return nil, errors.New("boot-not-available")
		default:
			return nil, errors.New("journal-command-failed")
		}
	}
	return bytes.Clone(stdout.Bytes()), nil
}

// boundedBuffer caps retained subprocess output while still draining the pipe.
// This prevents a large or hostile journal record set from consuming unbounded
// memory. The caller rejects truncated output rather than parsing a partial tail.
type boundedBuffer struct {
	bytes.Buffer
	limit     int
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	originalLen := len(p)
	remaining := b.limit - b.Len()
	if remaining <= 0 {
		if originalLen > 0 {
			b.truncated = true
		}
		return originalLen, nil
	}
	if len(p) > remaining {
		_, _ = b.Buffer.Write(p[:remaining])
		b.truncated = true
		return originalLen, nil
	}
	_, err := b.Buffer.Write(p)
	return originalLen, err
}

type journalCounts struct {
	current  map[string]int
	previous map[string]int
}

func readJournalSignals(reader JournalReader) ([]JournalSignal, []JournalScopeReport, string) {
	scopes := []JournalScopeReport{
		{Boot: "current", Limit: journalEntryLimit},
		{Boot: "previous", Limit: journalEntryLimit},
	}
	if reader == nil || !reader.Available() {
		for i := range scopes {
			scopes[i].Status = "unavailable"
			scopes[i].ErrorCode = "journalctl-unavailable"
		}
		return []JournalSignal{}, scopes, "unavailable"
	}
	if err := reader.Probe(); err != nil {
		code := safeJournalErrorCode(err)
		for i := range scopes {
			scopes[i].Status = "unavailable"
			scopes[i].ErrorCode = code
		}
		if code == "permission-denied" {
			return []JournalSignal{}, scopes, "inaccessible-or-error"
		}
		return []JournalSignal{}, scopes, "unavailable"
	}

	counts := journalCounts{current: map[string]int{}, previous: map[string]int{}}
	fullyInspected := 0
	usableScopes := 0
	parseErrorScopes := 0
	for i, bootArg := range []string{"0", "-1"} {
		out, err := reader.ReadBoot(bootArg, journalEntryLimit)
		if err != nil {
			scopes[i].Status = "unavailable"
			scopes[i].ErrorCode = safeJournalErrorCode(err)
			continue
		}

		scan := scanJournalJSON(bytes.NewReader(out))
		scopes[i].ParseMode = "ndjson"
		scopes[i].LinesRead = scan.LinesRead
		scopes[i].EntriesRead = scan.EntriesRead
		scopes[i].RecordsScanned = scan.RecordsScanned
		scopes[i].MalformedRecords = scan.MalformedRecords
		scopes[i].OversizedRecords = scan.OversizedRecords
		scopes[i].MalformedLineNumbers = scan.MalformedLineNumbers
		scopes[i].MalformedLineNumbersTruncated = scan.MalformedLineNumbersTruncated
		scopes[i].MessagesUnavailable = scan.MessagesUnavailable
		scopes[i].LimitReached = scan.EntriesRead >= journalEntryLimit

		target := counts.current
		if i == 1 {
			target = counts.previous
		}
		for id, n := range scan.Signals {
			target[id] += n
		}

		if scan.MalformedRecords > 0 {
			parseErrorScopes++
			scopes[i].ErrorCode = scan.ErrorCode
			if scan.RecordsScanned > 0 {
				scopes[i].Status = "partial"
				usableScopes++
			} else {
				scopes[i].Status = "parse-error"
			}
			continue
		}

		scopes[i].Status = "inspected"
		fullyInspected++
		usableScopes++
	}

	status := "inaccessible-or-error"
	switch {
	case fullyInspected == len(scopes):
		status = "inspected"
	case usableScopes > 0:
		status = "partial"
	case parseErrorScopes > 0:
		status = "parse-error"
	}

	all := map[string]bool{}
	for id := range counts.current {
		all[id] = true
	}
	for id := range counts.previous {
		all[id] = true
	}
	ids := make([]string, 0, len(all))
	for id := range all {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	signals := make([]JournalSignal, 0, len(ids))
	for _, id := range ids {
		current := counts.current[id]
		previous := counts.previous[id]
		signals = append(signals, JournalSignal{
			ID: id, Count: current + previous,
			CurrentBootCount: current, PreviousBootCount: previous,
		})
	}
	return signals, scopes, status
}

type journalScanResult struct {
	LinesRead                     int
	EntriesRead                   int
	RecordsScanned                int
	MalformedRecords              int
	OversizedRecords              int
	MalformedLineNumbers          []int
	MalformedLineNumbersTruncated bool
	MessagesUnavailable           int
	Signals                       map[string]int
	ErrorCode                     string
}

// scanJournalJSON parses journalctl -o json output as newline-delimited JSON.
// A malformed or oversized record does not discard later valid records. Only
// sanitized counts and line numbers escape this function; raw journal messages
// are never retained in the result.
func scanJournalJSON(input io.Reader) journalScanResult {
	reader := bufio.NewReaderSize(input, 64*1024)
	result := journalScanResult{Signals: make(map[string]int)}
	lineNumber := 0

	for {
		line, oversized, exists, err := readBoundedJournalLine(reader, journalMaxJSONLineBytes)
		if exists {
			lineNumber++
			result.LinesRead++
			if oversized {
				result.EntriesRead++
				result.OversizedRecords++
				markMalformedJournalRecord(&result, lineNumber)
				result.ErrorCode = "journal-record-too-large"
			} else {
				processJournalJSONLine(line, lineNumber, &result)
			}
		}

		if err == io.EOF {
			break
		}
		if err != nil {
			// Do not expose underlying reader errors; retain the successful records
			// already processed and mark coverage incomplete.
			result.ErrorCode = "journal-read-error"
			if !exists {
				lineNumber++
				result.LinesRead++
				result.EntriesRead++
			}
			markMalformedJournalRecord(&result, lineNumber)
			break
		}
	}

	if result.MalformedRecords > 0 && result.ErrorCode == "" {
		result.ErrorCode = "malformed-json-records"
	}
	return result
}

// readBoundedJournalLine returns one line without retaining more than max
// bytes. Oversized lines are drained through their newline so parsing can resume
// with the next record. exists distinguishes an empty line from EOF.
func readBoundedJournalLine(reader *bufio.Reader, max int) ([]byte, bool, bool, error) {
	var line []byte
	overflow := false
	exists := false
	for {
		fragment, err := reader.ReadSlice('\n')
		if len(fragment) > 0 {
			exists = true
			if !overflow {
				if len(line)+len(fragment) > max {
					overflow = true
					line = nil
				} else {
					line = append(line, fragment...)
				}
			}
		}
		switch err {
		case nil:
			return line, overflow, true, nil
		case bufio.ErrBufferFull:
			continue
		case io.EOF:
			if !exists {
				return nil, false, false, io.EOF
			}
			return line, overflow, true, io.EOF
		default:
			return nil, false, exists, err
		}
	}
}

func processJournalJSONLine(line []byte, lineNumber int, result *journalScanResult) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return
	}
	result.EntriesRead++

	var fields map[string]json.RawMessage
	if !json.Valid(line) || json.Unmarshal(line, &fields) != nil || fields == nil {
		markMalformedJournalRecord(result, lineNumber)
		return
	}

	result.RecordsScanned++
	messageRaw, ok := fields["MESSAGE"]
	if !ok || len(messageRaw) == 0 {
		result.MessagesUnavailable++
		return
	}
	if len(bytes.TrimSpace(messageRaw)) == 0 || bytes.TrimSpace(messageRaw)[0] != '"' {
		result.MessagesUnavailable++
		return
	}
	var message string
	if err := json.Unmarshal(messageRaw, &message); err != nil {
		// The journal record is valid JSON, but MESSAGE is not a JSON string
		// (for example, a binary byte-array representation). It is unclassifiable,
		// not malformed JSON, and is intentionally ignored.
		result.MessagesUnavailable++
		return
	}
	classifyJournalMessage(message, result.Signals)
}

func markMalformedJournalRecord(result *journalScanResult, lineNumber int) {
	result.MalformedRecords++
	if len(result.MalformedLineNumbers) < journalMaxLineSamples {
		result.MalformedLineNumbers = append(result.MalformedLineNumbers, lineNumber)
	} else {
		result.MalformedLineNumbersTruncated = true
	}
}

func classifyJournalMessage(message string, counts map[string]int) {
	lower := strings.ToLower(message)
	switch {
	case strings.Contains(lower, "keyring was in an invalid or unrecognized format"):
		counts["INVALID_KEYRING_FORMAT"]++
	case strings.Contains(lower, "gkr-pam: no password is available for user"):
		counts["PAM_PASSWORD_UNAVAILABLE"]++
	case strings.Contains(lower, "gkr-pam: couldn't unlock the login keyring"):
		counts["PAM_UNLOCK_FAILED"]++
	}
}

func safeJournalErrorCode(err error) string {
	if err == nil {
		return ""
	}
	code := err.Error()
	switch code {
	case "permission-denied", "boot-not-available", "no-journal-data", "timeout", "journal-command-failed", "journal-probe-failed", "invalid-json-output", "malformed-json-records", "journal-record-too-large", "journal-output-too-large", "journal-probe-output-too-large", "journal-read-error":
		return code
	default:
		return "journal-command-failed"
	}
}

func journalFindings(signals []JournalSignal, files []FileReport) []Finding {
	counts := make(map[string]JournalSignal, len(signals))
	for _, signal := range signals {
		counts[signal.ID] = signal
	}
	var findings []Finding
	invalid := counts["INVALID_KEYRING_FORMAT"]
	if invalid.Count > 0 {
		findings = append(findings, Finding{
			ID: "JOURNAL_INVALID_KEYRING_FORMAT", Severity: "high", Confidence: "high", Status: "confirmed-log-signal",
			Title:       "GNOME Keyring logged an invalid keyring format",
			Details:     "The inspected current and/or previous boot journal contains GNOME Keyring's invalid-or-unrecognized-format message. This confirms a parser failure was logged, but does not identify the root cause or prove the affected file is still present.",
			Evidence:    []string{journalCountEvidence(invalid)},
			Remediation: "Identify the exact file named by the original journal locally, back it up, and inspect it with a reviewed parser/recovery tool. Stufy intentionally omits usernames and raw log lines.",
		})
	}
	password := counts["PAM_PASSWORD_UNAVAILABLE"]
	unlock := counts["PAM_UNLOCK_FAILED"]
	if password.Count > 0 || unlock.Count > 0 {
		evidence := []string{}
		if password.Count > 0 {
			evidence = append(evidence, journalCountEvidence(password))
		}
		if unlock.Count > 0 {
			evidence = append(evidence, journalCountEvidence(unlock))
		}
		activeBinary := false
		for _, file := range files {
			if file.IsActive && file.Format == formatBinary {
				activeBinary = true
			}
		}
		details := "PAM did not have a password available to unlock the login keyring. This commonly occurs with automatic login, but does not by itself prove the keyring file is corrupt."
		if activeBinary {
			details += " The selected keyring has a recognized encrypted-binary header; Stufy cannot verify its password or decrypt it."
		}
		findings = append(findings, Finding{
			ID: "PAM_AUTOMATIC_UNLOCK_UNAVAILABLE", Severity: "medium", Confidence: "high", Status: "confirmed-log-signal",
			Title:       "Automatic login-keyring unlock was unavailable",
			Details:     details,
			Evidence:    evidence,
			Remediation: "Choose an intentional login/keyring unlock design. Do not remove the keyring password or switch to plaintext without understanding the at-rest security trade-off.",
		})
	}
	return findings
}

func journalCountEvidence(signal JournalSignal) string {
	return fmt.Sprintf("%s: %d event(s) [current boot=%d, previous boot=%d]", signal.ID, signal.Count, signal.CurrentBootCount, signal.PreviousBootCount)
}

func withEnv(environment []string, key, value string) []string {
	prefix := key + "="
	result := make([]string, 0, len(environment)+1)
	for _, entry := range environment {
		if !strings.HasPrefix(entry, prefix) {
			result = append(result, entry)
		}
	}
	return append(result, prefix+value)
}
