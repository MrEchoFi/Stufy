package diagnose

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const toolVersion = "0.2.3"

const (
	formatBinary  = "gnome-keyring-binary"
	formatText    = "gnome-keyring-text-candidate"
	formatUnknown = "unknown"
)

type textInspection struct {
	isKeyring          bool
	malformedLines     []int
	bareAfterSecret    []int
	lastSection        string
	lastProperty       string
	containsKeyringTag bool
}

// Run performs read-only inspection. It never prints or exports secret values.
func Run(home string) (Report, error) {
	return runWithJournal(home, newSystemJournalReader())
}

func runWithJournal(home string, journalReader JournalReader) (Report, error) {
	if home == "" {
		var err error
		home, err = os.UserHomeDir()
		if err != nil {
			return Report{}, fmt.Errorf("resolve home directory: %w", err)
		}
	}
	absHome, err := filepath.Abs(home)
	if err != nil {
		return Report{}, fmt.Errorf("resolve supplied home directory: %w", err)
	}

	keyDir := filepath.Join(absHome, ".local", "share", "keyrings")
	report := Report{
		GeneratedAt:     time.Now().UTC(),
		ToolVersion:     toolVersion,
		Platform:        runtime.GOOS + "/" + runtime.GOARCH,
		Distribution:    readDistribution(),
		KeyringLocation: "~/.local/share/keyrings",
		Files:           []FileReport{},
		JournalSignals:  []JournalSignal{},
		JournalScopes:   []JournalScopeReport{},
		Findings:        []Finding{},
	}

	keyDirInfo, keyDirErr := os.Lstat(keyDir)
	keyDirUsable := keyDirErr == nil && keyDirInfo.IsDir() && keyDirInfo.Mode()&os.ModeSymlink == 0
	if keyDirErr == nil && keyDirInfo.Mode()&os.ModeSymlink != 0 {
		report.Findings = append(report.Findings, Finding{
			ID: "KEYRING_DIRECTORY_SYMLINK", Severity: "medium", Confidence: "high", Status: "confirmed",
			Title:       "GNOME Keyring directory is a symbolic link",
			Details:     "Stufy did not traverse the expected keyring directory because it is a symbolic link.",
			Evidence:    []string{"The keyring directory entry is a symbolic link."},
			Remediation: "Verify the directory target and ownership manually before trusting the keyring location.",
		})
	} else if keyDirErr != nil && !os.IsNotExist(keyDirErr) {
		report.Findings = append(report.Findings, Finding{
			ID: "KEYRING_DIRECTORY_STAT_ERROR", Severity: "medium", Confidence: "high", Status: "confirmed",
			Title:       "Could not inspect the GNOME Keyring directory",
			Details:     "Filesystem metadata for the expected keyring directory could not be read.",
			Evidence:    []string{"Directory metadata lookup failed."},
			Remediation: "Check the directory ownership and permissions before retrying diagnosis.",
		})
	} else if keyDirErr == nil && !keyDirInfo.IsDir() {
		report.Findings = append(report.Findings, Finding{
			ID: "KEYRING_PATH_NOT_DIRECTORY", Severity: "medium", Confidence: "high", Status: "confirmed",
			Title:       "Expected GNOME Keyring path is not a directory",
			Details:     "The expected keyring path exists but is not a directory; Stufy did not traverse it.",
			Evidence:    []string{"The expected path is not a directory."},
			Remediation: "Inspect the path manually and preserve any existing data before changing it.",
		})
	} else if os.IsNotExist(keyDirErr) {
		report.Findings = append(report.Findings, Finding{
			ID: "KEYRING_DIRECTORY_MISSING", Severity: "medium", Confidence: "high", Status: "confirmed",
			Title:       "GNOME Keyring directory does not exist",
			Details:     "The expected per-user keyring directory is absent.",
			Evidence:    []string{"Expected location: ~/.local/share/keyrings"},
			Remediation: "Do not create a replacement keyring blindly. First confirm whether this account is expected to use GNOME Keyring and whether its data directory was moved.",
		})
	}

	if keyDirUsable {
		aliasPath := filepath.Join(keyDir, "default")
		aliasData, aliasErr := readSmallRegularFileNoFollow(aliasPath, 4096)
		if aliasErr == nil {
			alias := strings.TrimSpace(string(aliasData))
			if safeAlias(alias) {
				report.DefaultAlias = alias
				report.ActiveKeyring = alias + ".keyring"
			} else {
				report.Findings = append(report.Findings, Finding{
					ID: "DEFAULT_ALIAS_UNSAFE", Severity: "high", Confidence: "high", Status: "confirmed",
					Title:       "Default keyring alias is not a simple keyring name",
					Details:     "The default alias contains path separators, traversal components, or unexpected whitespace. Stufy did not follow it.",
					Evidence:    []string{"The alias file exists but does not contain a safe basename."},
					Remediation: "Inspect the alias manually. Do not replace it until the intended keyring is identified and backed up.",
				})
			}
		} else if errors.Is(aliasErr, syscall.ELOOP) {
			report.Findings = append(report.Findings, Finding{
				ID: "DEFAULT_ALIAS_SYMLINK", Severity: "medium", Confidence: "high", Status: "confirmed",
				Title:       "Default keyring alias is a symbolic link",
				Details:     "Stufy did not follow the default alias because it is a symbolic link.",
				Evidence:    []string{"The default alias could not be opened without following a link."},
				Remediation: "Verify the alias target and ownership manually before trusting it.",
			})
		} else if !os.IsNotExist(aliasErr) {
			report.Findings = append(report.Findings, Finding{
				ID: "DEFAULT_ALIAS_READ_ERROR", Severity: "medium", Confidence: "high", Status: "confirmed",
				Title:       "Could not read the default keyring alias",
				Details:     "The alias file could not be read as a small regular file. This report does not assume which keyring is active.",
				Evidence:    []string{"The default alias file returned a filesystem read or type error."},
				Remediation: "Check ownership, permissions, and file type of the keyring directory and alias file.",
			})
		}

		entries, readErr := os.ReadDir(keyDir)
		if readErr != nil {
			return Report{}, fmt.Errorf("read keyring directory: %w", readErr)
		}
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasSuffix(strings.ToLower(name), ".keyring") {
				continue
			}
			fr, findings := inspectFile(filepath.Join(keyDir, name), name, name == report.ActiveKeyring)
			report.Files = append(report.Files, fr)
			report.Findings = append(report.Findings, findings...)
		}
		sort.Slice(report.Files, func(i, j int) bool { return report.Files[i].Name < report.Files[j].Name })

		if report.ActiveKeyring != "" {
			found := false
			for _, file := range report.Files {
				if file.Name == report.ActiveKeyring {
					found = true
					break
				}
			}
			if !found {
				report.Findings = append(report.Findings, Finding{
					ID: "ACTIVE_KEYRING_MISSING", Severity: "high", Confidence: "high", Status: "confirmed",
					Title:       "Default alias points to a missing keyring file",
					Details:     "The selected default alias has no matching .keyring file. This can prevent clients from opening the expected collection.",
					Evidence:    []string{"Alias target: " + report.ActiveKeyring},
					Remediation: "Locate and back up the intended keyring before changing the alias. Do not create an empty replacement over existing data.",
				})
			}
		}
		report.Findings = append(report.Findings, caseCollisionFindings(report.Files)...)
	}

	report.JournalSignals, report.JournalScopes, report.JournalStatus = readJournalSignals(journalReader)
	report.Findings = append(report.Findings, journalFindings(report.JournalSignals, report.Files)...)
	report.Summary = summarize(report.Findings, len(report.Files))
	return report, nil
}

func inspectFile(path, name string, active bool) (FileReport, []Finding) {
	fr := FileReport{Name: name, Format: formatUnknown, IsActive: active}
	info, err := os.Lstat(path)
	if err != nil {
		fr.Syntax = "stat-error"
		return fr, []Finding{{
			ID: "KEYRING_STAT_ERROR", Severity: "medium", Confidence: "high", Status: "confirmed",
			Title:       "Could not inspect a keyring file",
			Details:     "Filesystem metadata for " + name + " could not be read.",
			Evidence:    []string{"Lstat failed."},
			Remediation: "Check the keyring directory and file permissions.",
		}}
	}
	fr.SizeBytes = info.Size()
	fr.Permissions = fmt.Sprintf("%04o", info.Mode().Perm())
	if info.Mode()&os.ModeSymlink != 0 {
		fr.IsSymlink = true
		fr.Syntax = "not-followed"
		return fr, []Finding{{
			ID: "KEYRING_SYMLINK_NOT_FOLLOWED", Severity: "medium", Confidence: "high", Status: "confirmed",
			Title:       "Keyring file is a symbolic link",
			Details:     "Stufy did not follow " + name + ". A symlink can redirect inspection outside the expected keyring directory.",
			Evidence:    []string{"The directory entry is a symbolic link."},
			Remediation: "Verify the link target and ownership manually before trusting the target file.",
		}}
	}
	if !info.Mode().IsRegular() {
		fr.Syntax = "not-regular-file"
		return fr, []Finding{{
			ID: "KEYRING_NOT_REGULAR_FILE", Severity: "medium", Confidence: "high", Status: "confirmed",
			Title:       "Keyring entry is not a regular file",
			Details:     "Stufy only inspects regular files and did not follow or read this entry.",
			Evidence:    []string{"The keyring entry is not a regular file."},
			Remediation: "Inspect the filesystem entry manually.",
		}}
	}

	var findings []Finding
	if info.Size() > 16*1024*1024 {
		fr.Syntax = "too-large-not-read"
		return fr, []Finding{{
			ID: "KEYRING_FILE_TOO_LARGE", Severity: "medium", Confidence: "high", Status: "confirmed",
			Title:       "Keyring file exceeds the inspection size limit",
			Details:     "Stufy skipped file contents because the file is larger than 16 MiB.",
			Evidence:    []string{"File metadata was inspected; file content was not read."},
			Remediation: "Inspect the file size and format with a trusted local tool before taking action.",
		}}
	}
	if info.Mode().Perm()&0o077 != 0 {
		findings = append(findings, Finding{
			ID: "KEYRING_PERMISSIONS_BROAD", Severity: "high", Confidence: "high", Status: "confirmed",
			Title:       "Keyring file permissions allow group or other access",
			Details:     name + " has permission bits beyond owner-only access.",
			Evidence:    []string{"Observed mode: " + fr.Permissions, "Expected private mode is typically 0600."},
			Remediation: "Review ownership and access requirements, then restrict permissions to the owner if appropriate. Do not change permissions on a shared or deliberately managed file without checking its owner.",
		})
	}
	file, err := openRegularFileNoFollow(path)
	if err != nil {
		fr.Syntax = "read-error"
		findings = append(findings, Finding{
			ID: "KEYRING_READ_ERROR", Severity: "medium", Confidence: "high", Status: "confirmed",
			Title:       "Could not read keyring file",
			Details:     "Stufy could not safely open " + name + " as a regular file without following symbolic links. No content was exported.",
			Evidence:    []string{"A no-follow regular-file open failed."},
			Remediation: "Check file ownership and permissions. Avoid replacing the file until its contents have been backed up.",
		})
		return fr, findings
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() {
		fr.Syntax = "read-error"
		findings = append(findings, Finding{
			ID: "KEYRING_READ_ERROR", Severity: "medium", Confidence: "high", Status: "confirmed",
			Title:       "Could not verify keyring file type",
			Details:     "Stufy could not verify the opened file descriptor as a regular file.",
			Evidence:    []string{"Opened descriptor metadata was unavailable or non-regular."},
			Remediation: "Inspect the keyring filesystem entry manually.",
		})
		return fr, findings
	}
	fr.SizeBytes = openedInfo.Size()
	fr.Permissions = fmt.Sprintf("%04o", openedInfo.Mode().Perm())
	if openedInfo.Size() > 16*1024*1024 {
		fr.Syntax = "too-large-not-read"
		return fr, append(findings, Finding{
			ID: "KEYRING_FILE_TOO_LARGE", Severity: "medium", Confidence: "high", Status: "confirmed",
			Title:       "Keyring file exceeds the inspection size limit",
			Details:     "Stufy skipped file contents because the opened file is larger than 16 MiB.",
			Evidence:    []string{"File metadata was inspected; file content was not read."},
			Remediation: "Inspect the file size and format with a trusted local tool before taking action.",
		})
	}
	data, err := io.ReadAll(io.LimitReader(file, 16*1024*1024+1))
	if err != nil || len(data) > 16*1024*1024 {
		fr.Syntax = "read-error"
		findings = append(findings, Finding{
			ID: "KEYRING_READ_ERROR", Severity: "medium", Confidence: "high", Status: "confirmed",
			Title:       "Could not safely read keyring file",
			Details:     "The keyring file could not be read within the configured size limit.",
			Evidence:    []string{"Bounded file read failed or exceeded 16 MiB."},
			Remediation: "Inspect the keyring file with a trusted local tool before taking action.",
		})
		return fr, findings
	}

	switch {
	case bytes.HasPrefix(data, []byte("GnomeKeyring\n\r\x00")):
		fr.Format = formatBinary
		fr.Syntax = "binary-header-recognized"
	case utf8.Valid(data) && firstKeyringHeader(data):
		fr.Format = formatText
		inspection := inspectText(data)
		fr.BareLines = append([]int(nil), inspection.malformedLines...)
		if len(inspection.malformedLines) > 0 {
			fr.Syntax = "malformed-keyfile-syntax"
			lineText := make([]string, 0, len(inspection.malformedLines))
			for _, n := range inspection.malformedLines {
				lineText = append(lineText, fmt.Sprint(n))
			}
			details := "The plaintext keyring candidate contains non-empty, non-comment lines without a key=value assignment. These lines are invalid in a GLib key file."
			id := "KEYRING_TEXT_SYNTAX_INVALID"
			title := "Plaintext keyring contains malformed key-file syntax"
			if len(inspection.bareAfterSecret) > 0 {
				id = "POSSIBLE_MULTILINE_SECRET_CORRUPTION"
				title = "Malformed lines occur immediately after a secret property"
				details += " Their position is consistent with an unescaped multiline secret, but this alone does not prove which application wrote the data or whether every secret can be recovered."
			}
			findings = append(findings, Finding{
				ID: id, Severity: "high", Confidence: "high", Status: "confirmed-syntax-defect",
				Title:       title,
				Details:     details,
				Evidence:    []string{"File: " + name, "Malformed line numbers: " + strings.Join(lineText, ", "), "File contents and secret values were not included in this report."},
				Remediation: "Make a private backup first. Use a reviewed GNOME Keyring/Omarchy recovery procedure; do not let an automated tool guess where secret payloads end.",
			})
		} else {
			fr.Syntax = "no-bare-lines-detected"
		}
	default:
		fr.Format = formatUnknown
		fr.Syntax = "unrecognized"
	}
	if fr.Format == formatUnknown {
		findings = append(findings, Finding{
			ID: "KEYRING_FORMAT_UNRECOGNIZED", Severity: "low", Confidence: "low", Status: "inconclusive",
			Title:       "Keyring file format was not recognized",
			Details:     name + " does not match the binary header or plaintext [keyring] signature recognized by this version of Stufy.",
			Evidence:    []string{"The tool did not attempt to parse or modify the file."},
			Remediation: "Treat this as inconclusive. Verify the file format using GNOME Keyring tooling before taking action.",
		})
	}
	return fr, findings
}

// openRegularFileNoFollow uses Linux O_NOFOLLOW so a symlink swap between
// Lstat and open cannot redirect the content read to another file.
func openRegularFileNoFollow(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, fmt.Errorf("not a regular file")
	}
	return file, nil
}

func readSmallRegularFileNoFollow(path string, limit int64) ([]byte, error) {
	file, err := openRegularFileNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("file exceeds size limit")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file exceeds size limit")
	}
	return data, nil
}

// InspectPlaintextKeyring analyzes a plaintext candidate without returning any
// property values. It is shared by diagnosis and the synthetic PoC so both paths
// exercise the same detection logic.
func InspectPlaintextKeyring(data []byte) TextAnalysis {
	if !utf8.Valid(data) || !firstKeyringHeader(data) {
		return TextAnalysis{}
	}
	inspection := inspectText(data)
	return TextAnalysis{
		IsKeyring:            true,
		MalformedLines:       append([]int(nil), inspection.malformedLines...),
		BareLinesAfterSecret: append([]int(nil), inspection.bareAfterSecret...),
	}
}

func inspectText(data []byte) textInspection {
	result := textInspection{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), 2*1024*1024)
	section := ""
	lastProperty := ""
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSuffix(scanner.Text(), "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") && len(trimmed) >= 3 {
			section = trimmed
			lastProperty = ""
			continue
		}
		if idx := strings.IndexByte(line, '='); idx >= 0 {
			lastProperty = strings.TrimSpace(line[:idx])
			continue
		}
		result.malformedLines = append(result.malformedLines, lineNo)
		if strings.HasPrefix(section, "[") && section != "[keyring]" && lastProperty == "secret" {
			result.bareAfterSecret = append(result.bareAfterSecret, lineNo)
		}
	}
	return result
}

func firstKeyringHeader(data []byte) bool {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimSuffix(scanner.Text(), "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		return line == "[keyring]"
	}
	return false
}

func caseCollisionFindings(files []FileReport) []Finding {
	var findings []Finding
	for i := 0; i < len(files); i++ {
		for j := i + 1; j < len(files); j++ {
			if files[i].Name != files[j].Name && strings.EqualFold(files[i].Name, files[j].Name) {
				findings = append(findings, Finding{
					ID: "KEYRING_CASE_COLLISION", Severity: "medium", Confidence: "high", Status: "confirmed",
					Title:       "Keyring filenames differ only by letter case",
					Details:     "Two distinct keyring filenames differ only by letter case. Linux treats them as separate files, so they may contain different collections.",
					Evidence:    []string{"File names: " + files[i].Name + " and " + files[j].Name},
					Remediation: "Compare which file the default alias selects. Back up both files before renaming or removing either one.",
				})
			}
		}
	}
	return findings
}

func safeAlias(alias string) bool {
	if alias == "" || strings.TrimSpace(alias) != alias || alias == "." || alias == ".." {
		return false
	}
	return filepath.Base(alias) == alias && !strings.ContainsAny(alias, "/\\\x00")
}

func readDistribution() string {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return ""
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"'`)
		}
	}
	return ""
}

func summarize(findings []Finding, files int) Summary {
	s := Summary{FilesInspected: files, Overall: "no-issues-detected"}
	for _, f := range findings {
		switch f.Severity {
		case "high", "critical":
			s.Errors++
		case "medium":
			s.Warnings++
		default:
			s.Informational++
		}
	}
	if s.Errors > 0 {
		s.Overall = "issues-detected"
	} else if s.Warnings > 0 {
		s.Overall = "review-recommended"
	}
	return s
}

func PrintText(w io.Writer, report Report) {
	fmt.Fprintln(w, "STUFY — Linux Keyring Integrity Report")
	fmt.Fprintln(w, strings.Repeat("─", 54))
	fmt.Fprintf(w, "Generated: %s\n", report.GeneratedAt.Format(time.RFC3339))
	fmt.Fprintf(w, "Platform:  %s", report.Platform)
	if report.Distribution != "" {
		fmt.Fprintf(w, " (%s)", report.Distribution)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Location:  %s\n", report.KeyringLocation)
	fmt.Fprintf(w, "Alias:     %s\n", valueOr(report.DefaultAlias, "not detected"))
	fmt.Fprintf(w, "Active:    %s\n\n", valueOr(report.ActiveKeyring, "not resolved"))

	fmt.Fprintln(w, "KEYRING FILES")
	if len(report.Files) == 0 {
		fmt.Fprintln(w, "  No .keyring files were inspected.")
	}
	for _, f := range report.Files {
		active := " "
		if f.IsActive {
			active = "*"
		}
		fmt.Fprintf(w, " %s %-32s %-28s %7d B mode %s\n", active, f.Name, f.Format, f.SizeBytes, f.Permissions)
		if len(f.BareLines) > 0 {
			fmt.Fprintf(w, "   malformed lines: %v\n", f.BareLines)
		}
	}

	fmt.Fprintln(w, "\nFINDINGS")
	if len(report.Findings) == 0 {
		fmt.Fprintln(w, "  No known issue signatures were detected. This is not a guarantee of keyring health.")
	}
	for i, f := range report.Findings {
		fmt.Fprintf(w, "  %d. [%s] %s (%s; %s)\n", i+1, strings.ToUpper(f.Severity), f.Title, f.Confidence, f.Status)
		fmt.Fprintf(w, "     %s\n", f.Details)
		for _, evidence := range f.Evidence {
			fmt.Fprintf(w, "     Evidence: %s\n", evidence)
		}
		fmt.Fprintf(w, "     Next step: %s\n", f.Remediation)
	}

	fmt.Fprintln(w, "\nSANITIZED JOURNAL SIGNALS")
	fmt.Fprintf(w, "  Journal status: %s\n", report.JournalStatus)
	for _, scope := range report.JournalScopes {
		limitNote := ""
		if scope.LimitReached {
			limitNote = " (entry limit reached; result may be incomplete)"
		}
		fmt.Fprintf(w, "  %s boot: %s | parser=%s | lines=%d entries=%d valid=%d malformed=%d oversized=%d messages-unavailable=%d%s\n",
			scope.Boot, scope.Status, valueOr(scope.ParseMode, "n/a"), scope.LinesRead,
			scope.EntriesRead, scope.RecordsScanned, scope.MalformedRecords, scope.OversizedRecords, scope.MessagesUnavailable, limitNote)
		if scope.ErrorCode != "" {
			fmt.Fprintf(w, "    parser note: %s\n", scope.ErrorCode)
		}
		if len(scope.MalformedLineNumbers) > 0 {
			fmt.Fprintf(w, "    malformed line samples: %v", scope.MalformedLineNumbers)
			if scope.MalformedLineNumbersTruncated {
				fmt.Fprint(w, " (additional line numbers omitted)")
			}
			fmt.Fprintln(w)
		}
	}
	if len(report.JournalSignals) == 0 {
		switch report.JournalStatus {
		case "inspected":
			fmt.Fprintln(w, "  No supported GNOME Keyring/PAM signature was found in the inspected current/previous boot records.")
		case "partial":
			fmt.Fprintln(w, "  Journal coverage is incomplete. Review malformed-record counts and unavailable scopes; absence of a signal is not conclusive.")
		case "parse-error":
			fmt.Fprintln(w, "  Journal output could not be parsed into usable records; absence of signals is not conclusive.")
		default:
			fmt.Fprintln(w, "  Journal signatures could not be evaluated; absence of results is not evidence of a clean journal.")
		}
	} else if report.JournalStatus == "partial" {
		fmt.Fprintln(w, "  Matching signatures were found, but journal coverage is partial.")
	}
	for _, s := range report.JournalSignals {
		fmt.Fprintf(w, "  %s: %d event(s) [current=%d previous=%d]\n", s.ID, s.Count, s.CurrentBootCount, s.PreviousBootCount)
	}
	fmt.Fprintf(w, "\nSUMMARY: %s | files=%d errors=%d warnings=%d info=%d\n", strings.ToUpper(report.Summary.Overall), report.Summary.FilesInspected, report.Summary.Errors, report.Summary.Warnings, report.Summary.Informational)
	fmt.Fprintln(w, "NOTE: Stufy reports observed evidence, not guaranteed root cause. It never displays secret values.")
}

func valueOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
