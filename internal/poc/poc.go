package poc

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/MrEchoFi/stufy/internal/diagnose"
)

type Result struct {
	Mode              string   `json:"mode"`
	Detected          bool     `json:"detected"`
	Repaired          bool     `json:"repaired"`
	Verified          bool     `json:"verified"`
	SourceSHA256      string   `json:"source_sha256"`
	RepairedSHA256    string   `json:"repaired_sha256"`
	ExpectedSecret    string   `json:"expected_secret_description"`
	Checks            []string `json:"checks"`
	SimulatedFindings []string `json:"simulated_findings"`
	WorkingDirectory  string   `json:"working_directory,omitempty"`
	Safety            []string `json:"safety"`
}

const fixtureName = "Default_keyring.keyring"
const fixtureMarker = "# STUFY-SYNTHETIC-FIXTURE-v1"
const expectedSecret = "synthetic-secret-line-1\nsynthetic-secret-line-2"

// Run creates a synthetic malformed plaintext keyring, detects the deliberately
// injected bare continuation, repairs a copy, and validates exact secret recovery.
// It never reads or writes the user's real keyring directory.
func Run(keep bool, artifactRoot string) (Result, error) {
	result := Result{
		Mode:              "isolated-synthetic-poc",
		ExpectedSecret:    "Two synthetic lines; the literal value is intentionally not emitted.",
		Checks:            []string{},
		SimulatedFindings: []string{},
		Safety:            []string{"No real keyring directory was read.", "No user credentials or tokens were used.", "The original synthetic fixture was preserved; repair was written to a separate output file.", "The encrypted-keyring placeholder and default alias were not modified."},
	}

	var workDir string
	var err error
	if keep {
		if err := os.MkdirAll(artifactRoot, 0o700); err != nil {
			return result, fmt.Errorf("create artifact directory: %w", err)
		}
		workDir = filepath.Join(artifactRoot, "stufy-poc-"+time.Now().UTC().Format("20060102T150405Z"))
		if err := os.Mkdir(workDir, 0o700); err != nil {
			return result, fmt.Errorf("create PoC directory: %w", err)
		}
	} else {
		workDir, err = os.MkdirTemp("", "stufy-poc-*")
		if err != nil {
			return result, fmt.Errorf("create temporary PoC directory: %w", err)
		}
		defer os.RemoveAll(workDir)
	}
	if keep {
		result.WorkingDirectory = workDir
	}

	inputDir := filepath.Join(workDir, "input")
	outputDir := filepath.Join(workDir, "repaired")
	if err := os.Mkdir(inputDir, 0o700); err != nil {
		return result, err
	}
	if err := os.Mkdir(outputDir, 0o700); err != nil {
		return result, err
	}

	// Recreate the shape of the user's reported installation without copying
	// any real data: the default alias selects an encrypted keyring while a
	// differently-cased plaintext sibling contains malformed key-file syntax.
	if err := os.WriteFile(filepath.Join(inputDir, "default"), []byte("Default_Keyring\n"), 0o600); err != nil {
		return result, fmt.Errorf("write synthetic default alias: %w", err)
	}
	binaryPlaceholder := append([]byte("GnomeKeyring\n\r\x00"), []byte("STUFY-SYNTHETIC-ENCRYPTED-PLACEHOLDER")...)
	binaryPath := filepath.Join(inputDir, "Default_Keyring.keyring")
	if err := os.WriteFile(binaryPath, binaryPlaceholder, 0o600); err != nil {
		return result, fmt.Errorf("write synthetic encrypted keyring placeholder: %w", err)
	}
	aliasCheck, err := os.ReadFile(filepath.Join(inputDir, "default"))
	if err != nil || strings.TrimSpace(string(aliasCheck)) != "Default_Keyring" {
		return result, fmt.Errorf("synthetic default alias validation failed")
	}
	binaryCheck, err := os.ReadFile(binaryPath)
	if err != nil || !strings.HasPrefix(string(binaryCheck), "GnomeKeyring\n\r\x00") {
		return result, fmt.Errorf("synthetic encrypted-keyring header validation failed")
	}
	result.Checks = append(result.Checks, "Verified the synthetic default alias selects the uppercase-K binary placeholder.")
	result.SimulatedFindings = append(result.SimulatedFindings,
		"Default alias selects a separate encrypted keyring placeholder (no decryption attempted).",
		"A differently-cased plaintext keyring sibling contains a raw continuation after secret=.",
		"The PoC models a PAM no-login-password signal separately; it does not claim the malformed sibling caused the PAM unlock failure.",
	)

	sourcePath := filepath.Join(inputDir, fixtureName)
	repairedPath := filepath.Join(outputDir, fixtureName)
	fixture := strings.Join([]string{
		fixtureMarker,
		"[keyring]",
		"display-name=Stufy synthetic fixture",
		"ctime=1700000000",
		"mtime=1700000000",
		"",
		"[1]",
		"item-type=0",
		"display-name=Synthetic test item",
		"secret=synthetic-secret-line-1",
		"synthetic-secret-line-2",
		"ctime=1700000000",
		"mtime=1700000000",
		"",
	}, "\n")
	if err := os.WriteFile(sourcePath, []byte(fixture), 0o600); err != nil {
		return result, fmt.Errorf("write synthetic fixture: %w", err)
	}
	sourceData, err := os.ReadFile(sourcePath)
	if err != nil {
		return result, err
	}
	sourceSum := sha256.Sum256(sourceData)
	result.SourceSHA256 = hex.EncodeToString(sourceSum[:])
	aliasBefore, _ := os.ReadFile(filepath.Join(inputDir, "default"))
	binaryBefore, _ := os.ReadFile(binaryPath)

	analysis := diagnose.InspectPlaintextKeyring(sourceData)
	if !analysis.IsKeyring || len(analysis.BareLinesAfterSecret) != 1 {
		return result, fmt.Errorf("shared read-only detector did not identify the expected synthetic keyring defect")
	}
	secret, _, detected, err := inspectSyntheticFixture(sourceData)
	if err != nil {
		return result, fmt.Errorf("synthetic repair precondition: %w", err)
	}
	if !detected {
		return result, fmt.Errorf("synthetic fixture did not match the repair fixture precondition")
	}
	result.Detected = true
	result.Checks = append(result.Checks, fmt.Sprintf("Shared diagnostic engine detected malformed secret continuation at fixture line %d.", analysis.BareLinesAfterSecret[0]))
	result.Checks = append(result.Checks, "Confirmed the default alias and differently-cased sibling are distinct Linux filenames.")

	repaired, err := repairSyntheticFixture(sourceData)
	if err != nil {
		return result, fmt.Errorf("synthetic repair: %w", err)
	}
	if err := os.WriteFile(repairedPath, repaired, 0o600); err != nil {
		return result, fmt.Errorf("write repaired fixture: %w", err)
	}
	result.Repaired = true
	result.Checks = append(result.Checks, "Wrote repaired output to a separate 0600 file; source fixture was not overwritten.")
	sourceAfter, err := os.ReadFile(sourcePath)
	if err != nil || string(sourceAfter) != string(sourceData) {
		return result, fmt.Errorf("source fixture changed during copy-only repair")
	}
	aliasAfter, err := os.ReadFile(filepath.Join(inputDir, "default"))
	if err != nil || string(aliasAfter) != string(aliasBefore) {
		return result, fmt.Errorf("source default alias changed during fixture repair")
	}
	binaryAfter, err := os.ReadFile(binaryPath)
	if err != nil || string(binaryAfter) != string(binaryBefore) {
		return result, fmt.Errorf("synthetic encrypted-keyring placeholder changed during fixture repair")
	}
	result.Checks = append(result.Checks, "Verified the alias and encrypted-keyring placeholder remained byte-for-byte unchanged.")

	postAnalysis := diagnose.InspectPlaintextKeyring(repaired)
	if !postAnalysis.IsKeyring || len(postAnalysis.MalformedLines) != 0 {
		return result, fmt.Errorf("post-repair validation still detected malformed plaintext keyring syntax")
	}
	decoded, ok := decodeFixtureSecret(repaired)
	if !ok || decoded != secret || secret != expectedSecret {
		return result, fmt.Errorf("post-repair secret fidelity check failed")
	}
	result.Checks = append(result.Checks, "Verified the shared diagnostic engine reports no remaining malformed key-file lines.")
	result.Checks = append(result.Checks, "Verified the synthetic secret round-trips byte-for-byte with Stufy's fixture decoder after writing GLib-style escapes.")

	repairedData, err := os.ReadFile(repairedPath)
	if err != nil {
		return result, err
	}
	repairedSum := sha256.Sum256(repairedData)
	result.RepairedSHA256 = hex.EncodeToString(repairedSum[:])
	result.Verified = true
	return result, nil
}

func inspectSyntheticFixture(data []byte) (string, int, bool, error) {
	if !strings.HasPrefix(string(data), fixtureMarker+"\n[keyring]\n") {
		return "", 0, false, fmt.Errorf("fixture marker or expected header missing")
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	section := ""
	secretIndex := -1
	var bareIndex int
	var secretValue string
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = trimmed
			continue
		}
		if strings.Contains(line, "=") {
			if section == "[1]" && strings.HasPrefix(line, "secret=") {
				secretIndex = i
				secretValue = strings.TrimPrefix(line, "secret=")
			}
			continue
		}
		if section == "[1]" && secretIndex >= 0 {
			if bareIndex != 0 {
				return "", 0, false, fmt.Errorf("fixture contains more than one unescaped continuation")
			}
			bareIndex = i + 1 // 1-based line number
			return secretValue + "\n" + line, bareIndex, true, nil
		}
	}
	return "", 0, false, nil
}

func repairSyntheticFixture(data []byte) ([]byte, error) {
	secret, _, detected, err := inspectSyntheticFixture(data)
	if err != nil {
		return nil, err
	}
	if !detected || secret != expectedSecret {
		return nil, fmt.Errorf("refusing repair: fixture does not match the known synthetic test case")
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	section := ""
	secretIndex := -1
	continuationIndex := -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = trimmed
			continue
		}
		if section == "[1]" && strings.HasPrefix(line, "secret=") {
			secretIndex = i
			continue
		}
		if section == "[1]" && secretIndex >= 0 && line == "synthetic-secret-line-2" {
			continuationIndex = i
			break
		}
	}
	if secretIndex < 0 || continuationIndex != secretIndex+1 {
		return nil, fmt.Errorf("refusing repair: synthetic continuation layout changed")
	}
	lines[secretIndex] = "secret=" + escapeGLibValue(secret)
	lines = append(lines[:continuationIndex], lines[continuationIndex+1:]...)
	return []byte(strings.Join(lines, "\n") + "\n"), nil
}

func escapeGLibValue(value string) string {
	leadingSpaces := len(value) - len(strings.TrimLeft(value, " "))
	prefix := strings.Repeat(`\s`, leadingSpaces)
	value = value[leadingSpaces:]
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, "\n", `\n`)
	value = strings.ReplaceAll(value, "\r", `\r`)
	value = strings.ReplaceAll(value, "\t", `\t`)
	return prefix + value
}

func decodeFixtureSecret(data []byte) (string, bool) {
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "secret=") {
			value := strings.TrimPrefix(line, "secret=")
			value = strings.ReplaceAll(value, `\n`, "\n")
			value = strings.ReplaceAll(value, `\r`, "\r")
			value = strings.ReplaceAll(value, `\t`, "\t")
			value = strings.ReplaceAll(value, `\\`, `\`)
			return value, true
		}
	}
	return "", false
}

func PrintText(w io.Writer, result Result) {
	fmt.Fprintln(w, "STUFY — ISOLATED SYNTHETIC PoC")
	fmt.Fprintln(w, strings.Repeat("─", 54))
	fmt.Fprintln(w, "This test uses generated data only; no real keyring is read or modified.")
	fmt.Fprintf(w, "\nDetection: %s\n", passFail(result.Detected))
	fmt.Fprintf(w, "Repair:    %s\n", passFail(result.Repaired))
	fmt.Fprintf(w, "Validation:%s\n", passFail(result.Verified))
	for _, check := range result.Checks {
		fmt.Fprintf(w, "  • %s\n", check)
	}
	fmt.Fprintln(w, "\nMODELED EVIDENCE")
	for _, finding := range result.SimulatedFindings {
		fmt.Fprintf(w, "  • %s\n", finding)
	}
	fmt.Fprintf(w, "\nSource SHA-256:   %s\n", result.SourceSHA256)
	fmt.Fprintf(w, "Repaired SHA-256: %s\n", result.RepairedSHA256)
	if result.WorkingDirectory != "" {
		fmt.Fprintf(w, "Artifacts: %s\n", result.WorkingDirectory)
	}
	fmt.Fprintln(w, "\nSafety boundaries:")
	for _, line := range result.Safety {
		fmt.Fprintf(w, "  • %s\n", line)
	}
	fmt.Fprintln(w, "\nPoC result proves this generated test case is detected and repaired; it does not prove your live keyring has the same corruption or that every damaged keyring is recoverable.")
}

func passFail(ok bool) string {
	if ok {
		return "PASS"
	}
	return "FAIL"
}
