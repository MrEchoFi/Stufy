package stufy

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/MrEchoFi/stufy/internal/branding"
	"github.com/MrEchoFi/stufy/internal/diagnose"
	"github.com/MrEchoFi/stufy/internal/migrationaudit"
	"github.com/MrEchoFi/stufy/internal/poc"
	"github.com/MrEchoFi/stufy/internal/tui"
)

const version = "0.2.3"

func Execute(args []string) int {
	if len(args) == 0 {
		if err := tui.Run(); err != nil {
			fmt.Fprintln(os.Stderr, "stufy:", err)
			return 1
		}
		return 0
	}

	switch args[0] {
	case "version", "--version", "-v":
		fmt.Printf("Stufy %s\n", version)
		return 0
	case "help", "--help", "-h":
		printUsage(os.Stdout)
		return 0
	case "diagnose":
		return runDiagnose(args[1:])
	case "poc":
		return runPoC(args[1:])
	case "audit":
		return runAudit(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
		printUsage(os.Stderr)
		return 2
	}
}

func runDiagnose(args []string) int {
	fs := flag.NewFlagSet("diagnose", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	home := fs.String("home", "", "home directory to inspect (default: current user's home)")
	jsonOut := fs.Bool("json", false, "write sanitized JSON instead of text")
	reportPath := fs.String("report", "", "write sanitized JSON report to this file")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	report, err := diagnose.Run(*home)
	if err != nil {
		fmt.Fprintln(os.Stderr, "diagnosis failed:", err)
		return 1
	}

	if *reportPath != "" {
		if err := writeJSON(*reportPath, report); err != nil {
			fmt.Fprintln(os.Stderr, "cannot write report:", err)
			return 1
		}
		fmt.Printf("Sanitized report written to %s\n", *reportPath)
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(os.Stderr, "cannot encode report:", err)
			return 1
		}
	} else {
		diagnose.PrintText(os.Stdout, report)
	}
	return 0
}

func runPoC(args []string) int {
	fs := flag.NewFlagSet("poc", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	keep := fs.Bool("keep", false, "keep the synthetic PoC files under ./artifacts")
	jsonOut := fs.Bool("json", false, "write PoC results as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	result, err := poc.Run(*keep, "artifacts")
	if err != nil {
		fmt.Fprintln(os.Stderr, "PoC failed:", err)
		return 1
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(result); err != nil {
			fmt.Fprintln(os.Stderr, "cannot encode PoC result:", err)
			return 1
		}
	} else {
		poc.PrintText(os.Stdout, result)
	}
	if !result.Verified {
		return 1
	}
	return 0
}

func runAudit(args []string) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	jsonOut := fs.Bool("json", false, "write the migration audit as JSON")
	reportPath := fs.String("report", "", "write the migration audit JSON to this file")
	integration := fs.Bool("integration", false, "run migration shell fixtures with fake systemctl and repair commands")
	liveSystemd := fs.Bool("systemd", false, "read current user-systemd unit states without changing them")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *integration && *liveSystemd {
		fmt.Fprintln(os.Stderr, "choose either --integration or --systemd, not both")
		return 2
	}
	if *liveSystemd {
		report := migrationaudit.RunLiveReadOnly()
		if *reportPath != "" {
			if err := writeJSON(*reportPath, report); err != nil {
				fmt.Fprintln(os.Stderr, "cannot write live systemd report:", err)
				return 1
			}
			fmt.Printf("Read-only systemd report written to %s\n", *reportPath)
		}
		if *jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(report); err != nil {
				fmt.Fprintln(os.Stderr, "cannot encode live systemd report:", err)
				return 1
			}
		} else {
			migrationaudit.PrintLiveText(report, os.Stdout)
		}
		return 0
	}

	var report migrationaudit.Report
	if *integration {
		var err error
		report, err = migrationaudit.RunShellIntegration()
		if err != nil {
			fmt.Fprintln(os.Stderr, "migration shell integration failed:", err)
			return 1
		}
	} else {
		report = migrationaudit.Run()
	}
	if *reportPath != "" {
		if err := writeJSON(*reportPath, report); err != nil {
			fmt.Fprintln(os.Stderr, "cannot write audit report:", err)
			return 1
		}
		fmt.Printf("Sanitized audit report written to %s\n", *reportPath)
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(os.Stderr, "cannot encode audit report:", err)
			return 1
		}
	} else {
		migrationaudit.PrintText(report, os.Stdout)
	}
	if report.Failed > 0 {
		return 1
	}
	return 0
}

func writeJSON(path string, value any) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("report path cannot be empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(abs)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	// Write a private temporary file and atomically rename it into place. This
	// avoids following an existing report-path symlink and prevents readers from
	// observing a partially-written JSON report.
	tmp, err := os.CreateTemp(dir, ".stufy-report-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err := enc.Encode(value); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, abs); err != nil {
		return err
	}
	if dirFile, err := os.Open(dir); err == nil {
		_ = dirFile.Sync()
		_ = dirFile.Close()
	}
	return nil
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `%s

    Stufy %s — Linux keyring integrity and migration-safety TUI

Usage:
  stufy                  Open the interactive TUI
  stufy diagnose         Run read-only local keyring diagnostics
  stufy diagnose --json  Print a sanitized JSON diagnosis
  stufy diagnose --home PATH  Inspect a supplied test home directory
  stufy poc              Run an isolated synthetic corruption-and-repair PoC
  stufy poc --keep       Keep synthetic PoC files under ./artifacts
  stufy audit            Compare PR-branch and proposed-patch migration models
  stufy audit --integration  Execute migration shell fixtures with fake systemd
  stufy audit --systemd      Inspect live user-systemd states (read-only)
  stufy audit --systemd --json  Print live unit observations as JSON
  stufy audit --json         Print the selected audit report as JSON
  stufy audit --report PATH  Write the selected JSON report atomically (mode 0600)
  stufy version          Print version
  stufy help             Show this help

Safety:
  diagnose is read-only and never emits secret values.
  poc repairs only a generated synthetic fixture, never a live keyring.
  audit without flags uses an in-memory migration model.
  audit --integration runs Bash fixtures with a fake systemctl command.
  audit --systemd runs read-only queries against the live user manager; it never changes unit state.
  REVIEW findings require maintainer judgment and real VM integration testing.
  Stufy does not claim zero false positives or infer unobserved root causes.

Author:
  %s

`, branding.Logo, version, branding.Author)
}
