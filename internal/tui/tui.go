package tui

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/MrEchoFi/stufy/internal/branding"
	"github.com/MrEchoFi/stufy/internal/diagnose"
	"github.com/MrEchoFi/stufy/internal/migrationaudit"
	"github.com/MrEchoFi/stufy/internal/poc"
)

const (
	reset  = "\033[0m"
	bold   = "\033[1m"
	cyan   = "\033[96m"
	green  = "\033[92m"
	yellow = "\033[93m"
	red    = "\033[91m"
	muted  = "\033[90m"
)

type screen int

const (
	screenHome screen = iota
	screenDiagnosis
	screenPoC
	screenSafety
	screenAudit
	screenShellAudit
	screenLiveSystemd
)

type model struct {
	selected int
	screen   screen
	message  string
}

func Run() error {
	if !isTerminal(os.Stdin) {
		return fmt.Errorf("interactive TUI requires a terminal; use `stufy diagnose` or `stufy poc` for non-interactive mode")
	}
	saved, err := sttyState()
	if err != nil {
		return fmt.Errorf("read terminal state: %w", err)
	}
	defer restoreTTY(saved)
	if err := setRawTTY(); err != nil {
		return fmt.Errorf("enable terminal input mode: %w", err)
	}

	fmt.Print("\033[?1049h\033[?25l")
	defer fmt.Print("\033[?25h\033[?1049l")

	m := model{}
	reader := bufio.NewReader(os.Stdin)
	for {
		if err := render(m, os.Stdout); err != nil {
			return err
		}
		key, err := readKey(reader)
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		switch m.screen {
		case screenHome:
			switch key {
			case "q", "Q":
				return nil
			case "up", "k":
				m.selected = (m.selected + 6) % 7
			case "down", "j":
				m.selected = (m.selected + 1) % 7
			case "enter":
				switch m.selected {
				case 0:
					m.screen = screenDiagnosis
				case 1:
					m.screen = screenPoC
				case 2:
					m.screen = screenAudit
				case 3:
					m.screen = screenSafety
				case 4:
					m.screen = screenShellAudit
				case 5:
					m.screen = screenLiveSystemd
				case 6:
					return nil
				}
			}
		case screenDiagnosis, screenPoC, screenSafety, screenAudit, screenShellAudit, screenLiveSystemd:
			if key == "q" || key == "Q" || key == "esc" || key == "backspace" {
				m.screen = screenHome
				m.message = ""
			}
		}
	}
}

func render(m model, w io.Writer) error {
	fmt.Fprint(w, "\033[H\033[2J")
	fmt.Fprintf(w, "%s%s%s%s\n", cyan, bold, branding.Logo, reset)
	fmt.Fprintf(w, "%sLinux Keyring Integrity & Recovery Safety%s\n\n", muted, reset)

	switch m.screen {
	case screenHome:
		fmt.Fprintf(w, "%sAPPSEC CONSOLE%s  %sVersion 0.2.3 · Go · standard-library build%s\n\n", bold, reset, muted, reset)
		items := []string{"Run read-only diagnosis", "Run isolated corruption + repair PoC", "Compare migration models", "Review safety model", "Run shell-fixture migration audit", "Inspect live user-systemd state (read-only)", "Exit"}
		for i, item := range items {
			prefix := "  "
			if i == m.selected {
				prefix = cyan + "› " + reset
			}
			fmt.Fprintf(w, "%s%s\n", prefix, item)
		}
		fmt.Fprintf(w, "\n%s↑/k ↓/j navigate   Enter select   q quit%s\n", muted, reset)
		fmt.Fprintf(w, "\n%s%sDesign rule:%s observed evidence is reported; ambiguous causes remain inconclusive. Live keyrings are never auto-modified.\n", yellow, bold, reset)
	case screenDiagnosis:
		fmt.Fprintf(w, "%sREAD-ONLY SYSTEM DIAGNOSIS%s\n\n", bold, reset)
		report, err := diagnose.Run("")
		if err != nil {
			fmt.Fprintf(w, "%sDiagnostic error:%s %v\n", red, reset, err)
		} else {
			diagnose.PrintText(w, report)
		}
		fmt.Fprintf(w, "\n%sPress q / Esc to return%s\n", muted, reset)
	case screenPoC:
		fmt.Fprintf(w, "%sSYNTHETIC CORRUPTION + REPAIR PoC%s\n\n", bold, reset)
		result, err := poc.Run(false, "artifacts")
		if err != nil {
			fmt.Fprintf(w, "%sPoC error:%s %v\n", red, reset, err)
		} else {
			poc.PrintText(w, result)
		}
		fmt.Fprintf(w, "\n%sPress q / Esc to return%s\n", muted, reset)
	case screenAudit:
		fmt.Fprintf(w, "%sMIGRATION MODEL COMPARISON%s\n\n", bold, reset)
		report := migrationaudit.Run()
		migrationaudit.PrintText(report, w)
		fmt.Fprintf(w, "\n%sPress q / Esc to return%s\n", muted, reset)
	case screenShellAudit:
		fmt.Fprintf(w, "%sSHELL-FIXTURE MIGRATION INTEGRATION%s\n\n", bold, reset)
		report, err := migrationaudit.RunShellIntegration()
		if err != nil {
			fmt.Fprintf(w, "%sIntegration audit error:%s %v\n", red, reset, err)
		} else {
			migrationaudit.PrintText(report, w)
		}
		fmt.Fprintf(w, "\n%sPress q / Esc to return%s\n", muted, reset)
	case screenLiveSystemd:
		fmt.Fprintf(w, "%sLIVE USER-SYSTEMD INSPECTION (READ-ONLY)%s\n\n", bold, reset)
		report := migrationaudit.RunLiveReadOnly()
		migrationaudit.PrintLiveText(report, w)
		fmt.Fprintf(w, "\n%sPress q / Esc to return%s\n", muted, reset)
	case screenSafety:
		fmt.Fprintf(w, "%sSAFETY & ACCURACY MODEL%s\n\n", bold, reset)
		fmt.Fprintf(w, "%s1. Read-only diagnosis%s\n   Reads keyring metadata and selected log signatures; never prints secret values.\n\n", green, reset)
		fmt.Fprintf(w, "%s2. Evidence-based classifications%s\n   Confirmed means the specific observable condition was verified. It does not\n   automatically prove historical root cause. Unsupported formats are inconclusive.\n\n", green, reset)
		fmt.Fprintf(w, "%s3. Synthetic-only automatic repair%s\n   The PoC repairs a generated fixture with a known layout and verifies exact\n   secret round-trip. It does not repair the live keyring directory.\n\n", green, reset)
		fmt.Fprintf(w, "%s4. Live remediation is deliberately gated%s\n   No production repair command is included in v0.2.3. Backups, explicit approval,\n   and a maintainer-reviewed recovery algorithm are required first. The migration\n   model and shell-fixture audits do not exercise a live user manager. The separate\n   live-systemd view runs read-only status queries and never changes unit state.\n\n", yellow, reset)
		fmt.Fprintf(w, "%sPress q / Esc to return%s\n", muted, reset)
	}
	fmt.Fprintf(w, "\n%sAuthor: %s%s\n", muted, branding.Author, reset)
	return nil
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && (info.Mode()&os.ModeCharDevice) != 0
}

func sttyState() (string, error) {
	cmd := exec.Command("stty", "-g")
	cmd.Stdin = os.Stdin
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

func setRawTTY() error {
	cmd := exec.Command("stty", "-echo", "-icanon", "min", "1", "time", "0")
	cmd.Stdin = os.Stdin
	return cmd.Run()
}

func restoreTTY(state string) {
	if state == "" {
		return
	}
	cmd := exec.Command("stty", state)
	cmd.Stdin = os.Stdin
	_ = cmd.Run()
}

func readKey(reader *bufio.Reader) (string, error) {
	b, err := reader.ReadByte()
	if err != nil {
		return "", err
	}
	switch b {
	case 3:
		return "q", nil
	case 13, 10:
		return "enter", nil
	case 127, 8:
		return "backspace", nil
	case 27:
		b2, err := reader.ReadByte()
		if err != nil {
			return "esc", nil
		}
		if b2 != '[' {
			return "esc", nil
		}
		b3, err := reader.ReadByte()
		if err != nil {
			return "esc", nil
		}
		switch b3 {
		case 'A':
			return "up", nil
		case 'B':
			return "down", nil
		case 'C':
			return "right", nil
		case 'D':
			return "left", nil
		}
	}
	return string(b), nil
}
