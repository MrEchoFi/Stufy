package stufy

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteJSONForcesPrivatePermissionsOnExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, []byte("old report"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(path, map[string]string{"status": "test"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("report permissions = %04o, want 0600", got)
	}
}

func TestHelpIncludesLogoAuthorAndSafetyText(t *testing.T) {
	var out bytes.Buffer
	printUsage(&out)
	text := out.String()
	for _, want := range []string{
		"▄█████ ▄▄▄▄▄▄",
		"Stufy 0.2.3",
		"stufy diagnose --json",
		"stufy audit --integration",
		"stufy audit --systemd",
		"stufy audit --systemd --json",
		"github.com/MrEchoFi",
		"does not claim zero false positives",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("help output missing %q", want)
		}
	}
}

func TestWriteJSONReplacesSymlinkWithoutWritingThroughIt(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "external-target.json")
	link := filepath.Join(dir, "report.json")
	if err := os.WriteFile(target, []byte("must stay unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(link, map[string]string{"status": "safe"}); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "must stay unchanged" {
		t.Fatalf("symlink target was modified: %q, err=%v", data, err)
	}
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("report symlink was not replaced by a regular report file")
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("report permissions = %04o, want 0600", got)
	}
}
