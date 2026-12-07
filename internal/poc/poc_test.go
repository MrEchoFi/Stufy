package poc

import (
	"os"
	"strings"
	"testing"
)

func TestRunPoCRepairsSyntheticFixture(t *testing.T) {
	result, err := Run(false, "")
	if err != nil {
		t.Fatal(err)
	}
	if result.WorkingDirectory != "" {
		t.Fatalf("temporary PoC path should not be returned after cleanup: %q", result.WorkingDirectory)
	}
	if !result.Detected || !result.Repaired || !result.Verified {
		t.Fatalf("unexpected result: %#v", result)
	}
	if result.SourceSHA256 == "" || result.RepairedSHA256 == "" || result.SourceSHA256 == result.RepairedSHA256 {
		t.Fatalf("expected distinct source/repaired hashes: %#v", result)
	}
}

func TestPoCRepairRefusesUnmarkedInput(t *testing.T) {
	_, err := repairSyntheticFixture([]byte("[keyring]\n[1]\nsecret=foo\nbar\n"))
	if err == nil {
		t.Fatal("expected unmarked input to be refused")
	}
}

func TestPoCKeepUsesPrivateFiles(t *testing.T) {
	root := t.TempDir()
	result, err := Run(true, root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(result.WorkingDirectory); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(result.WorkingDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("PoC directory permissions are too broad: %v", info.Mode().Perm())
	}
	if strings.Contains(result.WorkingDirectory, ".local/share/keyrings") {
		t.Fatal("PoC path unexpectedly points into the real keyring directory")
	}
}
