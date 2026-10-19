package edgebot

import (
	"os"
	"path/filepath"
	"testing"
)

// A crash that leaves a 0-byte state file used to load as a brand-new store,
// which Open then saved — wiping every user's token and Worker records while
// their Workers kept running unmanaged.
func TestEmptyStateFileRecoversFromBackup(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Decide(42, StatusApproved)
	_ = s.SetCreds(42, "tok", "acct") // second save → previous state kept as .bak
	if err := os.WriteFile(filepath.Join(dir, "edgebot.state"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir, 1)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if u, ok := s2.Lookup(42); !ok || u.Status != StatusApproved {
		t.Fatalf("user lost after an empty state file: %+v %v", u, ok)
	}
}

func TestEmptyStateWithoutBackupIsAnError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "edgebot.key"), []byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "edgebot.state"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, 1); err == nil {
		t.Fatal("an empty state file with no backup must not silently become a fresh store")
	}
}
