package profile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newStoreAt(path string) *Store {
	s := &Store{profiles: make(map[string]*entry), filePath: path}
	s.loadFromDisk()
	return s
}

// Review L7: a corrupt profiles.json must not silently look like "no
// profiles": the bytes are kept as a .corrupt-* backup and LoadError reports
// the problem.
func TestStoreCorruptFileIsPreservedAndReported(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "profiles.json")
	garbage := []byte(`{"active_id":"p1","entries":[{"profile":`)
	if err := os.WriteFile(path, garbage, 0o600); err != nil {
		t.Fatal(err)
	}
	s := newStoreAt(path)
	if s.LoadError() == nil {
		t.Fatal("LoadError() = nil for a corrupt store")
	}
	if len(s.List()) != 0 {
		t.Fatalf("profiles = %v, want empty", s.List())
	}
	matches, err := filepath.Glob(path + ".corrupt-*")
	if err != nil || len(matches) != 1 {
		t.Fatalf("corrupt backups = %v (err %v), want exactly one", matches, err)
	}
	kept, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	if string(kept) != string(garbage) {
		t.Fatalf("backup content = %q, want original bytes", kept)
	}
}

// Review L7: saves go through a temp file and rename, leaving no temp files
// behind, and the stored JSON round-trips.
func TestStoreSavesAtomically(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "profiles.json")
	s := newStoreAt(path)
	p, _ := storeV2Profile(t, "v2-atomic")
	if _, err := s.Import(p); err != nil {
		t.Fatalf("Import: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".profiles-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
	if fi, err := os.Stat(path); err != nil {
		t.Fatal(err)
	} else if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 600", fi.Mode().Perm())
	}
	reloaded := newStoreAt(path)
	if reloaded.LoadError() != nil {
		t.Fatalf("reload error: %v", reloaded.LoadError())
	}
	if got := reloaded.List(); len(got) != 1 || got[0].ProfileID != "v2-atomic" {
		t.Fatalf("reloaded profiles = %+v", got)
	}
}

// Review L7: a failed save is returned to the caller instead of being dropped.
func TestStoreSaveErrorIsReturned(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "profiles.json")
	s := newStoreAt(path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	p, _ := storeV2Profile(t, "v2-fail")
	if _, err := s.Import(p); err == nil {
		t.Fatal("Import succeeded although the store directory is read-only")
	}
	if err := s.Select("v2-fail"); err == nil {
		t.Fatal("Select succeeded although the store directory is read-only")
	}
	if err := s.Remove("v2-fail"); err == nil {
		t.Fatal("Remove succeeded although the store directory is read-only")
	}
}
