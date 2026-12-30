package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// Review M15: replacing an existing file must keep its mode (and owner on
// Unix) so `sudo upnd -add-client` does not leave clients.json unreadable to
// the upn service.
func TestWriteFileAtomicKeepsExistingMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "clients.json")
	if err := os.WriteFile(path, []byte("old"), 0o640); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeFileAtomic(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new" {
		t.Fatalf("content = %q, want new", got)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %o, want 640 (existing file's mode preserved)", fi.Mode().Perm())
	}
	// A new file still gets the requested mode.
	fresh := filepath.Join(dir, "fresh.json")
	if err := writeFileAtomic(fresh, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(fresh); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("fresh mode = %o, want 600", fi.Mode().Perm())
	}
	// No temp files left behind.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "clients.json" && e.Name() != "fresh.json" {
			t.Fatalf("leftover file %q", e.Name())
		}
	}
}

// Review M15: an unreadable or corrupt clients.json must not lock every client
// out; the last good list keeps being served until a valid file appears.
func TestClientStoreKeepsLastGoodOnBadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "clients.json")
	good := `[{"client_id":"c1","credential_key":"k1","ipv4_cidr":"10.88.0.2/32"}]`
	if err := os.WriteFile(path, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newClientStore(path)
	if recs := s.snapshot(); len(recs) != 1 || recs[0].ClientID != "c1" {
		t.Fatalf("initial snapshot = %+v", recs)
	}
	// Corrupt, different size so the cache sees a change regardless of mtime.
	if err := os.WriteFile(path, []byte("{not json at all"), 0o600); err != nil {
		t.Fatal(err)
	}
	if recs := s.snapshot(); len(recs) != 1 || recs[0].ClientID != "c1" {
		t.Fatalf("after corrupt file snapshot = %+v, want last good c1", recs)
	}
	// A valid update is picked up again.
	updated := `[{"client_id":"c1","credential_key":"k1","ipv4_cidr":"10.88.0.2/32"},{"client_id":"c2","credential_key":"k2","ipv4_cidr":"10.88.0.3/32"}]`
	if err := os.WriteFile(path, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	if recs := s.snapshot(); len(recs) != 2 {
		t.Fatalf("after valid update snapshot = %+v, want 2 records", recs)
	}
	// A missing file really means "no clients".
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if recs := s.snapshot(); len(recs) != 0 {
		t.Fatalf("after delete snapshot = %+v, want empty", recs)
	}
}

// Review M15: the enrollment lock serializes a second holder until the first
// releases it.
func TestLockFileSerializesHolders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clients.json.lock")
	unlock, err := lockFile(path)
	if err != nil {
		t.Fatal(err)
	}
	acquired := make(chan func(), 1)
	go func() {
		u, err := lockFile(path)
		if err != nil {
			return
		}
		acquired <- u
	}()
	select {
	case <-acquired:
		t.Fatal("second lockFile acquired while the first was held")
	case <-time.After(150 * time.Millisecond):
	}
	unlock()
	select {
	case u := <-acquired:
		u()
	case <-time.After(2 * time.Second):
		t.Fatal("second lockFile never acquired after release")
	}
}
