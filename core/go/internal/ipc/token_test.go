package ipc

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/controller"
)

func TestLoadOrCreateTokenCreatesSecureFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "upn")
	path := filepath.Join(dir, "upn-ipc.token")
	tok, err := LoadOrCreateToken(path)
	if err != nil {
		t.Fatalf("LoadOrCreateToken: %v", err)
	}
	if !ValidTokenFormat(tok) || len(tok) != 64 {
		t.Fatalf("unexpected token format %q", tok)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode = %o, want 600", info.Mode().Perm())
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("token dir mode = %o, want 700", dirInfo.Mode().Perm())
	}

	again, err := LoadOrCreateToken(path)
	if err != nil {
		t.Fatal(err)
	}
	if again != tok {
		t.Fatal("valid existing token must be reused")
	}
}

func TestLoadOrCreateTokenConcurrentCallersAgree(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upn", "upn-ipc.token")
	const workers = 8
	tokens := make([]string, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tokens[i], errs[i] = LoadOrCreateToken(path)
		}(i)
	}
	wg.Wait()
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d: %v", i, errs[i])
		}
		if !ValidTokenFormat(tokens[i]) {
			t.Fatalf("worker %d: invalid token %q", i, tokens[i])
		}
		if tokens[i] != tokens[0] {
			t.Fatalf("concurrent callers disagreed: %q != %q", tokens[i], tokens[0])
		}
	}
}

func TestLoadOrCreateTokenRotatesMalformedAndTightensPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upn-ipc.token")
	if err := os.WriteFile(path, []byte("not-a-valid-token"), 0o644); err != nil {
		t.Fatal(err)
	}
	tok, err := LoadOrCreateToken(path)
	if err != nil {
		t.Fatalf("LoadOrCreateToken: %v", err)
	}
	if !ValidTokenFormat(tok) {
		t.Fatalf("malformed token was not rotated: %q", tok)
	}
	info, _ := os.Lstat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("rotated token mode = %o, want 600", info.Mode().Perm())
	}

	// A valid token on a loose file gets tightened instead of rejected.
	loose := filepath.Join(t.TempDir(), "loose.token")
	if err := os.WriteFile(loose, []byte(tok), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateToken(loose); err != nil {
		t.Fatalf("tightening valid token failed: %v", err)
	}
	info, _ = os.Lstat(loose)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("loose token was not tightened: %o", info.Mode().Perm())
	}
}

// A malformed leftover used to be rotated by every caller independently, so
// concurrent callers could each keep a different token. They must agree on the
// token that ends up on disk.
func TestLoadOrCreateTokenConcurrentRotationAgrees(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upn", "upn-ipc.token")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("stale-garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	const workers = 8
	tokens := make([]string, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tokens[i], errs[i] = LoadOrCreateToken(path)
		}(i)
	}
	wg.Wait()
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d: %v", i, errs[i])
		}
		if tokens[i] != tokens[0] {
			t.Fatalf("concurrent callers disagreed: %q != %q", tokens[i], tokens[0])
		}
	}
	stored, ok, err := readToken(path)
	if err != nil || !ok {
		t.Fatalf("stored token unreadable: ok=%v err=%v", ok, err)
	}
	if stored != tokens[0] {
		t.Fatalf("returned token %q differs from stored token %q", tokens[0], stored)
	}
}

// Concurrent creation must not leave temporary files or a partial token
// behind, and the stored file must always be complete.
func TestLoadOrCreateTokenConcurrentLeavesCleanDirectory(t *testing.T) {
	for round := 0; round < 10; round++ {
		dir := filepath.Join(t.TempDir(), "upn")
		path := filepath.Join(dir, "upn-ipc.token")
		const workers = 8
		var wg sync.WaitGroup
		errs := make([]error, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				_, errs[i] = LoadOrCreateToken(path)
			}(i)
		}
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("round %d worker %d: %v", round, i, err)
			}
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			switch entry.Name() {
			case "upn-ipc.token", "upn-ipc.token.lock":
			default:
				t.Fatalf("round %d left unexpected file %q in token directory", round, entry.Name())
			}
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if tok := strings.TrimSpace(string(raw)); !ValidTokenFormat(tok) {
			t.Fatalf("round %d stored token %q is not complete", round, tok)
		}
	}
}

func TestLoadOrCreateTokenRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte(strings.Repeat("a", 64)), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "token-link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	// The symlink itself is rejected because it is not a regular file, so a
	// new token is created in its place only if removal succeeds; a
	// filesystem-level rejection is also acceptable.
	tok, err := LoadOrCreateToken(link)
	if err == nil {
		info, lerr := os.Lstat(link)
		if lerr == nil && info.Mode()&os.ModeSymlink != 0 {
			t.Fatal("symlinked token path must not be used")
		}
		if !ValidTokenFormat(tok) {
			t.Fatalf("unexpected token %q", tok)
		}
	}
}

func TestUnixSocketIsPrivateAndSingleInstance(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "upn")
	sock := filepath.Join(dir, "upnd.sock")
	ctrl := controller.NewController()
	srv := NewServer(ctrl, strings.Repeat("a", 64), "test")
	stop := make(chan struct{})
	go func() {
		_ = srv.ListenAndServeUnix(sock)
		close(stop)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if conn, err := net.Dial("unix", sock); err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("socket never became reachable")
		}
		time.Sleep(10 * time.Millisecond)
	}
	info, err := os.Lstat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %o, want 600", info.Mode().Perm())
	}
	dirInfo, _ := os.Lstat(dir)
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("socket dir mode = %o, want 700", dirInfo.Mode().Perm())
	}

	second := NewServer(controller.NewController(), strings.Repeat("b", 64), "test")
	if err := second.ListenAndServeUnix(sock); err == nil {
		t.Fatal("second daemon must not steal a live socket")
	}
	_ = srv.Close()
}

func TestIPCAuthFailuresCloseConnection(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "upn.sock")
	srv := NewServer(controller.NewController(), strings.Repeat("c", 64), "test")
	go func() { _ = srv.ListenAndServeUnix(sock) }()
	defer srv.Close()

	var conn net.Conn
	var err error
	for i := 0; i < 100; i++ {
		conn, err = net.Dial("unix", sock)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	enc := json.NewEncoder(conn)
	scanner := bufio.NewScanner(conn)
	for i := 0; i < maxAuthFailures; i++ {
		if err := enc.Encode(Request{RequestID: "x", ProtocolVersion: ProtocolVersion, AuthToken: "bad", Operation: "get_status"}); err != nil {
			t.Fatalf("encode %d: %v", i, err)
		}
		if !scanner.Scan() {
			t.Fatalf("expected PermissionDenied response %d", i)
		}
	}
	if scanner.Scan() {
		t.Fatal("connection should have been closed after repeated auth failures")
	}
}
