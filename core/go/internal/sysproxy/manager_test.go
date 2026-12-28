package sysproxy

import (
	"encoding/json"
	"errors"
	"testing"
)

type fakeBackend struct {
	current         snapshot
	backup          []byte
	hasBackup       bool
	notifyCount     int
	applyErr        error
	writeBackupErr  error
	readErr         error
	restoreErr      error
	lastAppliedAddr string
}

func (f *fakeBackend) Read() (snapshot, error) {
	if f.readErr != nil {
		return snapshot{}, f.readErr
	}
	return f.current, nil
}

func (f *fakeBackend) Apply(addr string) error {
	f.lastAppliedAddr = addr
	if f.applyErr != nil {
		return f.applyErr
	}
	f.current.ProxyEnable = 1
	f.current.ProxyServer = addr
	f.current.HasProxyServer = true
	f.current.ProxyOverride = "localhost;127.*;10.*;172.16.*;192.168.*;<local>"
	f.current.HasOverride = true
	return nil
}

func (f *fakeBackend) Restore(prev snapshot) error {
	if f.restoreErr != nil {
		return f.restoreErr
	}
	f.current = prev
	return nil
}

func (f *fakeBackend) Notify() { f.notifyCount++ }

func (f *fakeBackend) ReadBackup() ([]byte, error) {
	if !f.hasBackup {
		return nil, errNoBackup
	}
	return append([]byte(nil), f.backup...), nil
}

func (f *fakeBackend) WriteBackup(data []byte) error {
	if f.writeBackupErr != nil {
		return f.writeBackupErr
	}
	f.backup = append([]byte(nil), data...)
	f.hasBackup = true
	return nil
}

func (f *fakeBackend) DeleteBackup() error {
	f.backup = nil
	f.hasBackup = false
	return nil
}

func TestEnableRestoresExactPreviousProxyState(t *testing.T) {
	fb := &fakeBackend{current: snapshot{
		ProxyEnable:    1,
		ProxyServer:    "corp-proxy:8080",
		HasProxyServer: true,
		ProxyOverride:  "corp.local;<local>",
		HasOverride:    true,
		AutoConfigURL:  "http://wpad.corp/proxy.pac",
		HasAutoConfig:  true,
	}}
	m := newManager(fb)
	if err := m.Enable("127.0.0.1:7890"); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if fb.current.ProxyServer != "127.0.0.1:7890" || fb.current.ProxyEnable != 1 {
		t.Fatalf("proxy was not applied: %+v", fb.current)
	}
	if fb.current.AutoConfigURL != "http://wpad.corp/proxy.pac" {
		t.Fatal("AutoConfigURL must not be modified by Enable")
	}
	if fb.notifyCount != 1 {
		t.Fatalf("expected WinINet notification, got %d", fb.notifyCount)
	}
	if err := m.Disable(); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	want := snapshot{
		ProxyEnable:    1,
		ProxyServer:    "corp-proxy:8080",
		HasProxyServer: true,
		ProxyOverride:  "corp.local;<local>",
		HasOverride:    true,
		AutoConfigURL:  "http://wpad.corp/proxy.pac",
		HasAutoConfig:  true,
	}
	if fb.current != want {
		t.Fatalf("previous state not restored exactly:\n got %+v\nwant %+v", fb.current, want)
	}
	if fb.hasBackup {
		t.Fatal("transaction must be deleted after restore")
	}
	if fb.notifyCount != 2 {
		t.Fatalf("expected notification on restore, got %d", fb.notifyCount)
	}
}

func TestDisableWithoutTransactionLeavesUserProxyAlone(t *testing.T) {
	user := snapshot{ProxyEnable: 1, ProxyServer: "user-proxy:3128", HasProxyServer: true}
	fb := &fakeBackend{current: user}
	m := newManager(fb)
	if err := m.Disable(); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	if fb.current != user {
		t.Fatalf("Disable modified registry without an active transaction: %+v", fb.current)
	}
	if fb.notifyCount != 0 {
		t.Fatal("no notification expected when nothing changed")
	}
}

func TestCrashRecoveryRestoresOnNextStart(t *testing.T) {
	fb := &fakeBackend{current: snapshot{ProxyEnable: 0}}
	first := newManager(fb)
	if err := first.Enable("127.0.0.1:9000"); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	// Simulate process termination: a new manager starts with leftovers.
	second := newManager(fb)
	if err := second.Recover(); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if fb.current.ProxyEnable != 0 || fb.current.ProxyServer != "" {
		t.Fatalf("crash recovery did not restore state: %+v", fb.current)
	}
	if fb.hasBackup {
		t.Fatal("backup must be removed after recovery")
	}
}

func TestRecoveryDoesNotOverwriteNewerUserSettings(t *testing.T) {
	fb := &fakeBackend{current: snapshot{ProxyEnable: 0}}
	m := newManager(fb)
	if err := m.Enable("127.0.0.1:9000"); err != nil {
		t.Fatal(err)
	}
	// Another application configures a different proxy while UPN still had a
	// pending transaction (for example after UPN crashed).
	fb.current = snapshot{ProxyEnable: 1, ProxyServer: "other-app:8888", HasProxyServer: true}
	if err := m.Recover(); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if fb.current.ProxyServer != "other-app:8888" || fb.current.ProxyEnable != 1 {
		t.Fatalf("recovery overwrote newer proxy settings: %+v", fb.current)
	}
	if fb.hasBackup {
		t.Fatal("stale transaction must be discarded")
	}
}

func TestDisableSkipsRestoreWhenProxyChangedByOtherApp(t *testing.T) {
	fb := &fakeBackend{current: snapshot{ProxyEnable: 0}}
	m := newManager(fb)
	if err := m.Enable("127.0.0.1:9000"); err != nil {
		t.Fatal(err)
	}
	fb.current = snapshot{ProxyEnable: 0, ProxyServer: "manual:1234", HasProxyServer: true}
	if err := m.Disable(); err != nil {
		t.Fatal(err)
	}
	if fb.current.ProxyEnable != 0 || fb.current.ProxyServer != "manual:1234" {
		t.Fatalf("Disable overwrote newer settings: %+v", fb.current)
	}
	if fb.hasBackup {
		t.Fatal("transaction must be cleared")
	}
}

func TestApplyFailureRollsBackAndClearsTransaction(t *testing.T) {
	initial := snapshot{ProxyEnable: 1, ProxyServer: "user:1", HasProxyServer: true}
	fb := &fakeBackend{current: initial, applyErr: errors.New("access denied")}
	m := newManager(fb)
	if err := m.Enable("127.0.0.1:9000"); err == nil {
		t.Fatal("expected apply error")
	}
	if fb.current != initial {
		t.Fatalf("failed apply was not rolled back: %+v", fb.current)
	}
	if fb.hasBackup {
		t.Fatal("failed apply must not leave a transaction")
	}
	if fb.notifyCount != 1 {
		t.Fatalf("rollback should notify WinINet once, got %d", fb.notifyCount)
	}
}

func TestBackupWriteFailurePreventsApply(t *testing.T) {
	fb := &fakeBackend{current: snapshot{ProxyEnable: 0}, writeBackupErr: errors.New("disk full")}
	m := newManager(fb)
	if err := m.Enable("127.0.0.1:9000"); err == nil {
		t.Fatal("expected backup failure")
	}
	if fb.current.ProxyEnable != 0 || fb.lastAppliedAddr != "" {
		t.Fatal("proxy must not be modified when the transaction cannot be persisted")
	}
}

func TestCorruptTransactionIsDiscardedWithoutTouchingProxy(t *testing.T) {
	fb := &fakeBackend{
		current:   snapshot{ProxyEnable: 1, ProxyServer: "user:1", HasProxyServer: true},
		backup:    []byte("{not json"),
		hasBackup: true,
	}
	m := newManager(fb)
	if err := m.Disable(); err == nil {
		t.Fatal("expected corrupt transaction error")
	}
	if fb.current.ProxyServer != "user:1" || fb.current.ProxyEnable != 1 {
		t.Fatal("corrupt transaction must not modify registry")
	}
	if fb.hasBackup {
		t.Fatal("corrupt transaction should be removed")
	}
}

func TestTransactionRecordsCorrectPrevAndProxy(t *testing.T) {
	fb := &fakeBackend{current: snapshot{ProxyEnable: 0}}
	m := newManager(fb)
	if err := m.Enable("127.0.0.1:7777"); err != nil {
		t.Fatal(err)
	}
	var tx transaction
	if err := json.Unmarshal(fb.backup, &tx); err != nil {
		t.Fatal(err)
	}
	if tx.ProxyAddr != "127.0.0.1:7777" || tx.Previous.ProxyEnable != 0 {
		t.Fatalf("unexpected transaction %+v", tx)
	}
}
