package tunnel

import (
	"errors"
	"io"
	"sync"
	"testing"
)

// fakeDevice is an in-memory Device used to test the Manager without any OS
// adapter.
type fakeDevice struct {
	name    string
	mu      sync.Mutex
	closed  bool
	cidrs   []string
	reconf  error
	reads   chan []byte
	writes  [][]byte
	writeCh chan []byte
}

func newFakeDevice(name string) *fakeDevice {
	return &fakeDevice{name: name, reads: make(chan []byte, 8), writeCh: make(chan []byte, 64)}
}

func (f *fakeDevice) Name() string { return f.name }

func (f *fakeDevice) Read(p []byte) (int, error) {
	pkt, ok := <-f.reads
	if !ok {
		return 0, io.EOF
	}
	n := copy(p, pkt)
	return n, nil
}

func (f *fakeDevice) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, errClosed
	}
	cp := append([]byte(nil), p...)
	f.writes = append(f.writes, cp)
	select {
	case f.writeCh <- cp:
	default:
	}
	return len(p), nil
}

func (f *fakeDevice) Reconfigure(cidr string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reconf != nil {
		return f.reconf
	}
	f.cidrs = append(f.cidrs, cidr)
	return nil
}

func (f *fakeDevice) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.closed = true
		close(f.reads)
	}
	return nil
}

func (f *fakeDevice) closedState() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func TestManagerActivateDeactivateWithFactory(t *testing.T) {
	m := NewManager()
	var gotCfg Config
	fd := newFakeDevice("faketun0")
	m.SetFactory(func(cfg Config) (Device, error) {
		gotCfg = cfg
		return fd, nil
	})
	dev, err := m.Activate(Config{IPv4CIDR: "10.88.0.3/24", MTU: 1100, Gateway: "10.88.0.1", DNS: []string{"10.88.0.1"}, DefaultRoute: true})
	if err != nil {
		t.Fatalf("Activate: %v", err)
	}
	if dev != fd {
		t.Fatal("Activate did not return the factory device")
	}
	if gotCfg.AdapterName != defaultAdapterName() {
		t.Errorf("default adapter name = %q", gotCfg.AdapterName)
	}
	st := m.Status()
	if !st.Active || st.AdapterName != "faketun0" || st.IPv4CIDR != "10.88.0.3/24" || st.MTU != 1100 || !st.DefaultRoute || !st.KillSwitch {
		t.Errorf("unexpected status: %+v", st)
	}
	if !st.WintunAvailable {
		t.Error("simulated factory should report the driver as available")
	}
	if m.Device() != fd {
		t.Error("Device() should return the active device")
	}

	// A second Activate replaces the device and closes the old one.
	fd2 := newFakeDevice("faketun1")
	m.SetFactory(func(cfg Config) (Device, error) { return fd2, nil })
	if _, err := m.Activate(Config{IPv4CIDR: "10.88.0.4/24", MTU: 1100}); err != nil {
		t.Fatalf("second Activate: %v", err)
	}
	if !fd.closedState() {
		t.Error("previous device should be closed by a second Activate")
	}
	m.Deactivate()
	if !fd2.closedState() {
		t.Error("Deactivate should close the device")
	}
	st = m.Status()
	if st.Active || st.IPv4CIDR != "" || st.KillSwitch {
		t.Errorf("status after Deactivate: %+v", st)
	}
	if m.Device() != nil {
		t.Error("Device() should be nil after Deactivate")
	}
	// Deactivate is idempotent.
	m.Deactivate()
}

func TestManagerActivateRejectsBadConfig(t *testing.T) {
	m := NewManager()
	m.SetFactory(func(cfg Config) (Device, error) { return newFakeDevice("x"), nil })
	if _, err := m.Activate(Config{IPv4CIDR: "not-a-cidr"}); !errors.Is(err, ErrInitFailed) {
		t.Errorf("err = %v, want ErrInitFailed", err)
	}
	if m.Status().Active {
		t.Error("failed Activate must not leave the manager active")
	}
	// A factory error is surfaced unchanged and leaves the manager inactive.
	boom := errors.New("boom")
	m.SetFactory(func(cfg Config) (Device, error) { return nil, boom })
	if _, err := m.Activate(Config{IPv4CIDR: "10.88.0.3/24"}); !errors.Is(err, boom) {
		t.Errorf("err = %v, want boom", err)
	}
	if m.Status().Active {
		t.Error("failed Activate must not leave the manager active")
	}
}

func TestManagerPrivilegeAndDriverChecks(t *testing.T) {
	m := NewManager()
	// With no factory the platform checks apply. Only assert what is true in
	// this environment: an unprivileged test process must get
	// ErrPermissionDenied or ErrDriverMissing, never a device.
	if checkPrivileged() {
		t.Skip("running as root: privilege-denied path not observable")
	}
	if _, err := m.Activate(Config{IPv4CIDR: "10.88.0.3/24"}); !errors.Is(err, ErrPermissionDenied) {
		t.Errorf("unprivileged Activate = %v, want ErrPermissionDenied", err)
	}
}
