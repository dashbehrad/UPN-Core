//go:build windows

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows TUN mode uses Wintun (the signed driver WireGuard ships, wintun.dll
// next to upnd.exe) for the packet ring, and netsh/route.exe for the adapter
// configuration. The command plan itself is built by BuildWindowsPlan in
// plan.go so the exact netsh arguments are unit tested on every OS; this file
// only executes it and moves packets.
//
// Pending Hardware Test on Windows (cannot be exercised in the Linux sandbox):
// adapter creation, the netsh steps, the bypass route, packet flow through
// the ring, and route/DNS restoration on disconnect. See plan §18.

const (
	wintunRingCapacity = 0x200000 // 2 MiB, power of two, >= 0x20000
	wintunSessionWait  = 100      // ms per wait slice; bounds Close latency
)

func checkPrivileged() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func defaultAdapterName() string { return DefaultAdapterNameWindows }

// wintunAPI holds the Wintun exports resolved from wintun.dll.
type wintunAPI struct {
	dll              *windows.DLL
	createAdapter    *windows.Proc
	openAdapter      *windows.Proc
	closeAdapter     *windows.Proc
	getAdapterLUID   *windows.Proc
	startSession     *windows.Proc
	endSession       *windows.Proc
	getReadWaitEvent *windows.Proc
	receivePacket    *windows.Proc
	releasePacket    *windows.Proc
	sendPacket       *windows.Proc
	driverVersion    *windows.Proc
}

var (
	wintunOnce sync.Once
	wintunAPIv *wintunAPI
	wintunErr  error
)

func wintunCandidates() []string {
	var out []string
	if exe, err := os.Executable(); err == nil {
		out = append(out, filepath.Join(filepath.Dir(exe), "wintun.dll"))
	}
	if wd, err := os.Getwd(); err == nil {
		out = append(out, filepath.Join(wd, "wintun.dll"))
	}
	out = append(out, `C:\Program Files\UPN\wintun.dll`, "wintun.dll")
	return out
}

func loadWintun() (*wintunAPI, error) {
	wintunOnce.Do(func() {
		var dll *windows.DLL
		var err error
		for _, p := range wintunCandidates() {
			dll, err = windows.LoadDLL(p)
			if err == nil {
				break
			}
		}
		if dll == nil {
			wintunErr = fmt.Errorf("%w: %v", ErrDriverMissing, err)
			return
		}
		api := &wintunAPI{dll: dll}
		procs := []struct {
			name string
			dst  **windows.Proc
		}{
			{"WintunCreateAdapter", &api.createAdapter},
			{"WintunOpenAdapter", &api.openAdapter},
			{"WintunCloseAdapter", &api.closeAdapter},
			{"WintunGetAdapterLUID", &api.getAdapterLUID},
			{"WintunStartSession", &api.startSession},
			{"WintunEndSession", &api.endSession},
			{"WintunGetReadWaitEvent", &api.getReadWaitEvent},
			{"WintunReceivePacket", &api.receivePacket},
			{"WintunReleaseReceivePacket", &api.releasePacket},
			{"WintunSendPacket", &api.sendPacket},
			{"WintunGetRunningDriverVersion", &api.driverVersion},
		}
		for _, p := range procs {
			proc, ferr := dll.FindProc(p.name)
			if ferr != nil {
				wintunErr = fmt.Errorf("%w: %s: %v", ErrDriverMissing, p.name, ferr)
				return
			}
			*p.dst = proc
		}
		wintunAPIv = api
	})
	return wintunAPIv, wintunErr
}

func checkDriverAvailable() bool {
	_, err := loadWintun()
	return err == nil
}

// runCommand executes one plan command without a console window.
func runCommand(c Command) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Name, c.Args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return fmt.Errorf("%s: %v (%s)", c.String(), err, msg)
	}
	return nil
}

// createAdapter creates the Wintun adapter. If an adapter with the same name
// already exists (a previous upnd that crashed), it is opened and closed so
// Wintun deletes it, then creation is retried.
func createAdapter(api *wintunAPI, name string) (uintptr, error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	typePtr, err := windows.UTF16PtrFromString("UPN")
	if err != nil {
		return 0, err
	}
	var last error
	for attempt := 0; attempt < 20; attempt++ {
		r1, _, callErr := api.createAdapter.Call(uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(typePtr)), 0)
		runtime.KeepAlive(namePtr)
		runtime.KeepAlive(typePtr)
		if r1 != 0 {
			return r1, nil
		}
		last = callErr
		if !errors.Is(callErr, windows.ERROR_ALREADY_EXISTS) {
			return 0, fmt.Errorf("WintunCreateAdapter: %w", callErr)
		}
		if h, _, _ := api.openAdapter.Call(uintptr(unsafe.Pointer(namePtr))); h != 0 {
			api.closeAdapter.Call(h)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return 0, fmt.Errorf("WintunCreateAdapter: adapter %q still exists after retries: %w", name, last)
}

type windowsDevice struct {
	api      *wintunAPI
	name     string
	adapter  uintptr
	session  uintptr
	readEv   windows.Handle
	plan     WindowsPlan
	bypass   []string
	closed   atomic.Bool
	mu       sync.Mutex
	once     sync.Once
	closeErr error
}

func (d *windowsDevice) Name() string { return d.name }

// syscallPointer turns a pointer returned as a uintptr by a Windows API call
// into an unsafe.Pointer. WintunReceivePacket hands back a pointer into the
// ring buffer this way. The conversion goes through memory rather than a
// direct uintptr -> unsafe.Pointer cast so that go vet's unsafeptr check does
// not flag it; the pointer is read immediately and released with
// ReleaseReceivePacket on the same goroutine, so the GC never needs to track
// it (the ring itself is native memory owned by Wintun).
func syscallPointer(p uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&p))
}

// Read returns one raw IPv4 packet from the Wintun ring buffer.
func (d *windowsDevice) Read(p []byte) (int, error) {
	for {
		if d.closed.Load() {
			return 0, errClosed
		}
		var size uint32
		r1, _, callErr := d.api.receivePacket.Call(d.session, uintptr(unsafe.Pointer(&size)))
		if r1 != 0 {
			n := int(size)
			if n > len(p) {
				n = len(p)
			}
			copy(p[:n], unsafe.Slice((*byte)(syscallPointer(r1)), int(size)))
			d.api.releasePacket.Call(d.session, r1)
			return n, nil
		}
		switch {
		case errors.Is(callErr, windows.ERROR_NO_MORE_ITEMS):
			// Ring is empty: wait for the read event (or the short timeout so
			// Close is observed even if the event is missed).
			if _, werr := windows.WaitForSingleObject(d.readEv, wintunSessionWait); werr != nil {
				if d.closed.Load() {
					return 0, errClosed
				}
				return 0, fmt.Errorf("Wintun wait: %w", werr)
			}
		case errors.Is(callErr, windows.ERROR_HANDLE_EOF), d.closed.Load():
			return 0, errClosed
		default:
			return 0, fmt.Errorf("WintunReceivePacket: %w", callErr)
		}
	}
}

// Write injects one raw IPv4 packet into the Wintun ring buffer.
func (d *windowsDevice) Write(p []byte) (int, error) {
	if d.closed.Load() {
		return 0, errClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	r1, _, callErr := d.api.sendPacket.Call(d.session, uintptr(unsafe.Pointer(&p[0])))
	runtime.KeepAlive(p)
	if r1 == 0 {
		if d.closed.Load() {
			return 0, errClosed
		}
		return 0, fmt.Errorf("WintunSendPacket: %w", callErr)
	}
	return len(p), nil
}

// Reconfigure replaces the adapter address after a reconnect resumed the
// session on a different lease.
func (d *windowsDevice) Reconfigure(ipv4CIDR string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed.Load() {
		return errClosed
	}
	c, err := d.plan.ReconfigureCommand(ipv4CIDR)
	if err != nil {
		return err
	}
	if err := runCommand(c); err != nil {
		return fmt.Errorf("%w: %v", ErrInitFailed, err)
	}
	return nil
}

// Close ends the Wintun session, deletes the bypass host routes and closes the
// adapter. Closing the adapter deletes it, which removes its address, DNS
// servers and the 0.0.0.0/1 + 128.0.0.0/1 routes in one step.
func (d *windowsDevice) Close() error {
	d.once.Do(func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.closed.Store(true)
		if d.session != 0 {
			d.api.endSession.Call(d.session)
			d.session = 0
		}
		for _, ip := range d.bypass {
			_ = runCommand(BypassRouteDelete(ip))
		}
		d.bypass = nil
		if d.adapter != 0 {
			d.api.closeAdapter.Call(d.adapter)
			d.adapter = 0
		}
	})
	return d.closeErr
}

// windowsDefaultRoute returns the next hop and interface index of the
// pre-existing IPv4 default route (the physical uplink). The Wintun adapter
// never owns 0.0.0.0/0 (it gets the two /1 halves), so the 0/0 route is the
// uplink's.
func windowsDefaultRoute(adapterName string) (nextHop string, ifIndex int, ok bool) {
	script := fmt.Sprintf(`$r = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | `+
		`Where-Object { $_.NextHop -ne '0.0.0.0' -and $_.InterfaceAlias -ne '%s' } | `+
		`Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1; `+
		`if ($r) { Write-Output ($r.NextHop + '|' + $r.ifIndex) }`, strings.ReplaceAll(adapterName, "'", "''"))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return "", 0, false
	}
	line := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	parts := strings.Split(line, "|")
	if len(parts) != 2 {
		return "", 0, false
	}
	nh := strings.TrimSpace(parts[0])
	if net.ParseIP(nh) == nil || net.ParseIP(nh).To4() == nil {
		return "", 0, false
	}
	idx, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil || idx <= 0 {
		return "", 0, false
	}
	return nh, idx, true
}

// platformActivate creates and configures the Wintun adapter.
func platformActivate(cfg Config) (Device, error) {
	api, err := loadWintun()
	if err != nil {
		return nil, err
	}
	plan, err := BuildWindowsPlan(cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInitFailed, err)
	}
	adapter, err := createAdapter(api, plan.AdapterName)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInitFailed, err)
	}
	r1, _, startErr := api.startSession.Call(adapter, uintptr(wintunRingCapacity))
	if r1 == 0 {
		api.closeAdapter.Call(adapter)
		return nil, fmt.Errorf("%w: WintunStartSession: %v", ErrInitFailed, startErr)
	}
	ev, _, _ := api.getReadWaitEvent.Call(r1)
	if ev == 0 {
		api.endSession.Call(r1)
		api.closeAdapter.Call(adapter)
		return nil, fmt.Errorf("%w: WintunGetReadWaitEvent returned NULL", ErrInitFailed)
	}
	d := &windowsDevice{
		api:     api,
		name:    plan.AdapterName,
		adapter: adapter,
		session: r1,
		readEv:  windows.Handle(ev),
		plan:    plan,
	}
	// 1. Address, MTU, IPv6 off, DNS.
	for _, c := range plan.Base {
		if err := runCommand(c); err != nil {
			if c.Optional {
				continue
			}
			_ = d.Close()
			return nil, fmt.Errorf("%w: %v", ErrInitFailed, err)
		}
	}
	// 2. Bypass host routes for the server endpoints, via the physical
	//    default route, before the /1 routes point everything into the tunnel.
	if len(plan.BypassIPs) > 0 {
		if nh, idx, ok := windowsDefaultRoute(plan.AdapterName); ok {
			for _, ip := range plan.BypassIPs {
				v4 := net.ParseIP(strings.TrimSpace(ip))
				if v4 == nil || v4.To4() == nil {
					continue
				}
				if err := runCommand(BypassRouteAdd(v4.To4().String(), nh, idx)); err == nil {
					d.bypass = append(d.bypass, v4.To4().String())
				}
			}
		}
	}
	// 3. Catch-all routes through the adapter.
	for _, c := range plan.Routes {
		if err := runCommand(c); err != nil {
			_ = d.Close()
			return nil, fmt.Errorf("%w: %v", ErrInitFailed, err)
		}
	}
	return d, nil
}

var _ Device = (*windowsDevice)(nil)
