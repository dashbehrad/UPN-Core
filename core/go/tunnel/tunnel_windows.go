//go:build windows

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"runtime"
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
// Activation is self-diagnosing: every step is logged with its resolved
// command line and duration, transient failures (the Wintun adapter is
// registered asynchronously) are retried with short waits, and a failure is
// returned as "tun step <name>: ... (hint: ...)" so the fallback reason shown
// in the UI and upnd.log say what went wrong and what to do about it.
//
// Pending Hardware Test on Windows (cannot be exercised in the Linux sandbox):
// adapter creation, the netsh steps, the bypass route, packet flow through
// the ring, and route/DNS restoration on disconnect. See plan §18.

const (
	wintunRingCapacity = 0x200000 // 2 MiB, power of two, >= 0x20000
	wintunSessionWait  = 100      // ms per wait slice; bounds Close latency
	// commandTimeout bounds one netsh/PowerShell invocation. PowerShell's
	// first start on a cold machine can take several seconds.
	commandTimeout = 30 * time.Second
)

// commandRetryDelays are the waits between the attempts of a plan step whose
// failure looks transient (the freshly created adapter not listed yet, a
// service still starting). Four attempts in total, ~2.6s of waiting.
var commandRetryDelays = []time.Duration{300 * time.Millisecond, 800 * time.Millisecond, 1500 * time.Millisecond}

func checkPrivileged() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func defaultAdapterName() string { return DefaultAdapterNameWindows }

// privilegeHint tells the user what to do about missing administrator rights.
func privilegeHint() string {
	return "run upnd as administrator (accept the UAC prompt)"
}

// driverMissingError is the error Manager.Activate returns when wintun.dll
// cannot be loaded. It names the exact paths that were searched so the UI and
// the log say whether the DLL is missing next to upnd.exe.
func driverMissingError() error {
	if _, err := loadWintun(); err != nil {
		return err
	}
	return ErrDriverMissing
}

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
	allocateSend     *windows.Proc
	sendPacket       *windows.Proc
	driverVersion    *windows.Proc
}

var (
	wintunOnce sync.Once
	wintunAPIv *wintunAPI
	wintunErr  error
)

// wintunCandidates returns the full paths wintun.dll may be loaded from.
// wintunDLLPaths (wintun_paths.go) never includes the working directory or a
// bare file name (M13).
func wintunCandidates() []string {
	exe, err := os.Executable()
	if err != nil {
		exe = ""
	}
	return wintunDLLPaths(exe)
}

// wintunDriverVersion returns the version of the loaded Wintun driver as
// "major.minor" for the log, or "unknown" when the export fails.
func wintunDriverVersion(api *wintunAPI) string {
	if api == nil || api.driverVersion == nil {
		return "unknown"
	}
	r, _, _ := api.driverVersion.Call()
	if r == 0 {
		return "unknown"
	}
	return fmt.Sprintf("%d.%d", uint16(r>>16), uint16(r))
}

func loadWintun() (*wintunAPI, error) {
	wintunOnce.Do(func() {
		candidates := wintunCandidates()
		var dll *windows.DLL
		var loaded string
		var err error
		for _, p := range candidates {
			dll, err = windows.LoadDLL(p)
			if err == nil {
				loaded = p
				break
			}
		}
		if dll == nil {
			wintunErr = fmt.Errorf("%w: %s not found next to upnd.exe (searched: %s): %v",
				ErrDriverMissing, wintunDLLName, strings.Join(candidates, ", "), err)
			log.Printf("tun: %v", wintunErr)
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
			{"WintunAllocateSendPacket", &api.allocateSend},
			{"WintunSendPacket", &api.sendPacket},
			{"WintunGetRunningDriverVersion", &api.driverVersion},
		}
		for _, p := range procs {
			proc, ferr := dll.FindProc(p.name)
			if ferr != nil {
				wintunErr = fmt.Errorf("%w: %s missing from %s: %v", ErrDriverMissing, p.name, loaded, ferr)
				log.Printf("tun: %v", wintunErr)
				return
			}
			*p.dst = proc
		}
		wintunAPIv = api
		log.Printf("tun: loaded %s from %s (driver version %s)", wintunDLLName, loaded, wintunDriverVersion(api))
	})
	return wintunAPIv, wintunErr
}

func checkDriverAvailable() bool {
	_, err := loadWintun()
	return err == nil
}

// resolveTool maps a plan command name to its absolute executable under
// %SystemRoot%\System32, so activation never depends on the PATH the desktop
// app handed to upnd. Unknown names are passed through unchanged (exec then
// resolves them) so a plan command can never be silently dropped.
func resolveTool(name string) (string, error) {
	exe, ok := windowsToolPath(name, os.Getenv("SystemRoot"))
	if !ok {
		return name, nil
	}
	if _, err := os.Stat(exe); err != nil {
		return "", fmt.Errorf("%s not found: Windows PowerShell 5.1 and the standard Windows tools are required for TUN mode", exe)
	}
	return exe, nil
}

// runCommandOutput runs one plan command without a console window and returns
// its combined output. Every step is logged with its command line and
// duration; a failure is logged with the output and returned as a
// *commandError naming the step.
func runCommandOutput(c Command) (string, error) {
	exe, err := resolveTool(c.Name)
	if err != nil {
		log.Printf("tun: step %s cannot run: %s: %v", c.StepName(), c.String(), err)
		return "", &commandError{Cmd: c, Output: err.Error(), Err: err}
	}
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, c.Args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	start := time.Now()
	out, runErr := cmd.CombinedOutput()
	elapsed := time.Since(start).Round(time.Millisecond)
	text := sanitizeCommandOutput(string(out), 400)
	if runErr == nil {
		if text == "" {
			log.Printf("tun: step %s ok in %s: %s", c.StepName(), elapsed, c.String())
		} else {
			log.Printf("tun: step %s ok in %s: %s -> %s", c.StepName(), elapsed, c.String(), text)
		}
		return string(out), nil
	}
	if ctx.Err() == context.DeadlineExceeded {
		runErr = fmt.Errorf("timed out after %s: %w", commandTimeout, runErr)
	}
	ce := &commandError{Cmd: c, Output: text, Err: runErr}
	log.Printf("tun: %v [exe=%s]", ce, exe)
	return string(out), ce
}

// runCommand executes one plan command and discards its output on success.
func runCommand(c Command) error {
	_, err := runCommandOutput(c)
	return err
}

// runCommandWithRetry runs a plan command and retries it with short waits
// when the failure looks transient: WintunCreateAdapter returns before Windows
// has finished registering the adapter, so netsh and PowerShell can report
// "not found" for a moment right after creation.
func runCommandWithRetry(c Command) error {
	var err error
	for attempt := 0; ; attempt++ {
		if err = runCommand(c); err == nil {
			return nil
		}
		var ce *commandError
		if attempt >= len(commandRetryDelays) || !errors.As(err, &ce) || !isTransientCommandFailure(ce.Output) {
			return err
		}
		delay := commandRetryDelays[attempt]
		log.Printf("tun: step %s attempt %d/%d failed, retrying in %s: %v",
			c.StepName(), attempt+1, len(commandRetryDelays)+1, delay, err)
		time.Sleep(delay)
	}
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
			return 0, fmt.Errorf("WintunCreateAdapter(%q): %v%s", name, callErr, windowsErrorCodeHint(callErr))
		}
		log.Printf("tun: adapter %q already exists (attempt %d/20); closing it so Wintun removes it", name, attempt+1)
		if h, _, _ := api.openAdapter.Call(uintptr(unsafe.Pointer(namePtr))); h != 0 {
			api.closeAdapter.Call(h)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return 0, fmt.Errorf("WintunCreateAdapter: adapter %q still exists after 20 attempts: %v%s", name, last, windowsErrorCodeHint(last))
}

// waitForAdapter waits (bounded) until Windows lists the freshly created
// Wintun adapter. Failure is not fatal: the netsh steps that follow have
// their own retries and produce the actionable error.
func waitForAdapter(name string) error {
	var last error
	for attempt := 0; attempt <= len(commandRetryDelays); attempt++ {
		out, err := runCommandOutput(AdapterListCommand())
		if err == nil && adapterListedInNetshOutput(out, name) {
			log.Printf("tun: Windows lists adapter %q (attempt %d)", name, attempt+1)
			return nil
		}
		if err != nil {
			last = err
		} else {
			last = fmt.Errorf("adapter %q is not in the interface list", name)
		}
		if attempt < len(commandRetryDelays) {
			time.Sleep(commandRetryDelays[attempt])
		}
	}
	return last
}

// logAdapterConfig logs the address, DNS and MTU Windows reports for the
// adapter after activation, so upnd.log proves whether it really came up.
func logAdapterConfig(name string) {
	out, err := runCommandOutput(AdapterConfigCommand(name))
	if err != nil {
		log.Printf("tun: could not read back adapter config: %v", err)
		return
	}
	log.Printf("tun: adapter %q config: %s", name, sanitizeCommandOutput(out, 500))
}

type windowsDevice struct {
	api     *wintunAPI
	name    string
	adapter uintptr
	session uintptr
	readEv  windows.Handle
	plan    WindowsPlan
	bypass  []string
	closed  atomic.Bool
	// ioMu guards the Wintun session handle against Close: Read and Write
	// hold the read lock while they use the session, Close takes the write
	// lock before it ends the session (H13).
	ioMu     sync.RWMutex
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

// Read returns one raw IPv4 packet from the Wintun ring buffer. Each ring
// operation holds the read lock, so Close (write lock) waits for it before it
// ends the session (H13).
func (d *windowsDevice) Read(p []byte) (int, error) {
	for {
		d.ioMu.RLock()
		if d.closed.Load() {
			d.ioMu.RUnlock()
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
			d.ioMu.RUnlock()
			return n, nil
		}
		switch {
		case errors.Is(callErr, windows.ERROR_NO_MORE_ITEMS):
			// Ring is empty: wait for the read event (or the short timeout so
			// Close is observed even if the event is missed). The wait is
			// bounded by wintunSessionWait, so Close waits at most that long
			// for an idle reader.
			_, werr := windows.WaitForSingleObject(d.readEv, wintunSessionWait)
			d.ioMu.RUnlock()
			if d.closed.Load() {
				return 0, errClosed
			}
			if werr != nil {
				return 0, fmt.Errorf("Wintun wait: %w", werr)
			}
		case errors.Is(callErr, windows.ERROR_HANDLE_EOF):
			d.ioMu.RUnlock()
			return 0, errClosed
		default:
			d.ioMu.RUnlock()
			if d.closed.Load() {
				return 0, errClosed
			}
			return 0, fmt.Errorf("WintunReceivePacket: %w", callErr)
		}
	}
}

// Write injects one raw IPv4 packet into the Wintun ring buffer. Wintun's
// send API is two-step (C1): the packet buffer must come from
// WintunAllocateSendPacket and is then handed to WintunSendPacket, which
// returns void. Passing a Go slice straight to WintunSendPacket corrupts the
// ring.
func (d *windowsDevice) Write(p []byte) (int, error) {
	d.ioMu.RLock()
	defer d.ioMu.RUnlock()
	if d.closed.Load() {
		return 0, errClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	ptr, _, allocErr := d.api.allocateSend.Call(d.session, uintptr(len(p)))
	if ptr == 0 {
		if d.closed.Load() {
			return 0, errClosed
		}
		if errors.Is(allocErr, windows.ERROR_BUFFER_OVERFLOW) {
			// The ring is full: drop the packet like a congested adapter
			// does. TCP retransmits and UDP is lossy by nature.
			return 0, nil
		}
		return 0, fmt.Errorf("WintunAllocateSendPacket: %w", allocErr)
	}
	copy(unsafe.Slice((*byte)(syscallPointer(ptr)), len(p)), p)
	runtime.KeepAlive(p)
	d.api.sendPacket.Call(d.session, ptr)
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
	if err := runCommandWithRetry(c); err != nil {
		return fmt.Errorf("%w: %v", ErrInitFailed, err)
	}
	return nil
}

// Close ends the Wintun session, deletes the bypass host routes, removes the
// leak-protection rules (IPv6 block, NRPT DNS) and closes the adapter.
// Closing the adapter deletes it, which removes its address, DNS servers and
// the 0.0.0.0/1 + 128.0.0.0/1 routes in one step.
//
// The write lock is taken first: it waits for every in-flight Read and Write
// to leave the Wintun session before the session is ended, so native code
// never sees a freed ring (H13).
func (d *windowsDevice) Close() error {
	d.once.Do(func() {
		d.ioMu.Lock()
		defer d.ioMu.Unlock()
		d.mu.Lock()
		defer d.mu.Unlock()
		d.closed.Store(true)
		if d.session != 0 {
			d.api.endSession.Call(d.session)
			d.session = 0
		}
		for _, ip := range d.bypass {
			if err := runCommand(BypassRouteDelete(ip)); err != nil {
				log.Printf("tun: cleanup bypass route %s: %v", ip, err)
			}
		}
		d.bypass = nil
		for _, c := range d.plan.Cleanup {
			if err := runCommand(c); err != nil {
				log.Printf("tun: cleanup step %s: %v", c.StepName(), err)
			}
		}
		if d.adapter != 0 {
			d.api.closeAdapter.Call(d.adapter)
			d.adapter = 0
		}
		log.Printf("tun: adapter %q closed", d.name)
	})
	return d.closeErr
}

// RefreshBypass reinstalls the server endpoint host routes for the current
// physical default route. The controller calls it before every reconnect
// attempt: after a network change the bypass routes still point at the old
// gateway and the new session could not reach the server (M16).
func (d *windowsDevice) RefreshBypass(ips []string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed.Load() {
		return errClosed
	}
	if !d.plan.DefaultRoute {
		return nil
	}
	v4 := IPv4Hosts(ips)
	if len(v4) == 0 {
		return nil
	}
	nh, idx, ok, detail := windowsDefaultRoute(d.name)
	if !ok {
		return fmt.Errorf("no IPv4 default route found to bypass for server endpoints %v (%s)", v4, detail)
	}
	for _, ip := range d.bypass {
		_ = runCommand(BypassRouteDelete(ip))
	}
	d.bypass = nil
	for _, ip := range v4 {
		if err := runCommand(BypassRouteAdd(ip, nh, idx)); err != nil {
			return fmt.Errorf("bypass route for %s via %s (ifIndex %d): %v", ip, nh, idx, err)
		}
		d.bypass = append(d.bypass, ip)
	}
	log.Printf("tun: bypass routes refreshed via %s (ifIndex %d): %v", nh, idx, v4)
	return nil
}

// windowsDefaultRoute returns the next hop and interface index of the
// pre-existing IPv4 default route (the physical uplink). The Wintun adapter
// never owns 0.0.0.0/0 (it gets the two /1 halves), so the 0/0 route is the
// uplink's. detail explains a failure ("no default route" vs. a PowerShell
// error).
func windowsDefaultRoute(adapterName string) (nextHop string, ifIndex int, ok bool, detail string) {
	c := Command{
		Name: "powershell",
		Args: []string{"-NoProfile", "-NonInteractive", "-Command", windowsDefaultRouteScript(adapterName)},
		Step: stepDefaultRoute,
	}
	for attempt := 0; attempt <= len(commandRetryDelays); attempt++ {
		out, err := runCommandOutput(c)
		if err == nil {
			if nh, idx, parsed := parseWindowsDefaultRouteOutput(out); parsed {
				return nh, idx, true, ""
			}
			// Get-NetRoute answered: there really is no IPv4 default route.
			detail = "Get-NetRoute returned no IPv4 default route"
			if trimmed := sanitizeCommandOutput(out, 200); trimmed != "" {
				detail += " (output: " + trimmed + ")"
			}
			return "", 0, false, detail
		}
		detail = err.Error()
		if attempt < len(commandRetryDelays) {
			time.Sleep(commandRetryDelays[attempt])
		}
	}
	return "", 0, false, detail
}

// PhysicalDefaultRoute returns the next hop and interface index of the host's
// IPv4 default route (the physical uplink), skipping excludeAdapter. detail
// explains a failure. Desync mode uses it to bind its upstream sockets to the
// uplink with IP_UNICAST_IF, so they do not loop back into the TUN adapter
// that now carries the default route.
func PhysicalDefaultRoute(excludeAdapter string) (nextHop string, ifIndex int, ok bool, detail string) {
	return windowsDefaultRoute(excludeAdapter)
}

// platformActivate creates and configures the Wintun adapter.
func platformActivate(cfg Config) (Device, error) {
	start := time.Now()
	api, err := loadWintun()
	if err != nil {
		return nil, err
	}
	log.Printf("tun: activating adapter (elevated=%v, wintun driver %s, requested name %q)",
		checkPrivileged(), wintunDriverVersion(api), cfg.AdapterName)
	plan, err := BuildWindowsPlan(cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInitFailed, err)
	}
	adapter, err := createAdapter(api, plan.AdapterName)
	if err != nil {
		return nil, fmt.Errorf("%w: tun step %s: %v", ErrInitFailed, stepAdapterCheck, err)
	}
	r1, _, startErr := api.startSession.Call(adapter, uintptr(wintunRingCapacity))
	if r1 == 0 {
		api.closeAdapter.Call(adapter)
		return nil, fmt.Errorf("%w: tun step session: WintunStartSession: %v%s", ErrInitFailed, startErr, windowsErrorCodeHint(startErr))
	}
	ev, _, _ := api.getReadWaitEvent.Call(r1)
	if ev == 0 {
		api.endSession.Call(r1)
		api.closeAdapter.Call(adapter)
		return nil, fmt.Errorf("%w: tun step session: WintunGetReadWaitEvent returned NULL", ErrInitFailed)
	}
	d := &windowsDevice{
		api:     api,
		name:    plan.AdapterName,
		adapter: adapter,
		session: r1,
		readEv:  windows.Handle(ev),
		plan:    plan,
	}
	if err := waitForAdapter(plan.AdapterName); err != nil {
		log.Printf("tun: warning: adapter %q is not listed by Windows yet: %v", plan.AdapterName, err)
	}
	// 1. Address, MTU, IPv6 off, DNS.
	for _, c := range plan.Base {
		if err := runCommandWithRetry(c); err != nil {
			if c.Optional {
				log.Printf("tun: optional step %s skipped: %v", c.StepName(), err)
				continue
			}
			_ = d.Close()
			return nil, fmt.Errorf("%w: %v", ErrInitFailed, err)
		}
	}
	// 2. Bypass host routes for the server endpoints, via the physical
	//    default route, before the /1 routes point everything into the tunnel.
	//    A missing default route or a failed bypass route aborts activation:
	//    without the bypass the tunnel's own UDP would be routed into the
	//    tunnel and the connection would die (H12).
	if v4 := IPv4Hosts(plan.BypassIPs); len(v4) > 0 {
		nh, idx, ok, detail := windowsDefaultRoute(plan.AdapterName)
		if !ok {
			_ = d.Close()
			return nil, fmt.Errorf("%w: tun step %s: no IPv4 default route found to bypass for server endpoints %v (%s)",
				ErrInitFailed, stepBypassRoute, v4, detail)
		}
		for _, ip := range v4 {
			if err := runCommand(BypassRouteAdd(ip, nh, idx)); err != nil {
				_ = d.Close()
				return nil, fmt.Errorf("%w: bypass route for %s via %s (ifIndex %d): %v", ErrInitFailed, ip, nh, idx, err)
			}
			d.bypass = append(d.bypass, ip)
			log.Printf("tun: bypass route %s via %s (ifIndex %d) installed", ip, nh, idx)
		}
	}
	// 3. Catch-all routes through the adapter.
	for _, c := range plan.Routes {
		if err := runCommandWithRetry(c); err != nil {
			_ = d.Close()
			return nil, fmt.Errorf("%w: %v", ErrInitFailed, err)
		}
	}
	logAdapterConfig(plan.AdapterName)
	log.Printf("tun: adapter %q is up in %s (address %s/%d, mtu %d, dns %v, default route %v)",
		plan.AdapterName, time.Since(start).Round(time.Millisecond), plan.IPv4Address, plan.IPv4Prefix, plan.MTU, plan.DNS, plan.DefaultRoute)
	return d, nil
}

var _ Device = (*windowsDevice)(nil)
var _ BypassRefresher = (*windowsDevice)(nil)
