package tunnel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// funcBody returns the source of one top-level function (from its "func "
// line to the closing brace in column 0). The Windows tunnel cannot be
// executed on Linux, so tests that guard a Windows-only calling contract read
// tunnel_windows.go itself.
func funcBody(t *testing.T, src, signature string) string {
	t.Helper()
	i := strings.Index(src, signature)
	if i < 0 {
		t.Fatalf("tunnel_windows.go: %s not found", signature)
	}
	rest := src[i:]
	j := strings.Index(rest, "\n}\n")
	if j < 0 {
		t.Fatalf("tunnel_windows.go: end of %s not found", signature)
	}
	return rest[:j+3]
}

func windowsSource(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("tunnel_windows.go")
	if err != nil {
		t.Fatalf("read tunnel_windows.go: %v", err)
	}
	return string(b)
}

// C1: WintunSendPacket only accepts a buffer from WintunAllocateSendPacket and
// returns void. The old Write passed &p[0] straight to WintunSendPacket.
func TestWintunExportsMatchWindowsLoader(t *testing.T) {
	src := windowsSource(t)
	for _, name := range wintunRequiredExports {
		if !strings.Contains(src, `"`+name+`"`) {
			t.Errorf("tunnel_windows.go never resolves %s", name)
		}
	}
	found := false
	for _, name := range wintunRequiredExports {
		if name == "WintunAllocateSendPacket" {
			found = true
		}
	}
	if !found {
		t.Fatal("wintunRequiredExports must list WintunAllocateSendPacket")
	}
}

func TestWintunWriteAllocatesSendPacket(t *testing.T) {
	body := funcBody(t, windowsSource(t), "func (d *windowsDevice) Write(")
	if strings.Contains(body, "&p[0]") {
		t.Error("Write passes a Go slice to WintunSendPacket; Wintun requires a buffer from WintunAllocateSendPacket (C1)")
	}
	alloc := strings.Index(body, "allocateSend.Call")
	send := strings.Index(body, "sendPacket.Call")
	if alloc < 0 || send < 0 {
		t.Fatalf("Write must call allocateSend and sendPacket:\n%s", body)
	}
	if alloc > send {
		t.Error("Write must allocate the Wintun packet before sending it")
	}
	if !strings.Contains(body, "copy(") {
		t.Error("Write must copy the packet into the Wintun buffer")
	}
	if !strings.Contains(body, "ERROR_BUFFER_OVERFLOW") {
		t.Error("Write must treat a full ring (ERROR_BUFFER_OVERFLOW) as a dropped packet")
	}
	if strings.Contains(body, "WintunSendPacket: %w") {
		t.Error("WintunSendPacket returns void; its result must not be inspected")
	}
}

// H13: Close ends the Wintun session and closes the adapter; Read/Write must
// not be inside the session at the same time.
func TestWindowsDeviceIOIsSerialisedWithClose(t *testing.T) {
	src := windowsSource(t)
	read := funcBody(t, src, "func (d *windowsDevice) Read(")
	write := funcBody(t, src, "func (d *windowsDevice) Write(")
	closeBody := funcBody(t, src, "func (d *windowsDevice) Close(")
	if !strings.Contains(read, "d.ioMu.RLock()") || !strings.Contains(read, "d.ioMu.RUnlock()") {
		t.Error("Read must hold the read lock while it uses the session")
	}
	if !strings.Contains(write, "d.ioMu.RLock()") || !strings.Contains(write, "defer d.ioMu.RUnlock()") {
		t.Error("Write must hold the read lock while it uses the session")
	}
	lock := strings.Index(closeBody, "d.ioMu.Lock()")
	end := strings.Index(closeBody, "endSession.Call")
	adapter := strings.Index(closeBody, "closeAdapter.Call")
	if lock < 0 || end < 0 || adapter < 0 {
		t.Fatalf("Close must take the write lock and end the session:\n%s", closeBody)
	}
	if lock > end || lock > adapter {
		t.Error("Close must take the write lock before ending the session and closing the adapter")
	}
}

// M13: wintun.dll must only be loaded by full path from the executable's
// directory or the installer directory, never from the working directory.
func TestWintunDLLSearchPathsAreAbsolute(t *testing.T) {
	exe := filepath.Join(string(filepath.Separator)+"opt", "upn", "upnd.exe")
	paths := wintunDLLPaths(exe)
	wantFirst := filepath.Join(string(filepath.Separator)+"opt", "upn", "wintun.dll")
	if len(paths) != 2 {
		t.Fatalf("wintunDLLPaths = %v, want 2 entries (exe dir + Program Files)", paths)
	}
	if paths[0] != wantFirst {
		t.Errorf("first candidate = %q, want %q", paths[0], wantFirst)
	}
	if paths[1] != `C:\Program Files\UPN\wintun.dll` {
		t.Errorf("second candidate = %q", paths[1])
	}
	for _, p := range paths {
		if p == "wintun.dll" || p == `.\wintun.dll` || !filepath.IsAbs(p) && !strings.HasPrefix(p, `C:\`) {
			t.Errorf("candidate %q is not an absolute path", p)
		}
	}
	wd, err := os.Getwd()
	if err == nil {
		for _, p := range paths {
			if strings.HasPrefix(strings.ToLower(p), strings.ToLower(wd)+string(filepath.Separator)) {
				t.Errorf("candidate %q is inside the working directory %q", p, wd)
			}
		}
	}
	// Without an executable path only the installer location remains.
	if got := wintunDLLPaths(""); len(got) != 1 || got[0] != `C:\Program Files\UPN\wintun.dll` {
		t.Errorf("wintunDLLPaths(\"\") = %v", got)
	}
	src := windowsSource(t)
	if strings.Contains(src, "os.Getwd()") {
		t.Error("tunnel_windows.go must not search the working directory for wintun.dll")
	}
	if strings.Contains(src, `"wintun.dll"`) {
		t.Error("tunnel_windows.go must not pass a bare file name to LoadDLL")
	}
}

// H12 (Windows): on-link defaults (NextHop 0.0.0.0, PPPoE and mobile
// broadband) must be accepted as the bypass next hop.
func TestParseWindowsDefaultRouteOutput(t *testing.T) {
	nh, idx, ok := parseWindowsDefaultRouteOutput("0.0.0.0|14\r\n")
	if !ok || nh != "0.0.0.0" || idx != 14 {
		t.Errorf("on-link default: got (%q, %d, %v), want (0.0.0.0, 14, true)", nh, idx, ok)
	}
	nh, idx, ok = parseWindowsDefaultRouteOutput("192.168.1.1|12\n")
	if !ok || nh != "192.168.1.1" || idx != 12 {
		t.Errorf("gateway default: got (%q, %d, %v)", nh, idx, ok)
	}
	for _, bad := range []string{"", "garbage", "192.168.1.1", "192.168.1.1|0", "192.168.1.1|abc", "fd00::1|3", "|5"} {
		if _, _, ok := parseWindowsDefaultRouteOutput(bad); ok {
			t.Errorf("parseWindowsDefaultRouteOutput(%q) should fail", bad)
		}
	}
}

func TestWindowsDefaultRouteScriptAcceptsOnLinkDefault(t *testing.T) {
	script := windowsDefaultRouteScript("UPN's")
	if strings.Contains(script, "NextHop -ne") || strings.Contains(script, "NextHop -eq") {
		t.Errorf("script must not filter on NextHop: on-link defaults have NextHop 0.0.0.0 (H12)\n%s", script)
	}
	if !strings.Contains(script, `$_.InterfaceAlias -ne 'UPN''s'`) {
		t.Errorf("script must exclude the tunnel adapter (and escape quotes):\n%s", script)
	}
}

// H9 and H10 (Windows): IPv6 is blocked and every DNS query is pinned to the
// tunnel resolvers while the tunnel owns the default route; both are removed
// again in Cleanup.
func TestBuildWindowsPlanBlocksLeaks(t *testing.T) {
	p, err := BuildWindowsPlan(Config{
		IPv4CIDR:     "10.88.0.7/24",
		MTU:          1100,
		Gateway:      "10.88.0.1",
		DNS:          []string{"10.88.0.1", "1.1.1.1"},
		DefaultRoute: true,
	})
	if err != nil {
		t.Fatalf("BuildWindowsPlan: %v", err)
	}
	all := planCommands(p)
	var cleanup strings.Builder
	for _, c := range p.Cleanup {
		cleanup.WriteString(c.String())
		cleanup.WriteString("\n")
	}
	cl := cleanup.String()

	// Windows Firewall rejects "::/0" for -RemoteAddress ("One or more of the
	// address prefixes is invalid"); the rule must name global unicast space.
	if !strings.Contains(all, `New-NetFirewallRule -DisplayName 'UPN-Block-IPv6' -Direction Outbound -Action Block -Protocol Any -RemoteAddress '2000::/3' -Profile Any`) {
		t.Errorf("plan must block outbound IPv6 with a firewall rule (H9):\n%s", all)
	}
	if strings.Contains(all, "-RemoteAddress ::/0") || strings.Contains(all, "-RemoteAddress '::/0'") {
		t.Errorf("IPv6 block rule must not use ::/0: Windows Firewall rejects it (H9):\n%s", all)
	}
	if !strings.Contains(cl, `Remove-NetFirewallRule -DisplayName 'UPN-Block-IPv6'`) {
		t.Errorf("cleanup must remove the IPv6 block rule (H9):\n%s", cl)
	}
	if !strings.Contains(all, `Add-DnsClientNrptRule -Namespace '.' -NameServers '10.88.0.1','1.1.1.1' -Comment 'UPN tunnel DNS'`) {
		t.Errorf("plan must pin all DNS queries to the tunnel resolvers with an NRPT rule (H10):\n%s", all)
	}
	if !strings.Contains(cl, `Remove-DnsClientNrptRule`) || !strings.Contains(cl, `Comment -eq 'UPN tunnel DNS'`) {
		t.Errorf("cleanup must remove the NRPT rule (H10):\n%s", cl)
	}
	// Both leak-protection steps are mandatory: a failure aborts activation
	// instead of leaving IPv6 or DNS outside the tunnel.
	for _, c := range p.Base {
		s := c.String()
		if strings.Contains(s, "UPN-Block-IPv6") || strings.Contains(s, "NrptRule") {
			if c.Optional {
				t.Errorf("leak-protection step must not be optional: %s", s)
			}
		}
	}
	// Base runs leak protection before the catch-all routes.
	fwIdx, routeIdx := -1, -1
	for i, c := range p.Base {
		if strings.Contains(c.String(), "UPN-Block-IPv6") && fwIdx < 0 {
			fwIdx = i
		}
	}
	for i, c := range p.Routes {
		if strings.Contains(c.String(), "0.0.0.0/1") {
			routeIdx = i
		}
	}
	if fwIdx < 0 || routeIdx < 0 {
		t.Fatalf("expected firewall rule in Base (%d) and catch-all route in Routes (%d)", fwIdx, routeIdx)
	}

	// Host-only (lab) plans neither take the default route nor block IPv6/DNS.
	host, err := BuildWindowsPlan(Config{IPv4CIDR: "10.88.0.3/24", MTU: 1100, DefaultRoute: false, DNS: []string{"10.88.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if s := planCommands(host); strings.Contains(s, "NetFirewallRule") || strings.Contains(s, "NrptRule") {
		t.Errorf("host-only plan must not install leak-protection rules:\n%s", s)
	}
	if len(host.Cleanup) != 0 {
		t.Errorf("host-only plan must not need cleanup commands: %v", host.Cleanup)
	}

	// No DNS servers: no NRPT rule (the firewall block still applies).
	noDNS, err := BuildWindowsPlan(Config{IPv4CIDR: "10.88.0.7/24", MTU: 1100, DefaultRoute: true})
	if err != nil {
		t.Fatal(err)
	}
	if s := planCommands(noDNS); strings.Contains(s, "NrptRule") {
		t.Errorf("plan without DNS servers must not add an NRPT rule:\n%s", s)
	}
}

func TestIPv4Hosts(t *testing.T) {
	got := IPv4Hosts([]string{"203.0.113.5", " fd00::1 ", "203.0.113.5", "", "garbage", "198.51.100.7", " 198.51.100.7 "})
	want := []string{"203.0.113.5", "198.51.100.7"}
	if len(got) != len(want) {
		t.Fatalf("IPv4Hosts = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("IPv4Hosts[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

// H12 (Windows): bypass route failures must abort activation, not be ignored.
func TestWindowsActivateAbortsOnBypassFailure(t *testing.T) {
	body := funcBody(t, windowsSource(t), "func platformActivate(")
	i := strings.Index(body, "IPv4Hosts(plan.BypassIPs)")
	if i < 0 {
		t.Fatal("platformActivate must install bypass routes for the IPv4 server endpoints")
	}
	seg := body[i:]
	if !strings.Contains(seg, "if !ok {") || !strings.Contains(seg, "ErrInitFailed") {
		t.Error("platformActivate must abort when no default route is found for the bypass (H12)")
	}
	if !strings.Contains(seg, "if err := runCommand(BypassRouteAdd(ip, nh, idx)); err != nil {") {
		t.Error("platformActivate must abort when a bypass route cannot be added (H12)")
	}
	if strings.Contains(seg, "err == nil {") {
		t.Error("platformActivate must not ignore bypass route failures (H12)")
	}
}
