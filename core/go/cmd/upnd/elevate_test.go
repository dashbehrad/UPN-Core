package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestElevateArgsCarryInvokingUsersIPCPaths(t *testing.T) {
	got := elevateArgs(elevateOptions{
		SocketPath: `\\.\pipe\upn-core-v1`,
		TokenPath:  `C:\Users\Behrad Mirzaei\AppData\Local\UPN\upn-ipc.token`,
		PortFile:   `C:\Users\Behrad Mirzaei\AppData\Local\UPN\ipc-port`,
	})
	want := `--socket \\.\pipe\upn-core-v1` +
		` --token-file "C:\Users\Behrad Mirzaei\AppData\Local\UPN\upn-ipc.token"` +
		` --ipc-port-file "C:\Users\Behrad Mirzaei\AppData\Local\UPN\ipc-port"`
	if got != want {
		t.Errorf("elevateArgs =\n  %s\nwant\n  %s", got, want)
	}
	// No port file (Linux defaults, or Windows before the loopback listener
	// path is overridden): the flag is omitted, not passed empty.
	got = elevateArgs(elevateOptions{SocketPath: "/run/upn/upnd.sock", TokenPath: "/run/upn/upn-ipc.token"})
	want = `--socket /run/upn/upnd.sock --token-file /run/upn/upn-ipc.token`
	if got != want {
		t.Errorf("elevateArgs without port file = %q, want %q", got, want)
	}
}

func TestQuoteWindowsArg(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"", `""`},
		{"plain", "plain"},
		{`\\.\pipe\upn-core-v1`, `\\.\pipe\upn-core-v1`},
		{`C:\Program Files\UPN\upnd.exe`, `"C:\Program Files\UPN\upnd.exe"`},
		{`C:\Users\A B\UPN\`, `"C:\Users\A B\UPN\\"`},
		{`say "hi"`, `"say \"hi\""`},
		{`a\"b`, `"a\\\"b"`},
		{"tab\there", "\"tab\there\""},
	}
	for _, c := range cases {
		if got := quoteWindowsArg(c.in); got != c.want {
			t.Errorf("quoteWindowsArg(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// M21: the installer used to start upnd with runasoriginaluser, so a normal
// install never had the administrator rights Wintun needs.
func TestInstallerStartsDaemonElevated(t *testing.T) {
	path := filepath.Join("..", "..", "..", "..", "packaging", "windows", "upn.iss")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("installer script not available: %v", err)
	}
	var line string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, `Filename: "{app}\upnd.exe"`) {
			line = l
			break
		}
	}
	if line == "" {
		t.Fatal("upn.iss has no [Run] entry for upnd.exe")
	}
	if strings.Contains(line, "runasoriginaluser") {
		t.Errorf("upnd must not be started with runasoriginaluser: Windows TUN mode needs an elevated daemon (M21): %s", line)
	}
	if strings.Contains(line, "postinstall") {
		t.Errorf("upnd should start on every install, not only postinstall: %s", line)
	}
}

// The desktop app respawns upnd every few seconds while the core is not
// reachable: a UAC request started recently must suppress further prompts.
func TestElevationInFlight(t *testing.T) {
	now := time.Date(2026, 12, 31, 19, 0, 0, 0, time.UTC)
	if elevationInFlight(time.Time{}, now, elevatePromptCooldown) {
		t.Error("no previous attempt must not count as in flight")
	}
	if !elevationInFlight(now.Add(-5*time.Second), now, elevatePromptCooldown) {
		t.Error("an attempt 5s ago is still in flight")
	}
	if elevationInFlight(now.Add(-elevatePromptCooldown), now, elevatePromptCooldown) {
		t.Error("an attempt exactly at the cooldown boundary is no longer in flight")
	}
	if elevationInFlight(now.Add(time.Minute), now, elevatePromptCooldown) {
		t.Error("a timestamp in the future must not suppress prompts forever")
	}
	if elevationInFlight(now, now, 0) {
		t.Error("a zero cooldown disables suppression")
	}
}

// A TUN activation that failed only because upnd is not elevated is what
// triggers the extra UAC request; any other fallback must not.
func TestTunNeedsElevation(t *testing.T) {
	yes := []string{
		"tun_unavailable: administrator or root privileges required for TUN mode: run upnd as administrator (accept the UAC prompt)",
		"TUN_UNAVAILABLE: Privileges required",
	}
	for _, reason := range yes {
		if !tunNeedsElevation(reason) {
			t.Errorf("tunNeedsElevation(%q) = false, want true", reason)
		}
	}
	no := []string{
		"",
		"tun_unavailable: wintun driver not found: wintun.dll not found next to upnd.exe",
		"tun_unavailable: TUN initialization failed: tun step address: netsh failed: exit status 1",
		"system_proxy_unsupported: local proxy only at 127.0.0.1:1234",
	}
	for _, reason := range no {
		if tunNeedsElevation(reason) {
			t.Errorf("tunNeedsElevation(%q) = true, want false", reason)
		}
	}
}

func TestElevationHint(t *testing.T) {
	if got := elevationHint(1223); !strings.Contains(got, "cancelled") {
		t.Errorf("elevationHint(ERROR_CANCELLED) = %q", got)
	}
	if got := elevationHint(5); !strings.Contains(got, "denied") {
		t.Errorf("elevationHint(ERROR_ACCESS_DENIED) = %q", got)
	}
	if got := elevationHint(2); !strings.Contains(got, "not be found") {
		t.Errorf("elevationHint(ERROR_FILE_NOT_FOUND) = %q", got)
	}
	if got := elevationHint(9999); got != "" {
		t.Errorf("elevationHint(unknown) = %q, want empty", got)
	}
}
