package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
