package tunnel

import (
	"errors"
	"strings"
	"syscall"
	"testing"
)

func TestWindowsToolPath(t *testing.T) {
	cases := []struct {
		name, root, want string
		ok               bool
	}{
		{"netsh", `C:\Windows`, `C:\Windows\System32\netsh.exe`, true},
		{"netsh.exe", `C:\Windows\`, `C:\Windows\System32\netsh.exe`, true},
		{"route.exe", `D:\WinNT`, `D:\WinNT\System32\route.exe`, true},
		{"route", `C:\Windows`, `C:\Windows\System32\route.exe`, true},
		{"powershell", `C:\Windows`, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, true},
		{"powershell.exe", ` C:\Windows `, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, true},
		// %SystemRoot% missing: the standard Windows directory is used.
		{"netsh", "", `C:\Windows\System32\netsh.exe`, true},
		{"ipconfig", `C:\Windows`, "", false},
		{"", `C:\Windows`, "", false},
	}
	for _, c := range cases {
		got, ok := windowsToolPath(c.name, c.root)
		if ok != c.ok || got != c.want {
			t.Errorf("windowsToolPath(%q, %q) = (%q, %v), want (%q, %v)", c.name, c.root, got, ok, c.want, c.ok)
		}
	}
}

// Every plan command must say which activation step it belongs to, so a
// failure is reported as "tun step <name>: ..." instead of a bare netsh error.
func TestPlanCommandsCarryStepNames(t *testing.T) {
	p, err := BuildWindowsPlan(Config{
		IPv4CIDR:     "10.88.0.7/24",
		MTU:          1100,
		Gateway:      "10.88.0.1",
		DNS:          []string{"10.88.0.1", "1.1.1.1"},
		DefaultRoute: true,
		BypassIPs:    []string{"203.0.113.5"},
	})
	if err != nil {
		t.Fatalf("BuildWindowsPlan: %v", err)
	}
	for _, c := range append(append(append([]Command{}, p.Base...), p.Routes...), p.Cleanup...) {
		if c.Step == "" {
			t.Errorf("command has no step: %s", c.String())
		}
	}
	if p.Base[0].StepName() != stepAddress {
		t.Errorf("first Base step = %q, want %q", p.Base[0].StepName(), stepAddress)
	}
	if p.Routes[0].StepName() != stepRoute {
		t.Errorf("route step = %q, want %q", p.Routes[0].StepName(), stepRoute)
	}
	if got := BypassRouteAdd("203.0.113.5", "192.168.1.1", 12).StepName(); got != stepBypassRoute {
		t.Errorf("bypass add step = %q, want %q", got, stepBypassRoute)
	}
	if got := BypassRouteDelete("203.0.113.5").StepName(); got != stepBypassRoute {
		t.Errorf("bypass delete step = %q, want %q", got, stepBypassRoute)
	}
	rc, err := p.ReconfigureCommand("10.88.0.9/24")
	if err != nil {
		t.Fatal(err)
	}
	if rc.StepName() != stepAddress {
		t.Errorf("reconfigure step = %q, want %q", rc.StepName(), stepAddress)
	}
	if got := AdapterListCommand().StepName(); got != stepAdapterCheck {
		t.Errorf("adapter list step = %q, want %q", got, stepAdapterCheck)
	}
	// A command built without a step falls back to the tool name.
	if got := (Command{Name: "netsh"}).StepName(); got != "netsh" {
		t.Errorf("fallback step = %q, want netsh", got)
	}
	// The leak-protection steps keep their own labels.
	var sawBlock, sawNRPT bool
	for _, c := range p.Base {
		switch c.StepName() {
		case stepIPv6Block:
			sawBlock = true
		case stepNRPT:
			sawNRPT = true
		}
	}
	if !sawBlock || !sawNRPT {
		t.Errorf("leak-protection steps missing: ipv6-block=%v nrpt=%v", sawBlock, sawNRPT)
	}
}

func TestAdapterListedInNetshOutput(t *testing.T) {
	out := "Admin State    State          Type             Interface Name\r\n" +
		"Enabled        Connected      Dedicated        Wi-Fi\r\n" +
		"Enabled        Connected      Dedicated        UPN\r\n"
	if !adapterListedInNetshOutput(out, "UPN") {
		t.Error("UPN should be found in the netsh interface list")
	}
	if !adapterListedInNetshOutput(out, "upn") {
		t.Error("interface name match should be case-insensitive")
	}
	if adapterListedInNetshOutput(out, "UPN0") {
		t.Error("UPN0 is not listed")
	}
	if adapterListedInNetshOutput("There is no such interface.\n", "UPN") {
		t.Error("an error message must not match")
	}
	if adapterListedInNetshOutput("", "UPN") {
		t.Error("empty output must not match")
	}
}

func TestSanitizeCommandOutput(t *testing.T) {
	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"", 100, ""},
		{"  a\r\n\tb   c  ", 100, "a b c"},
		{"one\x00two", 100, "one two"},
		{"abcdefghij", 7, "abcd..."},
		{"abcdef", 6, "abcdef"},
		{"abcdefg", 6, "abc..."},
		{"abcdef", 3, "abc"},
		{"abcdef", 0, "abcdef"},
		// Non-English Windows console output is not UTF-8; it must stay printable.
		{"bad\xffbyte", 100, "bad?byte"},
	}
	for _, c := range cases {
		if got := sanitizeCommandOutput(c.in, c.max); got != c.want {
			t.Errorf("sanitizeCommandOutput(%q, %d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
}

func TestIsTransientCommandFailure(t *testing.T) {
	transient := []string{
		"",
		"The filename, directory name, or volume label syntax is incorrect.",
		"No more data is available.",
		"Element not found.",
		"The system cannot find the file specified.",
		"Get-NetAdapter : No MSFT_NetAdapter objects found with property 'Name' equal to 'UPN'.",
		"The dependency service or group failed to start.",
		"The RPC server is unavailable. (0x800706BA)",
		"The device is not ready.",
	}
	for _, out := range transient {
		if !isTransientCommandFailure(out) {
			t.Errorf("isTransientCommandFailure(%q) = false, want true", out)
		}
	}
	permanent := []string{
		"Access is denied.",
		"The requested operation requires elevation.",
		"New-NetFirewallRule : The term 'New-NetFirewallRule' is not recognized as the name of a cmdlet.",
		"The Windows Firewall service cannot be started.",
		"The parameter is incorrect.",
	}
	for _, out := range permanent {
		if isTransientCommandFailure(out) {
			t.Errorf("isTransientCommandFailure(%q) = true, want false", out)
		}
	}
}

func TestWindowsErrorHint(t *testing.T) {
	cases := []struct {
		step, output, errText, want string
	}{
		{stepAddress, "Access is denied.", "exit status 1", "administrator"},
		{stepNRPT, "The requested operation requires elevation.", "exit status 1", "administrator"},
		{stepAddress, "The filename, directory name, or volume label syntax is incorrect.", "exit status 1", "not ready"},
		{stepRoute, "Element not found.", "exit status 1", "not ready"},
		{stepIPv6Block, "New-NetFirewallRule : The term 'New-NetFirewallRule' is not recognized as the name of a cmdlet.", "exit status 1", "Firewall PowerShell module"},
		{stepNRPT, "Add-DnsClientNrptRule : The term 'Add-DnsClientNrptRule' is not recognized", "exit status 1", "DNS Client PowerShell module"},
		{stepIPv6Block, "The Windows Firewall service cannot be started.", "exit status 1", "MpsSvc"},
		{stepDefaultRoute, "", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe not found: Windows PowerShell 5.1 is required", "PowerShell 5.1"},
		// A route-table step must not be blamed on the adapter.
		{stepBypassRoute, "The system cannot find the file specified.", "exit status 1", ""},
		{stepAddress, "something unexpected", "exit status 1", ""},
	}
	for _, c := range cases {
		got := windowsErrorHint(c.step, c.output, c.errText)
		if c.want == "" {
			if got != "" {
				t.Errorf("windowsErrorHint(%q, %q) = %q, want no hint", c.step, c.output, got)
			}
			continue
		}
		if !strings.Contains(got, c.want) {
			t.Errorf("windowsErrorHint(%q, %q) = %q, want it to mention %q", c.step, c.output, got, c.want)
		}
	}
}

func TestCommandErrorFormat(t *testing.T) {
	c := Command{Name: "netsh", Args: []string{"interface", "ipv4", "set", "address", "name=UPN"}, Step: stepAddress}
	err := &commandError{Cmd: c, Output: "Access is denied.", Err: errors.New("exit status 1")}
	msg := err.Error()
	if !strings.HasPrefix(msg, "tun step address: netsh failed: exit status 1: Access is denied.") {
		t.Errorf("commandError = %q", msg)
	}
	if !strings.Contains(msg, "(hint: ") || !strings.Contains(msg, "administrator") {
		t.Errorf("commandError should carry the elevation hint: %q", msg)
	}
	if strings.Contains(msg, "\n") {
		t.Errorf("commandError must be a single line: %q", msg)
	}
	if !errors.Is(err, err.Err) {
		t.Error("commandError must unwrap to the process error")
	}
	// No output, no hint: still names the step and the tool.
	err = &commandError{Cmd: Command{Name: "route.exe", Step: stepBypassRoute}, Err: errors.New("exit status 1")}
	msg = err.Error()
	if msg != "tun step bypass-route: route.exe failed: exit status 1" {
		t.Errorf("commandError without output = %q", msg)
	}
	// A tool that could not be started reports the same text once.
	err = &commandError{
		Cmd:    Command{Name: "powershell.exe", Step: stepDefaultRoute},
		Output: "powershell.exe not found: Windows PowerShell 5.1 is required",
		Err:    errors.New("powershell.exe not found: Windows PowerShell 5.1 is required"),
	}
	msg = err.Error()
	if strings.Count(msg, "not found") != 1 {
		t.Errorf("commandError repeated its detail: %q", msg)
	}
	if !strings.Contains(msg, "PowerShell 5.1") || !strings.Contains(msg, "(hint: ") {
		t.Errorf("commandError should keep the PowerShell hint: %q", msg)
	}
}

func TestWindowsErrorCodeHint(t *testing.T) {
	cases := map[uintptr]string{
		5:    "administrator",
		577:  "blocked",
		1275: "unloading",
		32:   "in use",
		87:   "invalid parameter",
		1058: "disabled",
	}
	for code, want := range cases {
		got := windowsErrorCodeHint(syscall.Errno(code))
		if !strings.Contains(got, want) {
			t.Errorf("windowsErrorCodeHint(%d) = %q, want it to mention %q", code, got, want)
		}
	}
	if got := windowsErrorCodeHint(syscall.Errno(9999)); got != "" {
		t.Errorf("unknown error code should have no hint, got %q", got)
	}
	if got := windowsErrorCodeHint(errors.New("plain error")); got != "" {
		t.Errorf("non-errno error should have no hint, got %q", got)
	}
}

// The Windows activation must go through the retrying, logging runner: the
// Wintun adapter is registered asynchronously, so a single failed netsh call
// right after creation used to abort activation (and delete the adapter).
func TestWindowsActivationRetriesAndLogsSteps(t *testing.T) {
	src := windowsSource(t)
	body := funcBody(t, src, "func platformActivate(")
	if !strings.Contains(body, "runCommandWithRetry(c)") {
		t.Error("platformActivate must run the Base/Routes steps through runCommandWithRetry")
	}
	if strings.Count(body, "runCommandWithRetry(c)") < 2 {
		t.Error("both the Base and the Routes loops must use runCommandWithRetry")
	}
	if !strings.Contains(body, "waitForAdapter(") {
		t.Error("platformActivate must wait for the adapter to be listed by Windows")
	}
	if !strings.Contains(body, "logAdapterConfig(") {
		t.Error("platformActivate must log the adapter config it ended up with")
	}
	run := funcBody(t, src, "func runCommandOutput(")
	if !strings.Contains(run, "log.Printf") {
		t.Error("runCommandOutput must log every step")
	}
	if !strings.Contains(run, "windowsToolPath") && !strings.Contains(run, "resolveTool(") {
		t.Error("runCommandOutput must resolve the tool to an absolute system path")
	}
	resolve := funcBody(t, src, "func resolveTool(")
	if !strings.Contains(resolve, `os.Getenv("SystemRoot")`) {
		t.Error("resolveTool must use %SystemRoot% instead of PATH")
	}
	if strings.Contains(src, `exec.CommandContext(ctx, "netsh"`) {
		t.Error("plan commands must not be run through a PATH lookup")
	}
}
