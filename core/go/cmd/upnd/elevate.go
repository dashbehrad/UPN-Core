package main

import (
	"strings"
	"time"
)

// elevatePromptCooldown is how long a recent UAC request suppresses further
// prompts. The desktop app respawns upnd every few seconds while the core is
// not reachable, so without this a pending UAC dialog would be followed by a
// new prompt for every spawn.
const elevatePromptCooldown = 30 * time.Second

// maxTunElevationAttempts bounds how many times an unelevated daemon asks for
// administrator rights after the user selected TUN mode and the activation
// failed only because of missing privileges.
const maxTunElevationAttempts = 2

// elevationInFlight reports whether a UAC request was started less than
// cooldown before now. lastAttempt is the zero time when no request was made.
func elevationInFlight(lastAttempt, now time.Time, cooldown time.Duration) bool {
	if lastAttempt.IsZero() || cooldown <= 0 {
		return false
	}
	d := now.Sub(lastAttempt)
	return d >= 0 && d < cooldown
}

// tunNeedsElevation reports whether a controller status fallback reason shows
// that the user asked for TUN mode and the activation failed only because upnd
// lacks administrator rights. The controller falls back to System Proxy on
// such a failure, so the fallback reason is what identifies the cause.
func tunNeedsElevation(fallbackReason string) bool {
	reason := strings.ToLower(fallbackReason)
	return strings.Contains(reason, "tun_unavailable") && strings.Contains(reason, "privileges")
}

// elevationHint explains a failed ShellExecute("runas") call, given the Win32
// error code. It returns "" for codes without specific advice.
func elevationHint(code uintptr) string {
	switch code {
	case 1223: // ERROR_CANCELLED
		return "the UAC prompt was cancelled: TUN mode needs administrator rights (start upnd as administrator, or accept the UAC prompt)"
	case 5: // ERROR_ACCESS_DENIED
		return "UAC elevation was denied: this account cannot approve administrator rights"
	case 2, 3: // ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND
		return "the upnd executable could not be found for elevation"
	}
	return ""
}

// elevateOptions are the IPC paths handed to the elevated Windows child.
// M21: upnd is started unelevated by the installer and by the desktop app,
// but Windows TUN mode needs administrator rights for the Wintun adapter, so
// on Windows it relaunches itself through UAC once (elevate_windows.go).
type elevateOptions struct {
	SocketPath string
	TokenPath  string
	PortFile   string
	NoElevate  bool
}

// elevateArgs builds the command line of the elevated child. It carries the
// original user's IPC socket/pipe, token file and loopback port file: when
// UAC elevates through a different administrator account the child's own
// %LOCALAPPDATA% belongs to that account, and the desktop app running as the
// invoking user would never find the token or port file.
func elevateArgs(o elevateOptions) string {
	args := []string{"--socket", o.SocketPath, "--token-file", o.TokenPath}
	if o.PortFile != "" {
		args = append(args, "--ipc-port-file", o.PortFile)
	}
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = quoteWindowsArg(a)
	}
	return strings.Join(quoted, " ")
}

// quoteWindowsArg quotes one argument for the CreateProcess command line that
// ShellExecute hands to the elevated process, following the standard Windows
// rules: an argument is quoted only when it is empty or contains whitespace
// or a quote, backslashes are literal except before a quote (doubled) and at
// the end of the argument (doubled).
func quoteWindowsArg(a string) string {
	if a != "" && !strings.ContainsAny(a, " \t\"") {
		return a
	}
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0
	for _, r := range a {
		if r == '\\' {
			slashes++
			continue
		}
		if r == '"' {
			b.WriteString(strings.Repeat(`\`, slashes*2+1))
			b.WriteByte('"')
		} else {
			b.WriteString(strings.Repeat(`\`, slashes))
			b.WriteRune(r)
		}
		slashes = 0
	}
	b.WriteString(strings.Repeat(`\`, slashes*2))
	b.WriteByte('"')
	return b.String()
}
