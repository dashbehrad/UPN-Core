package main

import "strings"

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
