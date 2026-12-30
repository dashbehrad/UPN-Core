//go:build !windows

package netmemory

import (
	"os"
	"path/filepath"
	"strings"
)

// DefaultPath returns where the endpoint memory file lives on Unix-like
// systems:
//
//	UPN_NETMEMORY_PATH, when set;
//	/etc/upn/endpoint-memory.json when running as root (the upnd daemon);
//	$XDG_CONFIG_HOME/upn/endpoint-memory.json or
//	~/.config/upn/endpoint-memory.json for a desktop user;
//	a file in the temp directory when there is no home directory.
func DefaultPath() string {
	if v := strings.TrimSpace(os.Getenv(PathEnv)); v != "" {
		return v
	}
	if os.Geteuid() == 0 {
		return "/etc/upn/endpoint-memory.json"
	}
	if x := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); x != "" {
		return filepath.Join(x, "upn", "endpoint-memory.json")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".config", "upn", "endpoint-memory.json")
	}
	return filepath.Join(os.TempDir(), "upn-endpoint-memory.json")
}
