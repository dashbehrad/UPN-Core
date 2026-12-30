//go:build windows

package netmemory

import (
	"os"
	"path/filepath"
	"strings"
)

// DefaultPath returns where the endpoint memory file lives on Windows:
// UPN_NETMEMORY_PATH when set, %LOCALAPPDATA%\UPN\endpoint-memory.json
// otherwise, and a temp-directory file when LOCALAPPDATA is missing.
func DefaultPath() string {
	if v := strings.TrimSpace(os.Getenv(PathEnv)); v != "" {
		return v
	}
	if d := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); d != "" {
		return filepath.Join(d, "UPN", "endpoint-memory.json")
	}
	return filepath.Join(os.TempDir(), "upn-endpoint-memory.json")
}
