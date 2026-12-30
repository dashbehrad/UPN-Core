//go:build linux

package tunnel

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
)

// systemDNS remembers how the system resolver was pointed at the tunnel so it
// can be put back exactly as it was when the tunnel closes (H10). Before this
// the tunnel set no DNS at all: the host kept resolving through the physical
// uplink's resolvers, so every name lookup left the tunnel and could not
// resolve names that only exist inside the VPN, and leaked the query.
type systemDNS struct {
	mode    string // "resolved" (systemd-resolved per-link) or "resolvconf" (/etc/resolv.conf)
	dev     string
	backup  []byte
	perm    os.FileMode
	existed bool
	once    sync.Once
}

// resolvConfPath is a variable so tests can point it at a temp file.
var resolvConfPath = "/etc/resolv.conf"

// applySystemDNS points the system resolver at servers for the lifetime of
// the tunnel. systemd-resolved is preferred (per-link DNS + routing domain
// "~." so all queries go to the tunnel link and are restored with
// "resolvectl revert"); otherwise /etc/resolv.conf is rewritten and its
// original contents backed up.
func applySystemDNS(servers []string, dev string) (*systemDNS, error) {
	v4 := IPv4Hosts(servers)
	if len(v4) == 0 {
		return nil, nil
	}
	if _, err := exec.LookPath("resolvectl"); err == nil {
		if err := runResolvectl(append([]string{"dns", dev}, v4...)...); err == nil {
			if err := runResolvectl("domain", dev, "~."); err == nil {
				return &systemDNS{mode: "resolved", dev: dev}, nil
			}
			_ = runResolvectl("revert", dev)
		}
		// resolved is present but not managing this link (e.g. no systemd):
		// fall through to /etc/resolv.conf.
	}
	st := &systemDNS{mode: "resolvconf", perm: 0644}
	orig, err := os.ReadFile(resolvConfPath)
	if err == nil {
		st.existed = true
		st.backup = orig
		if fi, statErr := os.Stat(resolvConfPath); statErr == nil {
			st.perm = fi.Mode().Perm()
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var buf bytes.Buffer
	for _, ip := range v4 {
		fmt.Fprintf(&buf, "nameserver %s\n", ip)
	}
	if err := writeResolvConf(buf.Bytes(), st.perm); err != nil {
		return nil, err
	}
	return st, nil
}

func runResolvectl(args ...string) error {
	cmd := exec.Command("resolvectl", args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("resolvectl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// writeResolvConf replaces /etc/resolv.conf in place when possible (the file
// is often a symlink or bind mount managed by the network stack) and falls
// back to an atomic rename.
func writeResolvConf(data []byte, perm os.FileMode) error {
	if fi, err := os.Stat(resolvConfPath); err == nil && fi.Mode().IsRegular() {
		if err := os.WriteFile(resolvConfPath, data, perm); err == nil {
			return nil
		}
	}
	tmp := resolvConfPath + ".upn-tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, resolvConfPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// restore puts the resolver back the way it was.
func (s *systemDNS) restore() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		switch s.mode {
		case "resolved":
			_ = runResolvectl("revert", s.dev)
		case "resolvconf":
			if s.existed {
				_ = writeResolvConf(s.backup, s.perm)
				return
			}
			_ = os.Remove(resolvConfPath)
		}
	})
}
