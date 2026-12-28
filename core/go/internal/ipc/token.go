package ipc

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	tokenBytes  = 32
	TokenHexLen = tokenBytes * 2
)

// ValidTokenFormat reports whether tok is a 256-bit lowercase/uppercase hex token.
func ValidTokenFormat(tok string) bool {
	if len(tok) != TokenHexLen {
		return false
	}
	for _, c := range []byte(tok) {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// LoadOrCreateToken returns the IPC bearer token. The token file must be a
// regular file reachable only by the current user; permissions are tightened
// when possible and insecure files are rejected. A malformed token is rotated.
func LoadOrCreateToken(tokenPath string) (string, error) {
	dir := filepath.Dir(tokenPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create IPC token directory: %w", err)
	}
	if err := secureTokenDir(dir); err != nil {
		return "", err
	}

	if tok, ok, err := readToken(tokenPath); err != nil {
		// A stale token file that the current user cannot read (for example one
		// left behind by an elevated process under another account) would block
		// the core forever. Try to replace it; only fail if it cannot be removed.
		if removeErr := os.Remove(tokenPath); removeErr != nil && !os.IsNotExist(removeErr) {
			return "", err
		}
	} else if ok {
		if err := secureTokenFile(tokenPath); err != nil {
			return "", err
		}
		return tok, nil
	}

	buf := make([]byte, tokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate IPC token: %w", err)
	}
	tok := hex.EncodeToString(buf)

	// Claim the token path without overwriting an existing file. When two core
	// processes start together (installer plus desktop auto-launch), both
	// must end up using the same token or every IPC request would be denied.
	f, err := os.OpenFile(tokenPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		_, writeErr := f.WriteString(tok)
		closeErr := f.Close()
		if writeErr != nil {
			_ = os.Remove(tokenPath)
			return "", fmt.Errorf("write IPC token: %w", writeErr)
		}
		if closeErr != nil {
			_ = os.Remove(tokenPath)
			return "", fmt.Errorf("close IPC token: %w", closeErr)
		}
		if err := secureTokenFile(tokenPath); err != nil {
			return "", err
		}
		return tok, nil
	}
	if os.IsExist(err) {
		if existing, ok, readErr := readToken(tokenPath); readErr != nil {
			return "", readErr
		} else if ok {
			if err := secureTokenFile(tokenPath); err != nil {
				return "", err
			}
			return existing, nil
		}
	}

	// A malformed token was left behind: replace it atomically.
	if err := writeTokenAtomic(tokenPath, []byte(tok)); err != nil {
		return "", err
	}
	if err := secureTokenFile(tokenPath); err != nil {
		return "", err
	}
	return tok, nil
}

// readToken reads and validates an existing token file. A missing or malformed
// file reports ok=false with no error.
func readToken(tokenPath string) (string, bool, error) {
	raw, err := os.ReadFile(tokenPath)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("read IPC token: %w", err)
	}
	tok := strings.TrimSpace(string(raw))
	if !ValidTokenFormat(tok) {
		return "", false, nil
	}
	return tok, true, nil
}

func writeTokenAtomic(tokenPath string, data []byte) error {
	dir := filepath.Dir(tokenPath)
	tmp, err := os.CreateTemp(dir, "upn-ipc-token-*.tmp")
	if err != nil {
		return fmt.Errorf("create token temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, tokenPath); err != nil {
		return fmt.Errorf("commit IPC token: %w", err)
	}
	cleanup = false
	return nil
}
