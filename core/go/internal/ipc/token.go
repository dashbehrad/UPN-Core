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

	if raw, err := os.ReadFile(tokenPath); err == nil {
		tok := strings.TrimSpace(string(raw))
		if ValidTokenFormat(tok) {
			if err := secureTokenFile(tokenPath); err != nil {
				return "", err
			}
			return tok, nil
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("read IPC token: %w", err)
	}

	buf := make([]byte, tokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate IPC token: %w", err)
	}
	tok := hex.EncodeToString(buf)
	if err := writeTokenAtomic(tokenPath, []byte(tok)); err != nil {
		return "", err
	}
	if err := secureTokenFile(tokenPath); err != nil {
		return "", err
	}
	return tok, nil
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
