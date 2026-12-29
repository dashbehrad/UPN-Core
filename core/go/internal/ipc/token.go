package ipc

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	tokenBytes  = 32
	TokenHexLen = tokenBytes * 2
	// tokenInitAttempts bounds the retry loop used when another process is
	// rotating or replacing the token file at the same time.
	tokenInitAttempts = 8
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
//
// Creation is serialized across processes and published atomically. Two cores
// can start together (installer plus desktop auto-launch); without the lock
// and the atomic publish one process could read the half-written file of the
// other, treat it as malformed, and replace it, leaving each process with a
// different token so every IPC request would be denied.
func LoadOrCreateToken(tokenPath string) (string, error) {
	dir := filepath.Dir(tokenPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create IPC token directory: %w", err)
	}
	if err := secureTokenDir(dir); err != nil {
		return "", err
	}

	unlock, err := lockTokenFile(tokenPath + ".lock")
	if err != nil {
		return "", err
	}
	defer unlock()

	for attempt := 0; attempt < tokenInitAttempts; attempt++ {
		tok, ok, err := readToken(tokenPath)
		if err != nil {
			// A stale token file that the current user cannot read (for example
			// one left behind by an elevated process under another account)
			// would block the core forever. Try to replace it; only fail if it
			// cannot be removed.
			if removeErr := os.Remove(tokenPath); removeErr != nil && !os.IsNotExist(removeErr) {
				return "", err
			}
			continue
		}
		if ok {
			if err := secureTokenFile(tokenPath); err != nil {
				return "", err
			}
			return tok, nil
		}

		// The file is missing or malformed (including a symlink): clear any
		// leftover before claiming the path.
		if err := os.Remove(tokenPath); err != nil && !os.IsNotExist(err) {
			return "", fmt.Errorf("remove malformed IPC token: %w", err)
		}

		newTok, err := newToken()
		if err != nil {
			return "", err
		}
		// Publish without overwriting: if another process created the file in
		// the meantime, read its token on the next attempt instead of
		// replacing it.
		if err := publishToken(tokenPath, newTok); err != nil {
			if errors.Is(err, fs.ErrExist) {
				continue
			}
			return "", err
		}
		if err := secureTokenFile(tokenPath); err != nil {
			return "", err
		}
		return newTok, nil
	}
	return "", fmt.Errorf("IPC token %s could not be initialized after %d attempts", tokenPath, tokenInitAttempts)
}

func newToken() (string, error) {
	buf := make([]byte, tokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate IPC token: %w", err)
	}
	return hex.EncodeToString(buf), nil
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

// publishToken writes the token to a private temporary file and hard-links it
// into place. Readers therefore only ever see a complete token, and the link
// fails with fs.ErrExist instead of overwriting a file that another process
// published first.
func publishToken(tokenPath, tok string) error {
	dir := filepath.Dir(tokenPath)
	tmp, err := os.CreateTemp(dir, "upn-ipc-token-*.tmp")
	if err != nil {
		return fmt.Errorf("create token temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("restrict token temp file: %w", err)
	}
	if _, err := tmp.WriteString(tok); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write IPC token: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync IPC token: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close IPC token: %w", err)
	}
	if err := os.Link(tmpName, tokenPath); err != nil {
		return fmt.Errorf("publish IPC token: %w", err)
	}
	return nil
}
