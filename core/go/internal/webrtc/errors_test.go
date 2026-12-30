package webrtc

import (
	"errors"
	"strings"
	"testing"
)

// TestAuthRejectedErrorClassification locks the permanent/transient split the
// controller's reconnect loop relies on (M9).
func TestAuthRejectedErrorClassification(t *testing.T) {
	permanent := []string{"bad_auth", "client_mismatch", "revoked", "auth_failed"}
	for _, code := range permanent {
		err := &AuthRejectedError{Code: code, Message: "x"}
		if !err.Permanent() {
			t.Errorf("code %q should be permanent", code)
		}
		if !errors.Is(err, ErrAuthRejected) {
			t.Errorf("code %q should match ErrAuthRejected", code)
		}
		if !strings.Contains(err.Error(), "auth rejected") {
			t.Errorf("Error() = %q, want it to contain %q (mobile/session.go matches on it)", err.Error(), "auth rejected")
		}
	}
	transient := []string{"auth_timeout", "pool_exhausted", "no_dtls"}
	for _, code := range transient {
		if (&AuthRejectedError{Code: code}).Permanent() {
			t.Errorf("code %q should be transient", code)
		}
	}
}
