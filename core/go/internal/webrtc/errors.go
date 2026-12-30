package webrtc

import (
	"errors"
	"fmt"
)

// ErrAuthRejected is wrapped by every AuthRejectedError so callers can test
// with errors.Is(err, webrtc.ErrAuthRejected) without knowing the server code.
var ErrAuthRejected = errors.New("webrtc: auth rejected")

// AuthRejectedError is the ctrl-channel AUTH rejection sent by the server
// ("auth_err": {"code", "message"}).
//
// The server uses the same message for failures that will never succeed with
// these credentials (unknown, revoked or expired client, changed key, bad
// signature) and for transient ones (no AUTH in time, credential pool busy,
// no DTLS certificate yet). The controller must not retry the permanent ones
// forever: before M9 a revoked client sat in StateReconnecting redialling on
// every backoff step, each attempt creating a new ICE/DTLS session on the
// server that was rejected again.
type AuthRejectedError struct {
	Code    string
	Message string
}

func (e *AuthRejectedError) Error() string {
	return fmt.Sprintf("webrtc: auth rejected: %s (%s)", e.Code, e.Message)
}

func (e *AuthRejectedError) Unwrap() error { return ErrAuthRejected }

// Permanent reports whether retrying with the same profile credentials can
// never succeed. Transient codes are those produced by timing or load
// (auth_timeout, pool_exhausted, no_dtls); everything else is treated as
// permanent so a revoked client stops instead of looping.
func (e *AuthRejectedError) Permanent() bool {
	switch e.Code {
	case "auth_timeout", "pool_exhausted", "no_dtls":
		return false
	}
	return true
}
