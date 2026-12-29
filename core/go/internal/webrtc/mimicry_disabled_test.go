//go:build !covertdtls

package webrtc

import (
	"strings"
	"testing"
)

// The default build ships no mimicry code. Asking for it must fail loudly at
// Dial (before any socket is opened) rather than silently falling back to the
// plain pion ClientHello, and the environment switch must not flip anything on
// in a binary that was built without the tag.
func TestMimicryIsNotInDefaultBuild(t *testing.T) {
	if MimicryAvailable {
		t.Fatal("MimicryAvailable is true in a build without -tags covertdtls")
	}
	l, _ := testListenerWithDataPlane(t, nil)
	sess, err := dialClient(t, l, "alice", testToken, func(c *DialConfig) { c.DTLSMimicry = true })
	if err == nil {
		sess.Close()
		t.Fatal("Dial with DTLSMimicry succeeded in a default build")
	}
	if !strings.Contains(err.Error(), "not in this build") {
		t.Fatalf("Dial error = %v, want the 'not in this build' error", err)
	}
	t.Logf("default build refuses DTLSMimicry: %v", err)

	t.Setenv(MimicryEnv, "1")
	tr := NewTransport()
	if tr.Dial.DTLSMimicry {
		t.Fatal("NewTransport enabled DTLSMimicry in a default build")
	}
}
