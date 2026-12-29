package webrtc

import (
	"sync/atomic"
	"testing"

	"github.com/pion/dtls/v3/pkg/protocol/handshake"
)

// DialConfig.ClientHelloHook is the seam the covert-dtls mimicry plugs into
// (M7). It must reach pion's SettingEngine.SetDTLSClientHelloMessageHook: a
// hook that returns the message unchanged is called for every ClientHello and
// the session comes up normally.
func TestClientHelloHookIsApplied(t *testing.T) {
	l, _ := testListenerWithDataPlane(t, nil)
	var calls atomic.Int64
	sess, err := dialClient(t, l, "alice", testToken, func(c *DialConfig) {
		c.ClientHelloHook = func(m handshake.MessageClientHello) handshake.Message {
			calls.Add(1)
			return &m
		}
	})
	if err != nil {
		t.Fatalf("Dial with a ClientHello hook: %v", err)
	}
	defer sess.Close()
	if calls.Load() == 0 {
		t.Fatal("ClientHelloHook was never called: the hook is not wired into pion's SettingEngine")
	}
	t.Logf("ClientHelloHook called %d time(s), session established", calls.Load())
}
