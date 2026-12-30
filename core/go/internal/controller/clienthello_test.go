package controller

import (
	"testing"

	"github.com/upn-network/upn/core/go/internal/clienthello"
	"github.com/upn-network/upn/core/go/internal/netmemory"
	"github.com/upn-network/upn/core/go/internal/webrtc"
)

func TestControllerClientHelloDefaultAuto(t *testing.T) {
	t.Setenv(netmemory.PathEnv, t.TempDir()+"/endpoint-memory.json")
	t.Setenv(netmemory.NetworkKeyEnv, "testnet")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	c := NewController()
	if got := c.ClientHello(); got != clienthello.Auto {
		t.Fatalf("default ClientHello = %q, want auto", got)
	}
}

func TestControllerSetClientHelloPersistsAndReloads(t *testing.T) {
	memPath := t.TempDir() + "/endpoint-memory.json"
	t.Setenv(netmemory.PathEnv, memPath)
	t.Setenv(netmemory.NetworkKeyEnv, "testnet")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	c := NewController()

	// Aliases are normalised: "Chromium" becomes "chrome".
	if err := c.SetClientHello(" Chromium "); err != nil {
		t.Fatalf("SetClientHello(Chromium): %v", err)
	}
	if got := c.ClientHello(); got != clienthello.Chrome {
		t.Fatalf("ClientHello = %q, want chrome", got)
	}
	if got := netmemory.Open(memPath).ClientHello(); got != clienthello.Chrome {
		t.Fatalf("persisted ClientHello = %q, want chrome", got)
	}
	// An unknown profile is rejected and changes nothing.
	if err := c.SetClientHello("safari"); err == nil {
		t.Fatal("SetClientHello(safari) succeeded, want an error")
	}
	if got := c.ClientHello(); got != clienthello.Chrome {
		t.Fatalf("ClientHello after rejected value = %q, want chrome", got)
	}
	// A new controller (e.g. after a daemon restart) loads the stored profile.
	if got := NewController().ClientHello(); got != clienthello.Chrome {
		t.Fatalf("reloaded ClientHello = %q, want chrome", got)
	}
	// "off" is stored and loaded too.
	if err := c.SetClientHello("off"); err != nil {
		t.Fatalf("SetClientHello(off): %v", err)
	}
	if got := NewController().ClientHello(); got != clienthello.Off {
		t.Fatalf("reloaded ClientHello after off = %q, want off", got)
	}
}

// transportForDial copies the stored profile onto the WebRTC transport the
// dial uses, so a connect after SetClientHello honours the new profile.
func TestControllerTransportForDialCarriesClientHello(t *testing.T) {
	t.Setenv(netmemory.PathEnv, t.TempDir()+"/endpoint-memory.json")
	t.Setenv(netmemory.NetworkKeyEnv, "testnet")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	c := NewController()
	if err := c.SetTransport(TransportWebRTC); err != nil {
		t.Fatalf("SetTransport: %v", err)
	}
	if err := c.SetClientHello("firefox"); err != nil {
		t.Fatalf("SetClientHello: %v", err)
	}
	wt, ok := c.transportForDial().(*webrtc.Transport)
	if !ok {
		t.Fatalf("transportForDial returned %T, want *webrtc.Transport", c.transportForDial())
	}
	if got := wt.ClientHelloProfile; got != clienthello.Firefox {
		t.Fatalf("transportForDial profile = %q, want firefox", got)
	}
	// Transport.Connect copies ClientHelloProfile onto each dial attempt's
	// DialConfig (and derives DTLSMimicry from it), so the copied transport
	// carrying the profile is enough for the next connect to use it.
}
