package transport

import (
	"context"
	"testing"
)

func TestSplitSmartBypassDecisions(t *testing.T) {
	p := NewLocalProxy()
	p.SetSplit("smart", nil)
	ctx := context.Background()
	if !p.shouldBypass(ctx, "example.ir:443") {
		t.Fatal(".ir domain must bypass the tunnel")
	}
	if !p.shouldBypass(ctx, "2.144.5.5:80") {
		t.Fatal("Iranian IP literal must bypass the tunnel")
	}
	if p.shouldBypass(ctx, "8.8.8.8:443") {
		t.Fatal("public non-Iranian IP must be tunneled")
	}
	appCtx := context.WithValue(ctx, appContextKey{}, "Divar.exe")
	if !p.shouldBypass(appCtx, "8.8.8.8:443") {
		t.Fatal("Iranian app must bypass the tunnel in smart mode")
	}
	chromeCtx := context.WithValue(ctx, appContextKey{}, "chrome.exe")
	if p.shouldBypass(chromeCtx, "8.8.8.8:443") {
		t.Fatal("non-Iranian app to public IP must stay tunneled")
	}
}

func TestSplitSelectedMode(t *testing.T) {
	p := NewLocalProxy()
	p.SetSplit("selected", []string{"chrome.exe"})
	ctx := context.Background()
	chromeCtx := context.WithValue(ctx, appContextKey{}, "chrome.exe")
	firefoxCtx := context.WithValue(ctx, appContextKey{}, "firefox.exe")
	if p.shouldBypass(chromeCtx, "8.8.8.8:443") {
		t.Fatal("selected app must be tunneled")
	}
	if !p.shouldBypass(firefoxCtx, "8.8.8.8:443") {
		t.Fatal("unselected app must bypass the tunnel")
	}
	p.SetSplit("all", nil)
	if p.shouldBypass(firefoxCtx, "8.8.8.8:443") {
		t.Fatal("all mode must tunnel everything")
	}
}

func TestSplitSelectedModeFailsClosedWithoutApp(t *testing.T) {
	p := NewLocalProxy()
	p.SetSplit("selected", []string{"chrome.exe"})
	// No app attribution available: bypass rather than tunnel unselected traffic.
	if !p.shouldBypass(context.Background(), "8.8.8.8:443") {
		t.Fatal("selected mode with unknown app must bypass the tunnel")
	}
	p.SetSplit("selected", nil)
	chromeCtx := context.WithValue(context.Background(), appContextKey{}, "chrome.exe")
	if !p.shouldBypass(chromeCtx, "8.8.8.8:443") {
		t.Fatal("selected mode with an empty list must bypass the tunnel")
	}
}

func TestSplitSmartModeDoesNotMisclassifyApps(t *testing.T) {
	p := NewLocalProxy()
	p.SetSplit("smart", nil)
	ctx := context.Background()
	shadowsocks := context.WithValue(ctx, appContextKey{}, "shadowsocks.exe")
	if p.shouldBypass(shadowsocks, "8.8.8.8:443") {
		t.Fatal("shadowsocks must not be treated as the Iranian app shad")
	}
	bluetooth := context.WithValue(ctx, appContextKey{}, "bluetooth.exe")
	if p.shouldBypass(bluetooth, "8.8.8.8:443") {
		t.Fatal("bluetooth must not be treated as the Iranian app blu")
	}
	shad := context.WithValue(ctx, appContextKey{}, "shad.exe")
	if !p.shouldBypass(shad, "8.8.8.8:443") {
		t.Fatal("shad must bypass the tunnel in smart mode")
	}
}
