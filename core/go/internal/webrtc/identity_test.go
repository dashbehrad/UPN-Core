package webrtc

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLoadOrCreateIdentityPersists pins the server DTLS identity to disk and
// checks that the fingerprint reported in Identity is the sha-256 of the
// certificate bytes that were written (the value a client pins from the
// profile). pion's webrtc.NewCertificate re-signs its template, so wrapping a
// parsed certificate with it would produce a fresh certificate and a
// fingerprint that changes on every start.
func TestLoadOrCreateIdentityPersists(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "certs", "webrtc_dtls_cert.pem")
	keyPath := filepath.Join(dir, "certs", "webrtc_dtls_key.pem")

	id1, err := LoadOrCreateIdentity(certPath, keyPath, "upn-webrtc-server")
	if err != nil {
		t.Fatalf("LoadOrCreateIdentity(create): %v", err)
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	blk, _ := pem.Decode(certPEM)
	if blk == nil || blk.Type != "CERTIFICATE" {
		t.Fatal("cert file is not a CERTIFICATE PEM block")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	sum := sha256.Sum256(cert.Raw)
	want := "sha-256 " + formatFP(sum[:])
	if id1.Fingerprint != want {
		t.Fatalf("identity fingerprint %q, want sha-256 of the cert file %q", id1.Fingerprint, want)
	}
	if cert.Subject.CommonName != "upn-webrtc-server" {
		t.Fatalf("common name = %q", cert.Subject.CommonName)
	}
	if fi, err := os.Stat(keyPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %v, err %v; want 0600", fi.Mode().Perm(), err)
	}
	if fi, err := os.Stat(certPath); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("cert file mode = %v, err %v; want 0644", fi.Mode().Perm(), err)
	}

	// A second load returns the same identity and does not rewrite the files.
	id2, err := LoadOrCreateIdentity(certPath, keyPath, "upn-webrtc-server")
	if err != nil {
		t.Fatalf("LoadOrCreateIdentity(load): %v", err)
	}
	if id2.Fingerprint != id1.Fingerprint {
		t.Fatalf("fingerprint changed across restarts: %q -> %q", id1.Fingerprint, id2.Fingerprint)
	}
	if !strings.HasPrefix(id2.Fingerprint, "sha-256 ") {
		t.Fatalf("fingerprint not normalized: %q", id2.Fingerprint)
	}
	certPEM2, _ := os.ReadFile(certPath)
	if string(certPEM2) != string(certPEM) {
		t.Fatal("cert file was rewritten on load")
	}

	// The SDP the client synthesizes must carry the same fingerprint the
	// server hands out in webrtc.pin.
	sdp := SynthesizeServerDescription(Endpoint{Addr: "127.0.0.1", Port: 3478, Fingerprint: id2.Fingerprint}, "u", "p")
	if !strings.Contains(sdp, "a=fingerprint:"+id2.Fingerprint) {
		t.Fatalf("server SDP does not carry the identity fingerprint:\n%s", sdp)
	}

	// A mismatched key must be reported, not silently replaced.
	other := filepath.Join(dir, "other_key.pem")
	otherID, _, _, err := newSelfSignedIdentity("other", 3600)
	if err != nil || otherID == nil {
		t.Fatalf("newSelfSignedIdentity: %v", err)
	}
	if err := os.WriteFile(other, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateIdentity(certPath, other, "upn-webrtc-server"); err == nil {
		t.Fatal("LoadOrCreateIdentity accepted a corrupt key file")
	}
}

func formatFP(sum []byte) string {
	var b strings.Builder
	for i, v := range sum {
		if i > 0 {
			b.WriteByte(':')
		}
		const hex = "0123456789ABCDEF"
		b.WriteByte(hex[v>>4])
		b.WriteByte(hex[v&0x0f])
	}
	return b.String()
}
