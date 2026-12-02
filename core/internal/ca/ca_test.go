package ca

import (
	"crypto/x509"
	"strings"
	"testing"
)

func TestCAManagerGenerateLoadAndSign(t *testing.T) {
	dir := t.TempDir()

	mgr, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	// Reload from disk should keep the same serial
	mgr2, err := NewManager(dir)
	if err != nil {
		t.Fatalf("reload NewManager failed: %v", err)
	}
	if mgr.Info().Serial != mgr2.Info().Serial {
		t.Fatalf("expected persisted CA serial %s, got %s", mgr.Info().Serial, mgr2.Info().Serial)
	}

	// Sign leaf cert for domain
	leaf, err := mgr.GetCertificate("api.example.com:443")
	if err != nil {
		t.Fatalf("GetCertificate failed: %v", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(mgr.RootCert())

	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{
		DNSName: "api.example.com",
		Roots:   roots,
	}); err != nil {
		t.Fatalf("leaf cert verification failed: %v", err)
	}

	// Cached lookup should return same cert pointer
	leaf2, err := mgr.GetCertificate("api.example.com")
	if err != nil {
		t.Fatalf("cached GetCertificate failed: %v", err)
	}
	if leaf != leaf2 {
		t.Fatalf("expected cached certificate to be reused")
	}

	// Sign leaf cert for IP
	ipLeaf, err := mgr.GetCertificate("127.0.0.1:8443")
	if err != nil {
		t.Fatalf("GetCertificate IP failed: %v", err)
	}
	if _, err := ipLeaf.Leaf.Verify(x509.VerifyOptions{
		DNSName: "127.0.0.1",
		Roots:   roots,
	}); err != nil {
		t.Fatalf("IP leaf cert verification failed: %v", err)
	}

	// MobileConfig contains valid XML plist
	mc := string(mgr.MobileConfig())
	if !strings.Contains(mc, "com.apple.security.root") {
		t.Fatalf("mobileconfig missing root payload type")
	}
}
