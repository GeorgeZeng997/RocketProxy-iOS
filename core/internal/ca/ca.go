package ca

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	rootCertFile = "rootCA.crt"
	rootKeyFile  = "rootCA.key"
	leafValidFor = 365 * 24 * time.Hour // <= 398 days for iOS/macOS TLS compliance
	maxCacheSize = 1024
)

type cachedCert struct {
	cert      *tls.Certificate
	expiresAt time.Time
}

// Manager handles the local Root CA and dynamic per-host leaf certificate signing.
type Manager struct {
	dir      string
	rootCert *x509.Certificate
	rootKey  *rsa.PrivateKey
	rootDER  []byte
	rootPEM  []byte

	mu    sync.RWMutex
	cache map[string]*cachedCert
}

// NewManager loads an existing Root CA from dir or generates a fresh one.
func NewManager(dir string) (*Manager, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create ca dir: %w", err)
	}

	m := &Manager{
		dir:   dir,
		cache: make(map[string]*cachedCert),
	}

	certPath := filepath.Join(dir, rootCertFile)
	keyPath := filepath.Join(dir, rootKeyFile)

	if fileExists(certPath) && fileExists(keyPath) {
		if err := m.loadRootCA(certPath, keyPath); err == nil {
			return m, nil
		}
	}

	if err := m.generateRootCA(certPath, keyPath); err != nil {
		return nil, err
	}
	return m, nil
}

// Regenerate creates a brand-new Root CA, saves it to disk, and clears the leaf cache.
func (m *Manager) Regenerate() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	certPath := filepath.Join(m.dir, rootCertFile)
	keyPath := filepath.Join(m.dir, rootKeyFile)
	if err := m.generateRootCA(certPath, keyPath); err != nil {
		return err
	}
	m.cache = make(map[string]*cachedCert)
	return nil
}

func (m *Manager) loadRootCA(certPath, keyPath string) error {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}

	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return fmt.Errorf("invalid root cert PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return err
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return fmt.Errorf("invalid root key PEM")
	}
	key, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	if err != nil {
		parsed, err2 := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if err2 != nil {
			return err
		}
		rsaKey, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return fmt.Errorf("root key is not RSA")
		}
		key = rsaKey
	}

	m.rootCert = cert
	m.rootKey = key
	m.rootDER = certBlock.Bytes
	m.rootPEM = certPEM
	return nil
}

func (m *Manager) generateRootCA(certPath, keyPath string) error {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("generate rsa key: %w", err)
	}

	serial, err := randomSerial()
	if err != nil {
		return err
	}

	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	ski := sha1.Sum(pubDER)

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "RocketProxy Local Root CA",
			Organization: []string{"RocketProxy"},
			Country:      []string{"CN"},
		},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
		SubjectKeyId:          ski[:],
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("create root cert: %w", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("parse generated root cert: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return fmt.Errorf("write root cert: %w", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("write root key: %w", err)
	}

	m.rootCert = cert
	m.rootKey = key
	m.rootDER = der
	m.rootPEM = certPEM
	return nil
}

// RootCertPEM returns the PEM-encoded Root CA certificate.
func (m *Manager) RootCertPEM() []byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]byte, len(m.rootPEM))
	copy(out, m.rootPEM)
	return out
}

// RootCertDER returns the DER-encoded Root CA certificate (ideal for iOS & Windows).
func (m *Manager) RootCertDER() []byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]byte, len(m.rootDER))
	copy(out, m.rootDER)
	return out
}

// RootCert returns the parsed Root CA x509 certificate.
func (m *Manager) RootCert() *x509.Certificate {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.rootCert
}

// CertDir returns the directory storing the CA files.
func (m *Manager) CertDir() string {
	return m.dir
}

// CertInfo returns human-readable metadata about the Root CA.
type CertInfo struct {
	CommonName  string `json:"commonName"`
	Fingerprint string `json:"fingerprint"`
	NotBefore   string `json:"notBefore"`
	NotAfter    string `json:"notAfter"`
	Serial      string `json:"serial"`
	CachedHosts int    `json:"cachedHosts"`
}

func (m *Manager) Info() CertInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()

	fp := sha1.Sum(m.rootDER)
	parts := make([]string, len(fp))
	for i, b := range fp {
		parts[i] = fmt.Sprintf("%02X", b)
	}

	return CertInfo{
		CommonName:  m.rootCert.Subject.CommonName,
		Fingerprint: strings.Join(parts, ":"),
		NotBefore:   m.rootCert.NotBefore.Format(time.RFC3339),
		NotAfter:    m.rootCert.NotAfter.Format(time.RFC3339),
		Serial:      fmt.Sprintf("%X", m.rootCert.SerialNumber),
		CachedHosts: len(m.cache),
	}
}

// MobileConfig generates an iOS .mobileconfig profile containing the Root CA
// for one-tap installation on iPhone/iPad Safari.
func (m *Manager) MobileConfig() []byte {
	der := m.RootCertDER()
	b64 := base64.StdEncoding.EncodeToString(der)
	// Wrap base64 to 76 chars per line for clean XML formatting
	var wrapped strings.Builder
	for i := 0; i < len(b64); i += 76 {
		end := i + 76
		if end > len(b64) {
			end = len(b64)
		}
		wrapped.WriteString("\t\t\t\t")
		wrapped.WriteString(b64[i:end])
		wrapped.WriteString("\n")
	}

	profile := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadCertificateFileName</key>
			<string>RocketProxyRootCA.cer</string>
			<key>PayloadContent</key>
			<data>
%s			</data>
			<key>PayloadDescription</key>
			<string>Adds the RocketProxy local Root CA certificate for HTTPS MitM debugging.</string>
			<key>PayloadDisplayName</key>
			<string>RocketProxy Local Root CA</string>
			<key>PayloadIdentifier</key>
			<string>com.rocketproxy.ca.cert</string>
			<key>PayloadType</key>
			<string>com.apple.security.root</string>
			<key>PayloadUUID</key>
			<string>6A7C1E3B-8F4B-4E2A-9B01-1234567890AB</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
		</dict>
	</array>
	<key>PayloadDescription</key>
	<string>Install RocketProxy Root CA certificate for local HTTPS debugging and rewrite.</string>
	<key>PayloadDisplayName</key>
	<string>RocketProxy Root CA</string>
	<key>PayloadIdentifier</key>
	<string>com.rocketproxy.ca.profile</string>
	<key>PayloadOrganization</key>
	<string>RocketProxy</string>
	<key>PayloadRemovalDisallowed</key>
	<false/>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>9F3B2D1A-5C6E-4A8B-B123-ABCDEF123456</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
`, wrapped.String())

	return []byte(profile)
}

// GetCertificate returns a dynamically signed TLS leaf certificate for the given host.
func (m *Manager) GetCertificate(host string) (*tls.Certificate, error) {
	host = stripPort(host)
	if host == "" {
		host = "localhost"
	}

	now := time.Now()

	m.mu.RLock()
	if item, ok := m.cache[host]; ok && now.Before(item.expiresAt) {
		m.mu.RUnlock()
		return item.cert, nil
	}
	rootCert := m.rootCert
	rootKey := m.rootKey
	m.mu.RUnlock()

	cert, expiresAt, err := signLeaf(host, rootCert, rootKey)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	if len(m.cache) >= maxCacheSize {
		// Simple eviction when cache grows large
		m.cache = make(map[string]*cachedCert)
	}
	m.cache[host] = &cachedCert{
		cert:      cert,
		expiresAt: expiresAt,
	}
	m.mu.Unlock()

	return cert, nil
}

func signLeaf(host string, rootCert *x509.Certificate, rootKey *rsa.PrivateKey) (*tls.Certificate, time.Time, error) {
	// Reuse rootKey for leaf certs or generate a per-leaf RSA key?
	// Using a fresh RSA 2048 key per leaf is safer and only happens once per host (cached).
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("generate leaf key: %w", err)
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, time.Time{}, err
	}

	now := time.Now()
	notAfter := now.Add(leafValidFor)

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   host,
			Organization: []string{"RocketProxy MitM"},
		},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		AuthorityKeyId:        rootCert.SubjectKeyId,
	}

	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
		if !strings.HasPrefix(host, "*.") && strings.Count(host, ".") >= 1 {
			// Also include exact host only (standard & strict SAN)
			tmpl.DNSNames = []string{host}
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, rootCert, &leafKey.PublicKey, rootKey)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("sign leaf cert for %s: %w", host, err)
	}

	leafCert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, time.Time{}, err
	}

	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, rootCert.Raw},
		PrivateKey:  leafKey,
		Leaf:        leafCert,
	}
	return tlsCert, notAfter.Add(-1 * time.Hour), nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if serial.Sign() == 0 {
		serial = big.NewInt(1)
	}
	return serial, nil
}

func stripPort(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(hostport, "[]")
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
