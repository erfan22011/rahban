package tlsauto

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var domainRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)

// Status reports the currently active SSL certificate state on the web panel.
type Status struct {
	Domain    string    `json:"domain"`
	Email     string    `json:"email,omitempty"`
	Mode      string    `json:"mode"` // self_signed | letsencrypt | custom
	Active    bool      `json:"active"`
	IssuedAt  time.Time `json:"issued_at,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	Message   string    `json:"message"`
}

// Manager provides hot-reloadable TLS 1.3 certificates for the web panel.
// Supports instant domain self-signed certs and real Let's Encrypt issuance via certbot when installed.
type Manager struct {
	mu      sync.RWMutex
	dir     string
	current *tls.Certificate
	status  Status
}

func NewManager(dataDir string) (*Manager, error) {
	dir := filepath.Join(dataDir, "ssl")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	m := &Manager{dir: dir}
	_ = m.tryLoadPersisted()
	return m, nil
}

func (m *Manager) tryLoadPersisted() error {
	metaPath := filepath.Join(m.dir, "active_ssl.json")
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		return err
	}
	var meta struct {
		Domain   string `json:"domain"`
		Mode     string `json:"mode"`
		CertPath string `json:"cert_path"`
		KeyPath  string `json:"key_path"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil || meta.CertPath == "" || meta.KeyPath == "" {
		return err
	}
	_, err = m.LoadFromFiles(meta.CertPath, meta.KeyPath, meta.Domain, meta.Mode)
	return err
}

func (m *Manager) persistMeta(domain, mode, certPath, keyPath string) {
	data, err := json.Marshal(map[string]string{
		"domain":    domain,
		"mode":      mode,
		"cert_path": certPath,
		"key_path":  keyPath,
	})
	if err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(m.dir, "active_ssl.json"), data, 0o600)
}

// GetCertificate implements tls.Config.GetCertificate for zero-downtime certificate hot-reload.
func (m *Manager) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.current == nil {
		return nil, errors.New("no TLS certificate loaded")
	}
	return m.current, nil
}

func (m *Manager) SetCertificate(cert tls.Certificate, st Status) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.current = &cert
	m.status = st
}

func (m *Manager) GetStatus() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.status
}

// LoadFromFiles loads an existing PEM cert/key pair and hot-reloads it onto the panel.
func (m *Manager) LoadFromFiles(certPath, keyPath, domain, mode string) (Status, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return Status{}, err
	}
	st := Status{
		Domain:   domain,
		Mode:     mode,
		Active:   true,
		IssuedAt: time.Now().UTC(),
		Message:  "گواهی TLS 1.3 با موفقیت بارگذاری و بدون نیاز به ریستارت فعال شد.",
	}
	if len(cert.Certificate) > 0 {
		if x, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
			st.IssuedAt = x.NotBefore
			st.ExpiresAt = x.NotAfter
		}
	}
	m.SetCertificate(cert, st)
	m.persistMeta(domain, mode, certPath, keyPath)
	return st, nil
}

// ProvisionForDomain issues or requests a TLS certificate for the provided domain.
// If mode is "letsencrypt", it invokes certbot (never fakes a Let's Encrypt cert as real).
// Otherwise it generates a clean ECDSA P-256 self-signed domain certificate and activates it immediately.
func (m *Manager) ProvisionForDomain(ctx context.Context, domain, email, mode string) (Status, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if !domainRe.MatchString(domain) {
		return Status{}, errors.New("نام دامنه نامعتبر است")
	}
	if mode == "" {
		mode = "letsencrypt"
	}

	if mode == "letsencrypt" {
		certbot, err := exec.LookPath("certbot")
		if err != nil {
			return Status{}, errors.New("certbot روی سرور نصب نیست؛ برای تست سریع از حالت self_signed استفاده کنید یا certbot را نصب نمایید")
		}
		if email == "" || !strings.Contains(email, "@") {
			return Status{}, errors.New("برای دریافت SSL واقعی از Let's Encrypt وارد کردن ایمیل معتبر الزامی است")
		}
		runCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		args := []string{
			"certonly", "--standalone", "--non-interactive", "--agree-tos",
			"-m", email, "-d", domain,
		}
		out, err := exec.CommandContext(runCtx, certbot, args...).CombinedOutput()
		if err != nil {
			return Status{}, fmt.Errorf("certbot failed: %s", string(out))
		}
		certPath := filepath.Join("/etc/letsencrypt/live", domain, "fullchain.pem")
		keyPath := filepath.Join("/etc/letsencrypt/live", domain, "privkey.pem")
		return m.LoadFromFiles(certPath, keyPath, domain, "letsencrypt")
	}

	return m.generateSelfSigned(domain)
}

func (m *Manager) generateSelfSigned(domain string) (Status, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Status{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return Status{}, err
	}
	now := time.Now().UTC()
	dnsNames := []string{"localhost"}
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	if parsedIP := net.ParseIP(domain); parsedIP != nil {
		ips = append(ips, parsedIP)
	} else {
		dnsNames = append([]string{domain}, dnsNames...)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: domain, Organization: []string{"Rahban Panel"}},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return Status{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return Status{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certPath := filepath.Join(m.dir, domain+".crt")
	keyPath := filepath.Join(m.dir, domain+".key")
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return Status{}, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return Status{}, err
	}
	return m.LoadFromFiles(certPath, keyPath, domain, "self_signed")
}
