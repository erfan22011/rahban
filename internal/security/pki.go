package security

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"sentinel/internal/models"
)

// PKIManager manages the Sentinel internal Certificate Authority for mTLS 1.3.
type PKIManager struct {
	mu      sync.RWMutex
	dir     string
	caCert  *x509.Certificate
	caKey   *ecdsa.PrivateKey
	caPEM   []byte
	revoked map[string]bool
}

func NewPKIManager(dataDir string) (*PKIManager, error) {
	pkiDir := filepath.Join(dataDir, "pki")
	if err := os.MkdirAll(pkiDir, 0o700); err != nil {
		return nil, err
	}
	p := &PKIManager{
		dir:     pkiDir,
		revoked: make(map[string]bool),
	}
	if err := p.loadOrCreateCA(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *PKIManager) loadOrCreateCA() error {
	certPath := filepath.Join(p.dir, "ca.crt")
	keyPath := filepath.Join(p.dir, "ca.key")
	if certPEM, err := os.ReadFile(certPath); err == nil {
		if keyPEM, err := os.ReadFile(keyPath); err == nil {
			block, _ := pem.Decode(certPEM)
			if block == nil {
				return errors.New("invalid ca.crt PEM")
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return err
			}
			kblock, _ := pem.Decode(keyPEM)
			if kblock == nil {
				return errors.New("invalid ca.key PEM")
			}
			key, err := x509.ParseECPrivateKey(kblock.Bytes)
			if err != nil {
				return err
			}
			p.caCert = cert
			p.caKey = key
			p.caPEM = certPEM
			return nil
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"Sentinel Infrastructure Platform"},
			CommonName:   "Sentinel Root CA",
		},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	p.caCert = cert
	p.caKey = key
	p.caPEM = certPEM
	return nil
}

func (p *PKIManager) CACertPEM() []byte {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]byte, len(p.caPEM))
	copy(out, p.caPEM)
	return out
}

// SignAgentCSR signs a CSR generated on the remote Agent so its private key never leaves the node.
func (p *PKIManager) SignAgentCSR(csrPEM []byte, serverID string, validDays int) ([]byte, models.IssuedCertificate, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return nil, models.IssuedCertificate{}, errors.New("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, models.IssuedCertificate{}, fmt.Errorf("parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, models.IssuedCertificate{}, fmt.Errorf("invalid CSR signature: %w", err)
	}
	if validDays <= 0 {
		validDays = 365
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, models.IssuedCertificate{}, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"Sentinel Agent"},
			CommonName:   serverID,
		},
		NotBefore:   now.Add(-2 * time.Minute),
		NotAfter:    now.Add(time.Duration(validDays) * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, csr.PublicKey, p.caKey)
	if err != nil {
		return nil, models.IssuedCertificate{}, err
	}
	fp := sha256.Sum256(der)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	rec := models.IssuedCertificate{
		SerialNumber: serial.Text(16),
		Fingerprint:  hex.EncodeToString(fp[:]),
		ServerID:     serverID,
		CommonName:   serverID,
		NotBefore:    tmpl.NotBefore,
		NotAfter:     tmpl.NotAfter,
	}
	return certPEM, rec, nil
}

// MarkRevoked marks a certificate serial number as revoked in the in-memory CRL.
func (p *PKIManager) MarkRevoked(serial string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.revoked[serial] = true
}

func (p *PKIManager) IsRevoked(serial string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.revoked[serial]
}

// ServerMTLSConfig returns a TLS 1.3 config requiring valid client certificates signed by the Sentinel CA.
func (p *PKIManager) ServerMTLSConfig() (*tls.Config, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "sentinel-core"},
		DNSNames:     []string{"localhost", "sentinel-core"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	srvCert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		return nil, err
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(p.caPEM)

	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    pool,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return nil
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			if p.IsRevoked(cert.SerialNumber.Text(16)) {
				return errors.New("agent certificate revoked")
			}
			return nil
		},
	}, nil
}

// ServerWebTLSConfig returns a TLS 1.3 config for the encrypted HTTPS web dashboard & API.
func (p *PKIManager) ServerWebTLSConfig(certPath, keyPath string) (*tls.Config, error) {
	if certPath != "" && keyPath != "" {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, err
		}
		return &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
		}, nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "sentinel-dashboard"},
		DNSNames:     []string{"localhost", "sentinel-dashboard"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	srvCert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert},
	}, nil
}

// GenerateECKeyAndCSR creates a fresh ECDSA P-256 private key and CSR locally for an Agent.
func GenerateECKeyAndCSR(commonName string) (keyPEM []byte, csrPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{
			Organization: []string{"Sentinel Agent"},
			CommonName:   commonName,
		},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	csrPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	return keyPEM, csrPEM, nil
}
