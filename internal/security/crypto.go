package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

var (
	secretRules = []struct {
		re   *regexp.Regexp
		repl string
	}{
		{regexp.MustCompile(`(?is)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----).*?(-----END [A-Z0-9 ]*PRIVATE KEY-----)`), "${1}[REDACTED]${2}"},
		{regexp.MustCompile(`(?i)(/bot)\d+:[A-Za-z0-9_-]{10,}([/\?#]|$)`), "${1}[REDACTED]${2}"},
		{regexp.MustCompile(`(?i)("(?:token|auth_token|api_token|api_key|password|secret|psk|private_key)"\s*:\s*")[^"]*(")`), "${1}[REDACTED]${2}"},
		{regexp.MustCompile(`(?i)(privatekey\s*=\s*)\S+`), "${1}[REDACTED]"},
		{regexp.MustCompile(`(?i)(presharedkey\s*=\s*)\S+`), "${1}[REDACTED]"},
		{regexp.MustCompile(`(?i)(password\s*[:=]\s*)"?[^"\s&,]+"?`), "${1}[REDACTED]"},
		{regexp.MustCompile(`(?i)((?:access_token|api_token|api_key|auth_token|token|secret|psk)\s*[:=]\s*)"?[^"\s&,}]+"?`), "${1}[REDACTED]"},
		{regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._\-+/=]+`), "${1}[REDACTED]"},
	}
)

// Encryptor provides AES-256-GCM authenticated encryption for secrets and backups.
type Encryptor struct {
	key []byte
}

// NewEncryptor derives a 32-byte AES-256 key from the provided master secret.
func NewEncryptor(masterKey string) *Encryptor {
	sum := sha256.Sum256([]byte(masterKey))
	return &Encryptor{key: sum[:]}
}

func (e *Encryptor) Encrypt(plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(e.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func (e *Encryptor) Decrypt(ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(e.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < gcm.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	nonce := ciphertext[:gcm.NonceSize()]
	data := ciphertext[gcm.NonceSize():]
	return gcm.Open(nil, nonce, data, nil)
}

func (e *Encryptor) EncryptString(plaintext string) (string, error) {
	enc, err := e.Encrypt([]byte(plaintext))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(enc), nil
}

func (e *Encryptor) DecryptString(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", err
	}
	dec, err := e.Decrypt(raw)
	if err != nil {
		return "", err
	}
	return string(dec), nil
}

// SHA256Hex computes the hex-encoded SHA-256 checksum of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// HashToken hashes a one-time enrollment token so plaintext tokens are never stored.
func HashToken(token string) string {
	return SHA256Hex([]byte(token))
}

// MaskSecret hides the middle of a sensitive string, exposing only the last 4 chars.
func MaskSecret(secret string) string {
	s := strings.TrimSpace(secret)
	if len(s) <= 6 {
		return "******"
	}
	return strings.Repeat("*", 8) + s[len(s)-4:]
}

// RedactLog removes private keys, PSKs, passwords, Telegram bot tokens, JSON/TOML secrets, and bearer tokens from log strings.
func RedactLog(input string) string {
	out := input
	for _, rule := range secretRules {
		out = rule.re.ReplaceAllString(out, rule.repl)
	}
	return out
}

// NewID generates a cryptographically random prefixed identifier.
func NewID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s_%s", prefix, hex.EncodeToString(b))
}

// RandomToken generates a cryptographically secure URL-safe random token.
func RandomToken(bytesLen int) string {
	b := make([]byte, bytesLen)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
