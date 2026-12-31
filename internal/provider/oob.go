package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"sentinel/internal/security"
)

// Config holds optional Out-Of-Band / Cloud Provider power recovery settings.
// CRITICAL: Enabled MUST default to false.
type Config struct {
	Enabled        bool   `json:"enabled"`
	Provider       string `json:"provider"` // hetzner | vultr | generic
	ServerRef      string `json:"server_ref"`
	MaskedToken    string `json:"masked_token"`
	TokenEncrypted string `json:"token_encrypted,omitempty"`
	Endpoint       string `json:"endpoint,omitempty"`
}

// Sanitized returns a copy safe for HTTP API responses (never leaks encrypted token blobs).
func (c Config) Sanitized() Config {
	c.TokenEncrypted = ""
	return c
}

// Manager performs explicit provider-level reboot ONLY when enabled and configured.
type Manager struct {
	encryptor *security.Encryptor
	client    *http.Client
}

func NewManager(enc *security.Encryptor) *Manager {
	return &Manager{
		encryptor: enc,
		client: &http.Client{
			Timeout: 12 * time.Second,
			Transport: &http.Transport{
				DialContext: security.SafeDialContext(8 * time.Second),
			},
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return errors.New("redirects are blocked for security")
			},
		},
	}
}

// Reboot triggers an out-of-band power cycle via provider API.
// Returns an explicit error if disabled — software never fakes powering on an unreachable host.
func (m *Manager) Reboot(ctx context.Context, cfg Config) error {
	if !cfg.Enabled {
		return errors.New("provider OOB recovery is disabled by default")
	}
	if cfg.TokenEncrypted == "" || cfg.ServerRef == "" {
		return errors.New("provider token and server_ref are required")
	}
	token, err := m.encryptor.DecryptString(cfg.TokenEncrypted)
	if err != nil {
		return fmt.Errorf("decrypt provider token: %w", err)
	}

	var apiURL string
	var body []byte
	switch cfg.Provider {
	case "hetzner":
		apiURL = "https://api.hetzner.cloud/v1/servers/" + url.PathEscape(cfg.ServerRef) + "/actions/reboot"
		body = []byte("{}")
	case "vultr":
		apiURL = "https://api.vultr.com/v2/instances/" + url.PathEscape(cfg.ServerRef) + "/reboot"
		body = []byte("{}")
	case "generic":
		if !strings.HasPrefix(cfg.Endpoint, "https://") {
			return errors.New("generic OOB endpoint must use https://")
		}
		apiURL = cfg.Endpoint
		body, _ = json.Marshal(map[string]string{"server_ref": cfg.ServerRef, "action": "reboot"})
	default:
		return fmt.Errorf("unsupported provider: %s", cfg.Provider)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := m.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("provider API returned HTTP %d", resp.StatusCode)
	}
	return nil
}
