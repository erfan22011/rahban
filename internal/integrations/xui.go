package integrations

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os/exec"
	"strings"
	"time"

	"sentinel/internal/security"
)

// XUIConfig configures optional 3X-UI / Sanaei Xray inbound traffic monitoring.
// CRITICAL: Enabled MUST default to false.
type XUIConfig struct {
	Enabled        bool   `json:"enabled"`
	BaseURL        string `json:"base_url"`
	Username       string `json:"username"`
	PasswordEnc    string `json:"-"`
	MaskedPassword string `json:"masked_password"`
	DryRun         bool   `json:"dry_run"`
}

// DetectResult reports read-only detection of local 3X-UI / Xray services.
type DetectResult struct {
	Detected  bool   `json:"detected"`
	Service   string `json:"service"`
	Installed bool   `json:"installed"`
	Message   string `json:"message"`
}

// InboundStat holds read-only upload/download traffic counters for a single 3X-UI inbound.
type InboundStat struct {
	ID        int    `json:"id"`
	Remark    string `json:"remark"`
	Protocol  string `json:"protocol"`
	Port      int    `json:"port"`
	Enable    bool   `json:"enable"`
	UpBytes   int64  `json:"up_bytes"`
	DownBytes int64  `json:"down_bytes"`
	Simulated bool   `json:"simulated"`
}

type XUIManager struct {
	encryptor *security.Encryptor
}

func NewXUIManager(enc *security.Encryptor) *XUIManager {
	return &XUIManager{encryptor: enc}
}

// DetectLocal checks read-only whether x-ui / 3x-ui / xray is installed on the host.
// Never modifies any 3X-UI or Xray configuration.
func (m *XUIManager) DetectLocal() DetectResult {
	for _, bin := range []string{"x-ui", "3x-ui", "xray"} {
		if _, err := exec.LookPath(bin); err == nil {
			return DetectResult{
				Detected:  true,
				Service:   bin,
				Installed: true,
				Message:   fmt.Sprintf("سرویس/باینری %s شناسایی شد. برای پایش اینباندها می‌توانید این ماژول را فعال کنید.", bin),
			}
		}
	}
	return DetectResult{
		Detected:  false,
		Installed: false,
		Message:   "پنل 3X-UI / Xray روی این سیستم شناسایی نشد (می‌توانید آدرس API آن را به‌صورت دستی تنظیم کنید).",
	}
}

// FetchInbounds reads inbound upload/download traffic statistics from 3X-UI API when enabled.
// When DryRun is true, returns clearly labeled simulated sample stats.
func (m *XUIManager) FetchInbounds(ctx context.Context, cfg XUIConfig) ([]InboundStat, error) {
	if !cfg.Enabled {
		return nil, errors.New("پایش 3X-UI / Xray به‌صورت پیش‌فرض خاموش است")
	}
	if cfg.DryRun {
		return []InboundStat{
			{ID: 1, Remark: "VLESS-WS-Sample (Sim)", Protocol: "vless", Port: 443, Enable: true, UpBytes: 1843200000, DownBytes: 9420800000, Simulated: true},
			{ID: 2, Remark: "Trojan-TLS-Sample (Sim)", Protocol: "trojan", Port: 8443, Enable: true, UpBytes: 612400000, DownBytes: 3180200000, Simulated: true},
		}, nil
	}
	if cfg.BaseURL == "" || cfg.Username == "" || cfg.PasswordEnc == "" {
		return nil, errors.New("base_url, username, and password are required for live 3X-UI monitoring")
	}
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("invalid 3X-UI base_url")
	}
	password, err := m.encryptor.DecryptString(cfg.PasswordEnc)
	if err != nil {
		return nil, fmt.Errorf("decrypt 3x-ui password: %w", err)
	}

	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Timeout: 10 * time.Second,
		Jar:     jar,
		Transport: &http.Transport{
			DialContext: security.SafeDialContext(5 * time.Second),
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("redirects are blocked")
		},
	}

	base := strings.TrimRight(cfg.BaseURL, "/")
	form := url.Values{}
	form.Set("username", cfg.Username)
	form.Set("password", password)

	loginReq, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/login", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginResp, err := client.Do(loginReq)
	if err != nil {
		return nil, err
	}
	_ = loginResp.Body.Close()
	if loginResp.StatusCode >= 300 {
		return nil, fmt.Errorf("3x-ui login failed with HTTP %d", loginResp.StatusCode)
	}

	listReq, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/panel/api/inbounds/list", nil)
	if err != nil {
		return nil, err
	}
	listResp, err := client.Do(listReq)
	if err != nil {
		return nil, err
	}
	defer listResp.Body.Close()
	if listResp.StatusCode >= 300 {
		return nil, fmt.Errorf("3x-ui inbounds list returned HTTP %d", listResp.StatusCode)
	}

	var payload struct {
		Success bool `json:"success"`
		Obj     []struct {
			ID       int    `json:"id"`
			Remark   string `json:"remark"`
			Protocol string `json:"protocol"`
			Port     int    `json:"port"`
			Enable   bool   `json:"enable"`
			Up       int64  `json:"up"`
			Down     int64  `json:"down"`
		} `json:"obj"`
	}
	if err := json.NewDecoder(io.LimitReader(listResp.Body, 4<<20)).Decode(&payload); err != nil {
		return nil, err
	}
	if !payload.Success {
		return nil, errors.New("3x-ui API returned success=false")
	}
	out := make([]InboundStat, 0, len(payload.Obj))
	for _, it := range payload.Obj {
		out = append(out, InboundStat{
			ID:        it.ID,
			Remark:    it.Remark,
			Protocol:  it.Protocol,
			Port:      it.Port,
			Enable:    it.Enable,
			UpBytes:   it.Up,
			DownBytes: it.Down,
		})
	}
	return out, nil
}
