package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"time"

	"sentinel/internal/models"
	"sentinel/internal/security"
)

// Config holds Telegram and generic Webhook notification settings.
// Tokens/URLs are stored encrypted with AES-256-GCM and never returned in plaintext.
type Config struct {
	Enabled             bool   `json:"enabled"`
	TelegramEnabled     bool   `json:"telegram_enabled"`
	TelegramChatID      string `json:"telegram_chat_id"`
	TelegramTokenEnc    string `json:"telegram_token_enc,omitempty"`
	MaskedTelegramToken string `json:"masked_telegram_token"`
	WebhookEnabled      bool   `json:"webhook_enabled"`
	WebhookURLEnc       string `json:"webhook_url_enc,omitempty"`
	MaskedWebhookURL    string `json:"masked_webhook_url"`
	MinSeverity         string `json:"min_severity"` // info | warning | error | critical
	AlertOnOutage       bool   `json:"alert_on_outage"`
	AlertOnRecovery     bool   `json:"alert_on_recovery"`
	AlertOnSwitch       bool   `json:"alert_on_switch"`
	SendBackupReport    bool   `json:"send_backup_report"`    // Optional 12h encrypted backup summary (default OFF)
	BackupReportHours   int    `json:"backup_report_hours"`   // Defaults to 12 when <= 0
}

// Sanitized returns a copy safe for HTTP API responses (never leaks encrypted secret blobs).
func (c Config) Sanitized() Config {
	c.TelegramTokenEnc = ""
	c.WebhookURLEnc = ""
	return c
}

type Notifier struct {
	encryptor *security.Encryptor
	client    *http.Client
	tgBase    string
}

func NewNotifier(enc *security.Encryptor) *Notifier {
	return &Notifier{
		encryptor: enc,
		client: &http.Client{
			Timeout: 8 * time.Second,
			Transport: &http.Transport{
				DialContext: security.SafeDialContext(5 * time.Second),
			},
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return errors.New("redirects are blocked for security")
			},
		},
		tgBase: "https://api.telegram.org",
	}
}

// SetTelegramBaseURL overrides the Telegram base URL (and transport for local httptest mocks).
func (n *Notifier) SetTelegramBaseURL(u string) {
	n.tgBase = u
	n.client.Transport = http.DefaultTransport
}

func (n *Notifier) SendEvent(ctx context.Context, cfg Config, ev models.Event) error {
	if !cfg.Enabled {
		return nil
	}
	evType := strings.ToLower(ev.Type)
	matchedCategory := false
	if strings.Contains(evType, "recover") || strings.Contains(evType, "heal") || strings.Contains(evType, "failback") {
		if !cfg.AlertOnRecovery {
			return nil
		}
		matchedCategory = true
	} else if strings.Contains(evType, "failover") || strings.Contains(evType, "switch") || strings.Contains(evType, "rotate") {
		if !cfg.AlertOnSwitch {
			return nil
		}
		matchedCategory = true
	} else if strings.Contains(evType, "down") || strings.Contains(evType, "fail") || strings.Contains(evType, "error") {
		if !cfg.AlertOnOutage {
			return nil
		}
		matchedCategory = true
	}
	if !matchedCategory && !severityMeets(ev.Severity, cfg.MinSeverity) {
		return nil
	}
	var errs []error
	if cfg.TelegramEnabled && cfg.TelegramTokenEnc != "" && cfg.TelegramChatID != "" {
		if err := n.sendTelegram(ctx, cfg, ev); err != nil {
			errs = append(errs, err)
		}
	}
	if cfg.WebhookEnabled && cfg.WebhookURLEnc != "" {
		if err := n.sendWebhook(ctx, cfg, ev); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// SendReport delivers periodic backup/health reports directly (independent of MinSeverity).
func (n *Notifier) SendReport(ctx context.Context, cfg Config, title, body string) error {
	if !cfg.Enabled || !cfg.TelegramEnabled || cfg.TelegramTokenEnc == "" || cfg.TelegramChatID == "" {
		return errors.New("telegram notifications are not enabled or configured")
	}
	return n.sendTelegram(ctx, cfg, models.Event{
		Severity: "info",
		Message:  title,
		Details:  body,
	})
}

// SendDocument uploads an encrypted backup file directly to Telegram via sendDocument.
func (n *Notifier) SendDocument(ctx context.Context, cfg Config, filename string, data []byte, caption string) error {
	if !cfg.Enabled || !cfg.TelegramEnabled || cfg.TelegramTokenEnc == "" || cfg.TelegramChatID == "" {
		return errors.New("telegram notifications are not enabled or configured")
	}
	tok, err := n.encryptor.DecryptString(cfg.TelegramTokenEnc)
	if err != nil {
		return fmt.Errorf("decrypt telegram token: %w", err)
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("chat_id", cfg.TelegramChatID)
	if caption != "" {
		_ = mw.WriteField("caption", security.RedactLog(caption))
	}
	fw, err := mw.CreateFormFile("document", filename)
	if err != nil {
		return err
	}
	if _, err := fw.Write(data); err != nil {
		return err
	}
	if err := mw.Close(); err != nil {
		return err
	}
	endpoint := fmt.Sprintf("%s/bot%s/sendDocument", n.tgBase, url.PathEscape(tok))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("telegram sendDocument returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (n *Notifier) sendTelegram(ctx context.Context, cfg Config, ev models.Event) error {
	tok, err := n.encryptor.DecryptString(cfg.TelegramTokenEnc)
	if err != nil {
		return fmt.Errorf("decrypt telegram token: %w", err)
	}
	text := fmt.Sprintf("[Sentinel | %s]\n%s\n%s", ev.Severity, ev.Message, ev.Details)
	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", n.tgBase, url.PathEscape(tok))
	body, _ := json.Marshal(map[string]string{
		"chat_id": cfg.TelegramChatID,
		"text":    security.RedactLog(text),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("telegram returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (n *Notifier) sendWebhook(ctx context.Context, cfg Config, ev models.Event) error {
	hookURL, err := n.encryptor.DecryptString(cfg.WebhookURLEnc)
	if err != nil {
		return fmt.Errorf("decrypt webhook url: %w", err)
	}
	body, _ := json.Marshal(ev)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hookURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func severityMeets(sev, minSev string) bool {
	order := map[string]int{"info": 1, "warning": 2, "error": 3, "critical": 4}
	sv, ok1 := order[sev]
	if !ok1 {
		return false
	}
	mv, ok2 := order[minSev]
	if !ok2 {
		mv = order["warning"]
	}
	return sv >= mv
}
