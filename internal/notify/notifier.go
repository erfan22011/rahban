package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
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
	TelegramTokenEnc    string `json:"-"`
	MaskedTelegramToken string `json:"masked_telegram_token"`
	WebhookEnabled      bool   `json:"webhook_enabled"`
	WebhookURLEnc       string `json:"-"`
	MaskedWebhookURL    string `json:"masked_webhook_url"`
	MinSeverity         string `json:"min_severity"` // info | warning | error | critical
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
	if !cfg.Enabled || !severityMeets(ev.Severity, cfg.MinSeverity) {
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
