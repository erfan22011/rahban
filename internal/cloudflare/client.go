package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"sentinel/internal/models"
	"sentinel/internal/security"
)

// Client wraps the Cloudflare API v4 for safe DNS subdomain switching with rollback.
type Client struct {
	httpClient *http.Client
	baseURL    string
	encryptor  *security.Encryptor
}

func NewClient(encryptor *security.Encryptor) *Client {
	return &Client{
		httpClient: &http.Client{Timeout: 12 * time.Second},
		baseURL:    "https://api.cloudflare.com/client/v4",
		encryptor:  encryptor,
	}
}

// SetBaseURL allows pointing the client at a local test server in unit/integration tests.
func (c *Client) SetBaseURL(url string) {
	c.baseURL = strings.TrimRight(url, "/")
}

type cfResponse struct {
	Success bool            `json:"success"`
	Errors  []cfError       `json:"errors"`
	Result  json.RawMessage `json:"result"`
}

type cfError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type cfDNSRecordPayload struct {
	ID      string `json:"id,omitempty"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
}

// SwitchResult reports the outcome of a DNS switch or rollback operation.
type SwitchResult struct {
	RecordID        string    `json:"record_id"`
	Name            string    `json:"name"`
	PreviousContent string    `json:"previous_content"`
	NewContent      string    `json:"new_content"`
	Proxied         bool      `json:"proxied"`
	Simulated       bool      `json:"simulated"`
	Message         string    `json:"message"`
	SwitchedAt      time.Time `json:"switched_at"`
}

// VerifyToken checks whether the Cloudflare API token is valid (returns error if not).
func (c *Client) VerifyToken(ctx context.Context, acc *models.CloudflareAccount) error {
	if acc.DryRun {
		return nil
	}
	token, err := c.encryptor.DecryptString(acc.TokenEncrypted)
	if err != nil {
		return fmt.Errorf("decrypt token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/user/tokens/verify", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	var cf cfResponse
	if err := json.NewDecoder(resp.Body).Decode(&cf); err != nil {
		return err
	}
	if !cf.Success || resp.StatusCode >= 400 {
		return fmt.Errorf("cloudflare token verify failed: %s", formatErrors(cf.Errors))
	}
	return nil
}

// RemoteRecord represents a live DNS record returned by Cloudflare API v4.
type RemoteRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
}

// ListRecords fetches live DNS records (A/AAAA/CNAME) for the configured Cloudflare zone.
func (c *Client) ListRecords(ctx context.Context, acc *models.CloudflareAccount) ([]RemoteRecord, error) {
	if acc == nil {
		return nil, errors.New("account is required")
	}
	if acc.DryRun {
		return []RemoteRecord{}, nil
	}
	if strings.TrimSpace(acc.ZoneID) == "" {
		return nil, errors.New("cloudflare zone_id is required")
	}
	token, err := c.encryptor.DecryptString(acc.TokenEncrypted)
	if err != nil {
		return nil, fmt.Errorf("decrypt token: %w", err)
	}
	apiURL := fmt.Sprintf("%s/zones/%s/dns_records?per_page=100", c.baseURL, url.PathEscape(acc.ZoneID))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var cf cfResponse
	if err := json.NewDecoder(resp.Body).Decode(&cf); err != nil {
		return nil, err
	}
	if !cf.Success || resp.StatusCode >= 400 {
		return nil, fmt.Errorf("cloudflare list records failed: %s", formatErrors(cf.Errors))
	}
	var all []RemoteRecord
	if err := json.Unmarshal(cf.Result, &all); err != nil {
		return nil, err
	}
	out := make([]RemoteRecord, 0, len(all))
	for _, r := range all {
		t := strings.ToUpper(strings.TrimSpace(r.Type))
		if t == "A" || t == "AAAA" || t == "CNAME" {
			out = append(out, r)
		}
	}
	return out, nil
}

// UpdateDNSRecord updates a Cloudflare subdomain record (A/AAAA/CNAME).
// When account.DryRun is true, no external call is made and Simulated=true is explicitly returned.
func (c *Client) UpdateDNSRecord(ctx context.Context, acc *models.CloudflareAccount, rec *models.DNSRecord, newContent string, proxied bool, reason string) (SwitchResult, error) {
	if acc == nil || rec == nil {
		return SwitchResult{}, errors.New("account and record are required")
	}
	newContent = strings.TrimSpace(newContent)
	if newContent == "" {
		return SwitchResult{}, errors.New("new DNS content cannot be empty")
	}
	prev := rec.Content
	now := time.Now().UTC()

	if acc.DryRun {
		rec.PreviousContent = prev
		rec.PreviousProxied = rec.Proxied
		rec.Content = newContent
		rec.Proxied = proxied
		rec.LastSwitchAt = now
		rec.LastSwitchReason = reason
		rec.Simulated = true
		return SwitchResult{
			RecordID:        rec.ID,
			Name:            rec.Name,
			PreviousContent: prev,
			NewContent:      newContent,
			Proxied:         proxied,
			Simulated:       true,
			Message:         "Dry-run / simulated DNS switch recorded (no real Cloudflare API call made)",
			SwitchedAt:      now,
		}, nil
	}

	token, err := c.encryptor.DecryptString(acc.TokenEncrypted)
	if err != nil {
		return SwitchResult{}, fmt.Errorf("decrypt cloudflare token: %w", err)
	}

	recordID := rec.CloudflareRecID
	if recordID == "" {
		foundID, err := c.findRecordID(ctx, token, acc.ZoneID, rec.Name, rec.Type)
		if err != nil {
			return SwitchResult{}, err
		}
		recordID = foundID
		rec.CloudflareRecID = foundID
	}

	ttl := rec.TTL
	if ttl < 1 {
		ttl = 60
	}
	payload := cfDNSRecordPayload{
		Type:    rec.Type,
		Name:    rec.Name,
		Content: newContent,
		TTL:     ttl,
		Proxied: proxied,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return SwitchResult{}, err
	}

	apiURL := fmt.Sprintf("%s/zones/%s/dns_records/%s", c.baseURL, url.PathEscape(acc.ZoneID), url.PathEscape(recordID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, apiURL, bytes.NewReader(body))
	if err != nil {
		return SwitchResult{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return SwitchResult{}, err
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	var cf cfResponse
	if err := json.Unmarshal(raw, &cf); err != nil {
		return SwitchResult{}, fmt.Errorf("decode cloudflare response: %w", err)
	}
	if !cf.Success || resp.StatusCode >= 400 {
		return SwitchResult{}, fmt.Errorf("cloudflare update failed: %s", formatErrors(cf.Errors))
	}

	rec.PreviousContent = prev
	rec.PreviousProxied = rec.Proxied
	rec.Content = newContent
	rec.Proxied = proxied
	rec.LastSwitchAt = now
	rec.LastSwitchReason = reason
	rec.Simulated = false

	return SwitchResult{
		RecordID:        rec.ID,
		Name:            rec.Name,
		PreviousContent: prev,
		NewContent:      newContent,
		Proxied:         proxied,
		Simulated:       false,
		Message:         "Cloudflare DNS record updated successfully",
		SwitchedAt:      now,
	}, nil
}

// RollbackDNSRecord restores a DNS record to its previous content and proxy status.
func (c *Client) RollbackDNSRecord(ctx context.Context, acc *models.CloudflareAccount, rec *models.DNSRecord) (SwitchResult, error) {
	if rec.PreviousContent == "" {
		return SwitchResult{}, errors.New("no previous DNS content recorded for rollback")
	}
	return c.UpdateDNSRecord(ctx, acc, rec, rec.PreviousContent, rec.PreviousProxied, "rollback")
}

func (c *Client) findRecordID(ctx context.Context, token, zoneID, name, recType string) (string, error) {
	q := url.Values{}
	q.Set("name", name)
	q.Set("type", recType)
	apiURL := fmt.Sprintf("%s/zones/%s/dns_records?%s", c.baseURL, url.PathEscape(zoneID), q.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	var cf cfResponse
	if err := json.NewDecoder(resp.Body).Decode(&cf); err != nil {
		return "", err
	}
	if !cf.Success {
		return "", fmt.Errorf("cloudflare lookup failed: %s", formatErrors(cf.Errors))
	}
	var list []cfDNSRecordPayload
	if err := json.Unmarshal(cf.Result, &list); err != nil {
		return "", err
	}
	if len(list) == 0 {
		return "", fmt.Errorf("dns record %s (%s) not found in zone", name, recType)
	}
	return list[0].ID, nil
}

func formatErrors(errs []cfError) string {
	if len(errs) == 0 {
		return "unknown error"
	}
	parts := make([]string, 0, len(errs))
	for _, e := range errs {
		parts = append(parts, fmt.Sprintf("[%d] %s", e.Code, e.Message))
	}
	return strings.Join(parts, "; ")
}
