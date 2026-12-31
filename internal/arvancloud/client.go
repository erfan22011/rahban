package arvancloud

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

// Client wraps the ArvanCloud CDN DNS API v4 for real DNS failover even during
// international internet disruptions affecting Cloudflare.
type Client struct {
	httpClient *http.Client
	baseURL    string
	encryptor  *security.Encryptor
}

func NewClient(encryptor *security.Encryptor) *Client {
	return &Client{
		httpClient: &http.Client{Timeout: 12 * time.Second},
		baseURL:    "https://napi.arvancloud.ir/cdn/4.0",
		encryptor:  encryptor,
	}
}

// SetBaseURL overrides the API base URL for testing.
func (c *Client) SetBaseURL(u string) {
	c.baseURL = strings.TrimRight(u, "/")
}

// SwitchResult reports the outcome of an ArvanCloud DNS update or rollback.
type SwitchResult struct {
	RecordID        string    `json:"record_id"`
	Name            string    `json:"name"`
	Provider        string    `json:"provider"`
	PreviousContent string    `json:"previous_content"`
	NewContent      string    `json:"new_content"`
	Proxied         bool      `json:"proxied"`
	Simulated       bool      `json:"simulated"`
	Message         string    `json:"message"`
	SwitchedAt      time.Time `json:"switched_at"`
}

type arvanListResp struct {
	Data []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"data"`
	Message string `json:"message"`
}

// VerifyToken checks whether the ArvanCloud API key can read the configured domain.
func (c *Client) VerifyToken(ctx context.Context, acc *models.CloudflareAccount) error {
	if acc.DryRun {
		return nil
	}
	if strings.TrimSpace(acc.Domain) == "" {
		return errors.New("arvancloud domain is required")
	}
	token, err := c.encryptor.DecryptString(acc.TokenEncrypted)
	if err != nil {
		return fmt.Errorf("decrypt arvancloud token: %w", err)
	}
	apiURL := fmt.Sprintf("%s/domains/%s/dns-records", c.baseURL, url.PathEscape(acc.Domain))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Apikey "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("arvancloud verify failed: HTTP %d", resp.StatusCode)
	}
	return nil
}

// RemoteRecord represents a live DNS record returned by ArvanCloud CDN DNS API v4.
type RemoteRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
}

// ListRecords fetches live DNS records (A/AAAA/CNAME) for the configured ArvanCloud domain.
func (c *Client) ListRecords(ctx context.Context, acc *models.CloudflareAccount) ([]RemoteRecord, error) {
	if acc == nil {
		return nil, errors.New("account is required")
	}
	if acc.DryRun {
		return []RemoteRecord{}, nil
	}
	domain := strings.TrimSpace(acc.Domain)
	if domain == "" {
		return nil, errors.New("arvancloud domain is required")
	}
	token, err := c.encryptor.DecryptString(acc.TokenEncrypted)
	if err != nil {
		return nil, fmt.Errorf("decrypt arvancloud token: %w", err)
	}
	apiURL := fmt.Sprintf("%s/domains/%s/dns-records?per_page=100", c.baseURL, url.PathEscape(domain))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Apikey "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("arvancloud list records failed: HTTP %d", resp.StatusCode)
	}
	var raw struct {
		Data []struct {
			ID    string          `json:"id"`
			Name  string          `json:"name"`
			Type  string          `json:"type"`
			TTL   int             `json:"ttl"`
			Cloud bool            `json:"cloud"`
			Value json.RawMessage `json:"value"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}
	out := make([]RemoteRecord, 0, len(raw.Data))
	for _, r := range raw.Data {
		t := strings.ToUpper(strings.TrimSpace(r.Type))
		if t != "A" && t != "AAAA" && t != "CNAME" {
			continue
		}
		content := ""
		if len(r.Value) > 0 {
			type valObj struct {
				IP   string `json:"ip"`
				Host string `json:"host"`
			}
			var arr []valObj
			var obj valObj
			if json.Unmarshal(r.Value, &arr) == nil && len(arr) > 0 {
				if arr[0].IP != "" {
					content = arr[0].IP
				} else {
					content = arr[0].Host
				}
			} else if json.Unmarshal(r.Value, &obj) == nil {
				if obj.IP != "" {
					content = obj.IP
				} else {
					content = obj.Host
				}
			}
		}
		fqdn := r.Name
		if fqdn == "@" || fqdn == "" {
			fqdn = domain
		} else if !strings.HasSuffix(fqdn, "."+domain) && fqdn != domain {
			fqdn = fqdn + "." + domain
		}
		out = append(out, RemoteRecord{
			ID:      r.ID,
			Type:    t,
			Name:    fqdn,
			Content: content,
			TTL:     r.TTL,
			Proxied: r.Cloud,
		})
	}
	return out, nil
}

// UpdateDNSRecord updates an ArvanCloud DNS record (A/AAAA/CNAME).
// When account.DryRun is true, no external request is made and Simulated=true is returned honestly.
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
			Provider:        "arvancloud",
			PreviousContent: prev,
			NewContent:      newContent,
			Proxied:         proxied,
			Simulated:       true,
			Message:         "Dry-run ArvanCloud DNS switch recorded (no external API call made)",
			SwitchedAt:      now,
		}, nil
	}

	token, err := c.encryptor.DecryptString(acc.TokenEncrypted)
	if err != nil {
		return SwitchResult{}, fmt.Errorf("decrypt arvancloud token: %w", err)
	}
	domain := strings.TrimSpace(acc.Domain)
	if domain == "" {
		return SwitchResult{}, errors.New("arvancloud domain is required")
	}
	recordID := rec.CloudflareRecID
	if recordID == "" {
		foundID, err := c.findRecordID(ctx, token, domain, rec.Name, rec.Type)
		if err != nil {
			return SwitchResult{}, err
		}
		recordID = foundID
		rec.CloudflareRecID = foundID
	}

	ttl := rec.TTL
	if ttl < 120 {
		ttl = 120
	}
	shortName := strings.TrimSuffix(rec.Name, "."+domain)
	if shortName == domain || shortName == "" {
		shortName = "@"
	}
	valuePayload := []map[string]any{{"ip": newContent}}
	if strings.EqualFold(rec.Type, "CNAME") {
		valuePayload = []map[string]any{{"host": newContent}}
	}
	body, err := json.Marshal(map[string]any{
		"name":  shortName,
		"type":  strings.ToLower(rec.Type),
		"value": valuePayload,
		"ttl":   ttl,
		"cloud": proxied,
	})
	if err != nil {
		return SwitchResult{}, err
	}
	apiURL := fmt.Sprintf("%s/domains/%s/dns-records/%s", c.baseURL, url.PathEscape(domain), url.PathEscape(recordID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, apiURL, bytes.NewReader(body))
	if err != nil {
		return SwitchResult{}, err
	}
	req.Header.Set("Authorization", "Apikey "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return SwitchResult{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode >= 300 {
		return SwitchResult{}, fmt.Errorf("arvancloud update failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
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
		Provider:        "arvancloud",
		PreviousContent: prev,
		NewContent:      newContent,
		Proxied:         proxied,
		Simulated:       false,
		Message:         "ArvanCloud DNS record updated successfully",
		SwitchedAt:      now,
	}, nil
}

// RollbackDNSRecord restores an ArvanCloud DNS record to its previous value.
func (c *Client) RollbackDNSRecord(ctx context.Context, acc *models.CloudflareAccount, rec *models.DNSRecord) (SwitchResult, error) {
	if rec.PreviousContent == "" {
		return SwitchResult{}, errors.New("no previous DNS content recorded for rollback")
	}
	return c.UpdateDNSRecord(ctx, acc, rec, rec.PreviousContent, rec.PreviousProxied, "rollback")
}

func (c *Client) findRecordID(ctx context.Context, token, domain, name, recType string) (string, error) {
	apiURL := fmt.Sprintf("%s/domains/%s/dns-records", c.baseURL, url.PathEscape(domain))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Apikey "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("arvancloud lookup failed: HTTP %d", resp.StatusCode)
	}
	var out arvanListResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&out); err != nil {
		return "", err
	}
	shortName := strings.TrimSuffix(name, "."+domain)
	if shortName == domain {
		shortName = "@"
	}
	for _, r := range out.Data {
		if strings.EqualFold(r.Type, recType) && (strings.EqualFold(r.Name, name) || strings.EqualFold(r.Name, shortName)) {
			return r.ID, nil
		}
	}
	return "", fmt.Errorf("arvancloud dns record %s (%s) not found in domain %s", name, recType, domain)
}
