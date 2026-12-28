package security

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRedactLogCoversAllSecretFormats(t *testing.T) {
	cases := []struct {
		name   string
		input  string
		secret string
	}{
		{"wg_privatekey", "PrivateKey = SUPERSECRETKEY12345=", "SUPERSECRETKEY12345="},
		{"wg_psk", "PresharedKey = PSKSECRET999=", "PSKSECRET999="},
		{"password", "ssh password: MySecretPass123", "MySecretPass123"},
		{"bearer", "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc", "eyJhbGciOiJIUzI1NiJ9.abc"},
		{"telegram_url", "POST https://api.telegram.org/bot123456:AAH_SecretToken_999/sendMessage", "AAH_SecretToken_999"},
		{"json_token", `{"api_token":"cf_secret_token_xyz"}`, "cf_secret_token_xyz"},
		{"toml_psk", `psk = "base64SecretPsk=="`, "base64SecretPsk=="},
		{"query_token", "GET /ws?token=ADMINTOKEN12345678", "ADMINTOKEN12345678"},
		{"pem_block", "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQ\n-----END PRIVATE KEY-----", "MIIEvgIBADANBgkqhkiG9w0BAQ"},
	}
	for _, tc := range cases {
		out := RedactLog(tc.input)
		if strings.Contains(out, tc.secret) {
			t.Errorf("%s: secret %q leaked in %q", tc.name, tc.secret, out)
		}
		if !strings.Contains(out, "[REDACTED]") {
			t.Errorf("%s: expected [REDACTED] marker in %q", tc.name, out)
		}
	}
}

func TestEncryptorTamperAndWrongKey(t *testing.T) {
	e1 := NewEncryptor("master-key-one")
	e2 := NewEncryptor("master-key-two")
	ct, err := e1.EncryptString("top-secret-payload")
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	pt, err := e1.DecryptString(ct)
	if err != nil || pt != "top-secret-payload" {
		t.Fatalf("decrypt failed: pt=%q err=%v", pt, err)
	}
	if _, err := e2.DecryptString(ct); err == nil {
		t.Fatalf("wrong key must fail decryption")
	}
	if _, err := e1.DecryptString("corrupt!!!"); err == nil {
		t.Fatalf("corrupted ciphertext must fail decryption")
	}
}

func TestAuthManagerRBACRotationAndNonceBounds(t *testing.T) {
	a := NewAuthManager("initial-strong-admin-token", 5, false)
	if _, ok := a.Authenticate("wrong-token"); ok {
		t.Fatalf("invalid token must be rejected")
	}
	p, ok := a.Authenticate("initial-strong-admin-token")
	if !ok || p.Role != RoleAdmin {
		t.Fatalf("valid admin token should return RoleAdmin")
	}
	if err := a.RotateAdminToken("initial-strong-admin-token", "short"); err == nil {
		t.Fatalf("short rotated token must be rejected")
	}
	if err := a.RotateAdminToken("initial-strong-admin-token", "new-strong-admin-token-2026"); err != nil {
		t.Fatalf("rotation failed: %v", err)
	}
	if _, ok := a.Authenticate("initial-strong-admin-token"); ok {
		t.Fatalf("old token must be rejected after rotation")
	}
	if _, ok := a.Authenticate("new-strong-admin-token-2026"); !ok {
		t.Fatalf("new rotated token must be accepted")
	}

	// Rate limit (limit = 5)
	for i := 0; i < 5; i++ {
		if !a.AllowRate("198.51.100.5") {
			t.Fatalf("request %d within limit should pass", i+1)
		}
	}
	if a.AllowRate("198.51.100.5") {
		t.Fatalf("request exceeding rate limit must be blocked")
	}

	// Nonce replay + oversized + stale timestamp
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	if !a.ValidateNonce(ts, "nonce-abc-1") {
		t.Fatalf("fresh nonce must be accepted")
	}
	if a.ValidateNonce(ts, "nonce-abc-1") {
		t.Fatalf("replayed nonce must be rejected")
	}
	if a.ValidateNonce(ts, strings.Repeat("x", maxNonceLength+1)) {
		t.Fatalf("oversized nonce must be rejected")
	}
	staleTS := strconv.FormatInt(time.Now().Add(-5*time.Minute).Unix(), 10)
	if a.ValidateNonce(staleTS, "nonce-stale") {
		t.Fatalf("stale timestamp must be rejected")
	}
}

func TestSafeDialContextBlocksPrivateAndLoopback(t *testing.T) {
	dial := SafeDialContext(500 * time.Millisecond)
	blocked := []string{"127.0.0.1:80", "10.0.0.1:80", "169.254.169.254:80", "192.168.1.1:80"}
	for _, addr := range blocked {
		if conn, err := dial(context.Background(), "tcp", addr); err == nil {
			_ = conn.Close()
			t.Errorf("expected SSRF block for %s", addr)
		}
	}
}

func TestWSTicketLifecycleConcurrencyAndCap(t *testing.T) {
	a := NewAuthManager("strong-admin-token-phase4", 60, false)
	p := Principal{Name: "admin", Role: RoleAdmin}

	ticket, exp, err := a.IssueWSTicket(p)
	if err != nil || len(ticket) != 64 || !exp.After(time.Now().UTC()) {
		t.Fatalf("IssueWSTicket failed: len=%d err=%v", len(ticket), err)
	}
	if _, ok := a.ConsumeWSTicket("invalid-ticket"); ok {
		t.Fatalf("invalid ticket must be rejected")
	}
	// Concurrent redemption: exactly one caller must succeed.
	var wins int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got, ok := a.ConsumeWSTicket(ticket); ok && got.Role == RoleAdmin {
				atomic.AddInt32(&wins, 1)
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("expected exactly 1 successful redemption, got %d", wins)
	}
	// Reused ticket must fail.
	if _, ok := a.ConsumeWSTicket(ticket); ok {
		t.Fatalf("reused ticket must be rejected")
	}
	// Expired ticket must fail.
	expTicket, _, err := a.IssueWSTicket(p)
	if err != nil {
		t.Fatalf("IssueWSTicket expired setup: %v", err)
	}
	a.mu.Lock()
	entry := a.wsTickets[expTicket]
	entry.expiresAt = time.Now().UTC().Add(-time.Second)
	a.wsTickets[expTicket] = entry
	a.mu.Unlock()
	if _, ok := a.ConsumeWSTicket(expTicket); ok {
		t.Fatalf("expired ticket must be rejected")
	}
	// Capacity cap must fail closed.
	for i := 0; i < maxWSTickets; i++ {
		if _, _, err := a.IssueWSTicket(p); err != nil {
			t.Fatalf("unexpected cap error at %d: %v", i, err)
		}
	}
	if _, _, err := a.IssueWSTicket(p); err == nil {
		t.Fatalf("expected capacity exhaustion error when exceeding maxWSTickets")
	}
}

func TestPerAgentNonceIsolation(t *testing.T) {
	a := NewAuthManager("strong-admin-token-phase4", 60, false)
	ts := strconv.FormatInt(time.Now().Unix(), 10)

	// Same nonce string is isolated per agent.
	if !a.ValidateNonceForAgent("srv_a", ts, "shared-nonce-1") {
		t.Fatalf("srv_a fresh nonce must pass")
	}
	if a.ValidateNonceForAgent("srv_a", ts, "shared-nonce-1") {
		t.Fatalf("srv_a replay must be blocked")
	}
	if !a.ValidateNonceForAgent("srv_b", ts, "shared-nonce-1") {
		t.Fatalf("srv_b must be isolated from srv_a nonce namespace")
	}
	// Exhausting srv_a's per-agent quota must NOT starve srv_b.
	for i := 1; i < maxNoncesPerAgent; i++ {
		if !a.ValidateNonceForAgent("srv_a", ts, fmt.Sprintf("flood-%d", i)) {
			t.Fatalf("srv_a quota fill failed at %d", i)
		}
	}
	if a.ValidateNonceForAgent("srv_a", ts, "flood-overflow") {
		t.Fatalf("srv_a overflow must fail closed")
	}
	if !a.ValidateNonceForAgent("srv_b", ts, "healthy-nonce-after-a-flood") {
		t.Fatalf("srv_b must remain unaffected when srv_a hits per-agent quota")
	}
	// Reject empty, null-byte, control-char, and oversized agentID/nonce values.
	badInputs := [][2]string{
		{"", "valid-nonce"},
		{"srv\x00bad", "valid-nonce"},
		{"srv_ok", "nonce\x00bad"},
		{"srv\nbad", "valid-nonce"},
		{"srv_ok", "nonce\rbad"},
		{"srv\x7fbad", "valid-nonce"},
		{strings.Repeat("a", maxAgentIDLength+1), "valid-nonce"},
		{"srv_ok", strings.Repeat("n", maxNonceLength+1)},
	}
	for _, tc := range badInputs {
		if a.ValidateNonceForAgent(tc[0], ts, tc[1]) {
			t.Errorf("expected rejection for malformed agentID=%q nonce=%q", tc[0], tc[1])
		}
	}
}
