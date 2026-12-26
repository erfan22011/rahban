package core_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"sentinel/internal/cloudflare"
	"sentinel/internal/config"
	"sentinel/internal/core"
	"sentinel/internal/models"
	"sentinel/internal/security"
)

func newTestEngine(t *testing.T) *core.Engine {
	t.Helper()
	cfg := config.CoreConfig{
		ListenAddr:       "127.0.0.1:0",
		DataDir:          t.TempDir(),
		MasterKey:        "test-master-key-32-bytes-minimum!",
		AdminToken:       "test-admin-token",
		DevMode:          true,
		EnableSim:        true,
		EnableMTLS:       false,
		MonitorNormalSec: 15,
		MonitorFastSec:   5,
		RateLimitPerMin:  500,
		LeaderID:         "test-leader",
	}
	eng, err := core.NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	return eng
}

func TestDefaultLoadBalancerIsDisabled(t *testing.T) {
	eng := newTestEngine(t)
	if eng.Store.GetLBConfig().Enabled {
		t.Fatal("CRITICAL: LoadBalancer MUST be disabled by default")
	}
}

func TestSecurityEncryptDecryptAndRedaction(t *testing.T) {
	enc := security.NewEncryptor("super-secret-master-key")
	secret := "cf-api-token-example-9988"
	ct, err := enc.EncryptString(secret)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	if ct == secret {
		t.Fatal("ciphertext equals plaintext")
	}
	pt, err := enc.DecryptString(ct)
	if err != nil || pt != secret {
		t.Fatalf("decrypt mismatch: got %q err=%v", pt, err)
	}
	redacted := security.RedactLog("PrivateKey = ABCDEF123456\nAuthorization: Bearer mytoken99")
	if redacted == "" || redacted == "PrivateKey = ABCDEF123456" {
		t.Fatal("expected secrets to be redacted")
	}
}

func TestPKIEnrollmentAndRevocation(t *testing.T) {
	eng := newTestEngine(t)
	_, csrPEM, err := security.GenerateECKeyAndCSR("edge-test-01")
	if err != nil {
		t.Fatalf("GenerateECKeyAndCSR: %v", err)
	}
	certPEM, rec, err := eng.PKI.SignAgentCSR(csrPEM, "srv_test_01", 30)
	if err != nil {
		t.Fatalf("SignAgentCSR: %v", err)
	}
	if len(certPEM) == 0 || rec.SerialNumber == "" {
		t.Fatal("expected valid signed certificate")
	}
	if eng.PKI.IsRevoked(rec.SerialNumber) {
		t.Fatal("new cert should not be revoked")
	}
	eng.PKI.MarkRevoked(rec.SerialNumber)
	if !eng.PKI.IsRevoked(rec.SerialNumber) {
		t.Fatal("expected cert to be revoked after MarkRevoked")
	}
}

func TestTransactionalBackupAndAutoRollback(t *testing.T) {
	eng := newTestEngine(t)
	state := "active_route=wg0"
	rolledBack := false

	_, err := eng.Backup.ExecuteTransactional(
		"srv_ir_edge1", "routing", "test route switch",
		[]byte(state),
		nil,
		func() error {
			state = "active_route=broken0"
			return nil
		},
		func() error {
			return errors.New("simulated connectivity check failure")
		},
		func(prev []byte) error {
			state = string(prev)
			rolledBack = true
			return nil
		},
	)
	if err == nil {
		t.Fatal("expected error when health check fails")
	}
	if !rolledBack || state != "active_route=wg0" {
		t.Fatalf("expected rollback to restore previous state, got %q", state)
	}
}

func TestCloudflareDNSSwitchAndRollbackMockAPI(t *testing.T) {
	var updatedContent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			updatedContent, _ = body["content"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": body})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	enc := security.NewEncryptor("cf-test-key")
	cf := cloudflare.NewClient(enc)
	cf.SetBaseURL(srv.URL)
	encTok, _ := enc.EncryptString("mock-cf-token-123456")
	acc := &models.CloudflareAccount{
		ID: "cf1", ZoneID: "zone123", Domain: "example.com",
		TokenEncrypted: encTok, DryRun: false, Enabled: true,
	}
	rec := &models.DNSRecord{
		ID: "dns1", AccountID: "cf1", CloudflareRecID: "rec1",
		Name: "edge.example.com", Type: "A", Content: "1.1.1.1", TTL: 60, Proxied: false,
	}

	res, err := cf.UpdateDNSRecord(context.Background(), acc, rec, "2.2.2.2", true, "failover")
	if err != nil {
		t.Fatalf("UpdateDNSRecord failed: %v", err)
	}
	if updatedContent != "2.2.2.2" || res.PreviousContent != "1.1.1.1" || res.Simulated {
		t.Fatalf("unexpected switch result: %+v updated=%q", res, updatedContent)
	}

	rb, err := cf.RollbackDNSRecord(context.Background(), acc, rec)
	if err != nil {
		t.Fatalf("RollbackDNSRecord failed: %v", err)
	}
	if rb.NewContent != "1.1.1.1" {
		t.Fatalf("expected rollback to 1.1.1.1, got %s", rb.NewContent)
	}
}

func TestFailoverAvoidsTrustingICMPOnlyAndSwitchesCloudflare(t *testing.T) {
	eng := newTestEngine(t)
	srv, ok := eng.Store.GetServer("srv_ir_edge1")
	if !ok {
		t.Fatal("expected simulated primary server")
	}
	// ICMP responds true, BUT service & tunnel are down -> must NOT be considered healthy!
	srv.Metrics.ICMPReachable = true
	srv.Metrics.ServiceHealthy = false
	srv.Metrics.TunnelHealthy = false
	srv.Metrics.PacketLossPercent = 50
	srv.Metrics.LatencyMs = 400
	srv.Metrics.RecordedAt = time.Now().UTC()
	srv.FailCount = 4
	_ = eng.Store.UpsertServer(srv)

	eng.EvaluateCluster(context.Background())

	after, _ := eng.Store.GetServer("srv_ir_edge1")
	if after.Status != models.StatusFailed {
		t.Fatalf("expected primary server to be marked failed even though ICMP was true, got %s", after.Status)
	}
	rec, _ := eng.Store.GetDNSRecord("dns_edge_sub")
	if rec.Content == "185.140.10.11" {
		t.Fatal("expected Cloudflare DNS record to switch away from failed primary IP")
	}
}
