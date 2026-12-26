package core_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"sentinel/internal/bootstrap"
	"sentinel/internal/models"
	"sentinel/internal/notify"
	"sentinel/internal/provider"
)

func TestProviderOOBDisabledByDefault(t *testing.T) {
	eng := newTestEngine(t)
	cfg := eng.GetProviderConfig()
	if cfg.Enabled {
		t.Fatal("Provider OOB recovery MUST be disabled by default")
	}
	if err := eng.Provider.Reboot(context.Background(), cfg); err == nil {
		t.Fatal("expected error when calling Reboot while provider OOB is disabled")
	}
}

func TestBootstrapSSHValidationBlocksInjection(t *testing.T) {
	bad := bootstrap.Request{IP: "1.2.3.4; rm -rf /", SSHPort: 22, Username: "root"}
	if err := bootstrap.Validate(bad); err == nil {
		t.Fatal("expected invalid IP to be rejected")
	}
	badUser := bootstrap.Request{IP: "1.2.3.4", SSHPort: 22, Username: "root && id"}
	if err := bootstrap.Validate(badUser); err == nil {
		t.Fatal("expected injected username to be rejected")
	}
	okReq := bootstrap.Request{IP: "127.0.0.1", SSHPort: 22, Username: "root", DryRun: true}
	res, err := bootstrap.Discover(context.Background(), okReq)
	if err != nil || !res.DryRun {
		t.Fatalf("expected dry-run discovery to pass, got err=%v res=%+v", err, res)
	}
}

func TestBackupRetentionPrune(t *testing.T) {
	eng := newTestEngine(t)
	for i := 0; i < 5; i++ {
		if _, err := eng.Backup.CreateSnapshot("srv1", "test", "snap", []byte(`{"ok":true}`)); err != nil {
			t.Fatalf("CreateSnapshot %d failed: %v", i, err)
		}
	}
	removed := eng.Backup.Prune(2)
	if removed != 3 {
		t.Fatalf("expected 3 backups pruned, got %d", removed)
	}
	if got := len(eng.Store.ListBackups()); got != 2 {
		t.Fatalf("expected 2 backups remaining, got %d", got)
	}
}

func TestTelegramNotificationSenderMock(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/sendMessage") {
			called = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	eng := newTestEngine(t)
	eng.Notifier.SetTelegramBaseURL(srv.URL)
	encTok, _ := eng.Encrypt.EncryptString("123456:fake-bot-token")
	cfg := notify.Config{
		Enabled:          true,
		TelegramEnabled:  true,
		TelegramChatID:   "99999",
		TelegramTokenEnc: encTok,
		MinSeverity:      "warning",
	}
	err := eng.Notifier.SendEvent(context.Background(), cfg, models.Event{
		Severity: "critical",
		Message:  "test failover alert",
	})
	if err != nil || !called {
		t.Fatalf("expected telegram webhook call to succeed, called=%v err=%v", called, err)
	}
}

func TestTLSAutoDomainSelfSignedHotReload(t *testing.T) {
	eng := newTestEngine(t)
	st, err := eng.TLSAuto.ProvisionForDomain(context.Background(), "panel.example.com", "", "self_signed")
	if err != nil {
		t.Fatalf("ProvisionForDomain failed: %v", err)
	}
	if !st.Active || st.Domain != "panel.example.com" {
		t.Fatalf("unexpected SSL status: %+v", st)
	}
	cert, err := eng.TLSAuto.GetCertificate(nil)
	if err != nil || cert == nil {
		t.Fatalf("expected hot-reloaded certificate, err=%v", err)
	}
}

func TestProvisionValidationIranAndForeign(t *testing.T) {
	ir := bootstrap.ProvisionRequest{Name: "IR-01", Location: "iran", IP: "185.140.10.11", SSHPort: 22, Username: "root", DryRun: true}
	if err := bootstrap.ValidateProvision(&ir); err != nil {
		t.Fatalf("valid iran provision rejected: %v", err)
	}
	if ir.Role != "primary" || bootstrap.RegionLabel(ir.Location) != "Iran (IR)" {
		t.Fatalf("unexpected iran defaults: role=%s region=%s", ir.Role, bootstrap.RegionLabel(ir.Location))
	}

	eu := bootstrap.ProvisionRequest{Name: "DE-01", Location: "foreign", IP: "91.198.20.41", SSHPort: 22, Username: "root", DryRun: true}
	if err := bootstrap.ValidateProvision(&eu); err != nil {
		t.Fatalf("valid foreign provision rejected: %v", err)
	}
	if eu.Role != "transit" || bootstrap.RegionLabel(eu.Location) != "Foreign (EU/INT)" {
		t.Fatalf("unexpected foreign defaults: role=%s region=%s", eu.Role, bootstrap.RegionLabel(eu.Location))
	}

	badLoc := bootstrap.ProvisionRequest{Name: "X", Location: "mars", IP: "1.2.3.4"}
	if err := bootstrap.ValidateProvision(&badLoc); err == nil {
		t.Fatal("expected invalid location to be rejected")
	}
}

func TestXUIDisabledByDefaultAndDryRun(t *testing.T) {
	eng := newTestEngine(t)
	cfg := eng.GetXUIConfig()
	if cfg.Enabled {
		t.Fatal("3X-UI monitoring MUST be disabled by default")
	}
	if _, err := eng.XUI.FetchInbounds(context.Background(), cfg); err == nil {
		t.Fatal("expected error when fetching 3X-UI inbounds while disabled")
	}
	cfg.Enabled = true
	cfg.DryRun = true
	inbounds, err := eng.XUI.FetchInbounds(context.Background(), cfg)
	if err != nil || len(inbounds) == 0 || !inbounds[0].Simulated {
		t.Fatalf("expected simulated dry-run inbounds, got len=%d err=%v", len(inbounds), err)
	}
}

var _ = provider.Config{}
