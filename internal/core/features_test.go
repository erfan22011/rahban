package core_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"sentinel/internal/backhaul"
	"sentinel/internal/bootstrap"
	"sentinel/internal/models"
	"sentinel/internal/notify"
	"sentinel/internal/optimize"
	"sentinel/internal/provider"
	"sentinel/internal/traffic"
	"sentinel/internal/tunnel"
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

func TestRealWorldTunnelDiscoveryFiltersDummyAndDetectsServices(t *testing.T) {
	// Kernel dummy placeholders discovered on Ubuntu 22.04 must NOT be treated as tunnels
	for _, dummy := range []string{"gre0@NONE", "gretap0@NONE", "erspan0@NONE", "tunl0", "sit0"} {
		if _, ok := tunnel.ClassifyInterface(dummy); ok {
			t.Fatalf("dummy interface %q must be ignored", dummy)
		}
	}
	// Real active GRE tunnel with @NONE suffix must be normalized and detected
	if typ, ok := tunnel.ClassifyInterface("gre1@NONE"); !ok || typ != models.TunnelGRE {
		t.Fatalf("expected gre1@NONE -> gre, got typ=%s ok=%v", typ, ok)
	}
	// Real running services discovered on both Iran & Foreign servers
	if typ, ok := tunnel.ClassifyService("xray-rev-9876.service"); !ok || typ != models.TunnelXrayRev {
		t.Fatalf("expected xray-rev-9876.service -> xray_rev, got typ=%s ok=%v", typ, ok)
	}
	if typ, ok := tunnel.ClassifyService("backhaul.service"); !ok || typ != models.TunnelBackhaul {
		t.Fatalf("expected backhaul.service -> backhaul, got typ=%s ok=%v", typ, ok)
	}
	if typ, ok := tunnel.ClassifyService("hysteria-server.service"); !ok || typ != models.TunnelHysteria {
		t.Fatalf("expected hysteria-server.service -> hysteria, got typ=%s ok=%v", typ, ok)
	}
}

func TestSelfHealingCloudflareFailoverAndFailback(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()

	// Clear any seeded data so the test cluster is deterministic
	for _, s := range eng.Store.ListServers() {
		_ = eng.Store.DeleteServer(s.ID)
	}
	for _, tun := range eng.Store.ListTunnels() {
		_ = eng.Store.DeleteTunnel(tun.ID)
	}

	settings := eng.Store.GetSettings()
	settings.Failover.Enabled = true
	settings.Failover.AutoSwitchCloudflare = true
	settings.Failover.MinIndependentChecks = 2
	settings.Failover.RecoveryThreshold = 2
	settings.Failover.CooldownSec = 0
	if err := eng.Store.SaveSettings(settings); err != nil {
		t.Fatalf("SaveSettings failed: %v", err)
	}

	primary := &models.Server{
		ID: "srv_primary_cf", Name: "IR-Main", IP: "198.51.100.10",
		Role: models.RolePrimary, Status: models.StatusHealthy,
		Location: "iran",
		Metrics: models.ServerMetrics{
			CPUPercent: 15, RAMPercent: 25, LatencyMs: 30,
			ServiceHealthy: true, TunnelHealthy: true,
			RecordedAt: time.Now().UTC(),
		},
	}
	fallback := &models.Server{
		ID: "srv_fallback_cf", Name: "EU-Backup", IP: "203.0.113.20",
		Role: models.RoleStandby, Status: models.StatusStandby,
		Location: "foreign",
		Metrics: models.ServerMetrics{
			CPUPercent: 10, RAMPercent: 20, LatencyMs: 40,
			ServiceHealthy: true, TunnelHealthy: true,
			RecordedAt: time.Now().UTC(),
		},
	}
	if err := eng.Store.UpsertServer(primary); err != nil {
		t.Fatalf("upsert primary failed: %v", err)
	}
	if err := eng.Store.UpsertServer(fallback); err != nil {
		t.Fatalf("upsert fallback failed: %v", err)
	}

	bestTun := &models.Tunnel{
		ID: "tun_best_stealth", Name: "Best-Stealth-Tunnel",
		Type: models.TunnelBackhaulRev, Status: models.TunnelHealthy,
		SourceServerID: primary.ID, TargetServerID: fallback.ID,
		LatencyMs: 25, JitterMs: 2, PacketLossPct: 0,
		Ports: "443,2087", AutoHealEnabled: true,
	}
	if err := eng.Store.UpsertTunnel(bestTun); err != nil {
		t.Fatalf("upsert tunnel failed: %v", err)
	}

	encTok, err := eng.Encrypt.EncryptString("cf-dummy-token")
	if err != nil {
		t.Fatalf("encrypt token failed: %v", err)
	}
	acc := &models.CloudflareAccount{
		ID: "cf_acc_test", Name: "TestCF", Domain: "example.com",
		ZoneID: "zone123", TokenEncrypted: encTok, MaskedToken: "cf-***",
		DryRun: true, Enabled: true,
	}
	if err := eng.Store.UpsertCloudflareAccount(acc); err != nil {
		t.Fatalf("upsert cf account failed: %v", err)
	}

	rec := &models.DNSRecord{
		ID: "dns_rec_test", AccountID: acc.ID,
		Name: "app.example.com", Type: "A", Content: primary.IP,
		TTL: 60, Proxied: false,
		PrimaryServerID: primary.ID,
		FallbackOrder:   []string{fallback.ID},
		ActiveServerID:  primary.ID,
		PreservePorts:   true,
		AutoFailover:    true,
		AutoFailback:    true,
	}
	if err := eng.Store.UpsertDNSRecord(rec); err != nil {
		t.Fatalf("upsert dns record failed: %v", err)
	}

	// Simulate primary failure across MinIndependentChecks cycles
	p, _ := eng.Store.GetServer(primary.ID)
	p.Metrics.ServiceHealthy = false
	p.Metrics.TunnelHealthy = false
	p.Metrics.RecordedAt = time.Now().UTC()
	_ = eng.Store.UpsertServer(p)

	eng.EvaluateCluster(ctx)
	eng.EvaluateCluster(ctx)

	gotRec, ok := eng.Store.GetDNSRecord(rec.ID)
	if !ok {
		t.Fatal("dns record missing after failover")
	}
	if gotRec.ActiveServerID != fallback.ID || gotRec.Content != fallback.IP {
		t.Fatalf("expected DNS failover to fallback (%s/%s), got active=%s content=%s",
			fallback.ID, fallback.IP, gotRec.ActiveServerID, gotRec.Content)
	}

	cmds := eng.Store.PendingCommands(fallback.ID)
	foundApply := false
	for _, c := range cmds {
		if c.Action == "apply_route" &&
			c.Params["conflict_policy"] == "pause_and_restore" &&
			c.Params["preserve_ports"] == "true" &&
			c.Params["ports"] == "443,2087" &&
			c.Params["tunnel_id"] == bestTun.ID {
			foundApply = true
		}
	}
	if !foundApply {
		t.Fatalf("expected port-preserving pause_and_restore apply_route command on fallback, got %+v", cmds)
	}

	// Simulate primary recovery across RecoveryThreshold cycles
	p, _ = eng.Store.GetServer(primary.ID)
	p.Metrics.ServiceHealthy = true
	p.Metrics.TunnelHealthy = true
	_ = eng.Store.UpsertServer(p)

	eng.EvaluateCluster(ctx)
	eng.EvaluateCluster(ctx)

	gotRec, _ = eng.Store.GetDNSRecord(rec.ID)
	if gotRec.ActiveServerID != primary.ID || gotRec.Content != primary.IP {
		t.Fatalf("expected DNS auto-failback to primary (%s/%s), got active=%s content=%s",
			primary.ID, primary.IP, gotRec.ActiveServerID, gotRec.Content)
	}

	gotPrimary, _ := eng.Store.GetServer(primary.ID)
	gotFallback, _ := eng.Store.GetServer(fallback.ID)
	if gotPrimary.Status != models.StatusHealthy {
		t.Fatalf("expected recovered primary status healthy, got %s", gotPrimary.Status)
	}
	if gotFallback.Status != models.StatusStandby {
		t.Fatalf("expected temporary fallback status standby after failback, got %s", gotFallback.Status)
	}

	cmds = eng.Store.PendingCommands(fallback.ID)
	foundRestore := false
	for _, c := range cmds {
		if c.Action == "restore_conflicts" && c.Params["reason"] == "primary_recovered" {
			foundRestore = true
		}
	}
	if !foundRestore {
		t.Fatalf("expected restore_conflicts command on fallback after failback, got %+v", cmds)
	}
}

func TestNewSafeTransportsAndOptimizeProfiles(t *testing.T) {
	cases := map[string]models.TunnelType{
		"backhaul-tcpmux.service": models.TunnelBackhaulTCPMux,
		"backhaul-wssmux.service": models.TunnelBackhaulWSSMux,
		"backhaul-xwsmux.service": models.TunnelBackhaulXWsMux,
		"backhaul-anytls.service":  models.TunnelBackhaulAnyTLS,
		"backhaul-tun.service":     models.TunnelBackhaulTUN,
		"backhaul-xtcpmux.service": models.TunnelBackhaulXtcpmux,
	}
	for unit, want := range cases {
		if got, ok := tunnel.ClassifyService(unit); !ok || got != want {
			t.Fatalf("ClassifyService(%q) = (%s, %v), want (%s, true)", unit, got, ok, want)
		}
	}
	if got, ok := tunnel.ClassifyInterface("ipx-icmp1"); !ok || got != models.TunnelIPXICMP {
		t.Fatalf("expected ipx-icmp1 -> ipx_icmp, got %s (%v)", got, ok)
	}
	if got, ok := tunnel.ClassifyInterface("ipx-bip1"); !ok || got != models.TunnelIPXBIP {
		t.Fatalf("expected ipx-bip1 -> ipx_bip, got %s (%v)", got, ok)
	}

	bal := optimize.RenderConfig(optimize.ProfileBalanced)
	if !strings.Contains(bal, "net.ipv4.tcp_congestion_control = bbr") || !strings.Contains(bal, "net.core.default_qdisc = fq") {
		t.Fatalf("balanced optimize config missing bbr/fq: %s", bal)
	}
	game := optimize.RenderConfig(optimize.ProfileLowLatencyGaming)
	if !strings.Contains(game, "fq_codel") || !strings.Contains(game, "tcp_slow_start_after_idle = 0") {
		t.Fatalf("gaming optimize config missing low-latency tuning: %s", game)
	}
	ht := optimize.RenderConfig(optimize.ProfileHighThroughput)
	if !strings.Contains(ht, "33554432") {
		t.Fatalf("high_throughput optimize config missing 32MB buffer: %s", ht)
	}

	eng := newTestEngine(t)
	_, _ = eng.DiscoverLocalTunnels("unit-test")
}

func TestConcurrentTunnelsAndAutoStandbyFailover(t *testing.T) {
	eng := newTestEngine(t)
	for _, tun := range eng.Store.ListTunnels() {
		_ = eng.Store.DeleteTunnel(tun.ID)
	}

	pri := &models.Tunnel{
		ID: "tun_pri_grp", Name: "Primary-BH", Type: models.TunnelBackhaulTCPMux,
		SourceServerID: "srv_a", TargetServerID: "srv_b",
		TunnelPort: 3080, Ports: "443,2087", FailoverGroup: "main-443", Priority: 1,
		IsPrimary: true, Status: models.TunnelHealthy, AutoHealEnabled: true,
	}
	stb := &models.Tunnel{
		ID: "tun_stb_grp", Name: "Standby-BH", Type: models.TunnelBackhaulWSSMux,
		SourceServerID: "srv_a", TargetServerID: "srv_b",
		TunnelPort: 3081, Ports: "443,2087", FailoverGroup: "main-443", Priority: 2,
		IsBackup: true, Status: models.TunnelHealthy, AutoHealEnabled: true,
		LatencyMs: 30, JitterMs: 1,
	}
	if err := tunnel.ValidateConcurrentTunnel(pri, nil); err != nil {
		t.Fatalf("primary tunnel rejected: %v", err)
	}
	_ = eng.Store.UpsertTunnel(pri)

	// Identical config Ports with DIFFERENT TunnelPort MUST be allowed
	if err := tunnel.ValidateConcurrentTunnel(stb, []*models.Tunnel{pri}); err != nil {
		t.Fatalf("expected concurrent standby with identical config ports and unique tunnel_port to be allowed, got: %v", err)
	}
	// Duplicate TunnelPort on same server MUST be rejected
	dup := *stb
	dup.ID = "tun_dup"
	dup.TunnelPort = 3080
	if err := tunnel.ValidateConcurrentTunnel(&dup, []*models.Tunnel{pri}); err == nil {
		t.Fatal("expected duplicate tunnel_port on same server to be rejected")
	}
	_ = eng.Store.UpsertTunnel(stb)

	// Simulate primary tunnel failure -> EvaluateCluster must auto-promote standby
	pri.Status = models.TunnelDown
	_ = eng.Store.UpsertTunnel(pri)
	eng.EvaluateCluster(context.Background())

	gotPri, _ := eng.Store.GetTunnel(pri.ID)
	gotStb, _ := eng.Store.GetTunnel(stb.ID)
	if !gotStb.IsPrimary || gotPri.IsPrimary {
		t.Fatalf("expected standby promoted to primary; got pri.IsPrimary=%v stb.IsPrimary=%v", gotPri.IsPrimary, gotStb.IsPrimary)
	}
	cmds := eng.Store.PendingCommands("srv_a")
	foundSwitch := false
	for _, c := range cmds {
		if c.Action == "apply_route" && c.Params["tunnel_port"] == "3081" && c.Params["config_ports"] == "443,2087" {
			foundSwitch = true
		}
	}
	if !foundSwitch {
		t.Fatalf("expected apply_route command for promoted standby tunnel, got %+v", cmds)
	}
}

func TestTrafficSplitDisabledByDefaultAndFlowAffinity(t *testing.T) {
	eng := newTestEngine(t)
	if eng.Store.GetTrafficSplit().Enabled {
		t.Fatal("Traffic splitting MUST be disabled by default")
	}
	t1 := &models.Tunnel{ID: "t_s1", Status: models.TunnelHealthy}
	t2 := &models.Tunnel{ID: "t_s2", Status: models.TunnelHealthy}
	tuns := []*models.Tunnel{t1, t2}

	cfg := models.TrafficSplitConfig{
		Enabled: true, AffinityMode: "flow_hash", AutoExcludeDown: true,
		Rules: []models.TrafficSplitRule{
			{ID: "r1", Name: "PathA", Match: "all", TunnelID: "t_s1", Weight: 60, Enabled: true},
			{ID: "r2", Name: "PathB", Match: "all", TunnelID: "t_s2", Weight: 40, Enabled: true},
		},
	}
	comp := tunnel.ComputeSplitShares(cfg, tuns)
	if comp.ActiveShares["t_s1"] != 60 || comp.ActiveShares["t_s2"] != 40 {
		t.Fatalf("unexpected split shares: %+v", comp.ActiveShares)
	}
	pick1 := tunnel.PickTunnelForFlow(cfg, "user-42", tuns)
	pick2 := tunnel.PickTunnelForFlow(cfg, "user-42", tuns)
	if pick1 == "" || pick1 != pick2 {
		t.Fatalf("flow affinity violated: %s vs %s", pick1, pick2)
	}
	// Mark t1 down -> AutoExcludeDown must shift 100% to t2
	t1.Status = models.TunnelDown
	comp2 := tunnel.ComputeSplitShares(cfg, tuns)
	if comp2.ActiveShares["t_s2"] != 100 || comp2.ActiveShares["t_s1"] != 0 {
		t.Fatalf("expected 100%% on healthy t2 after t1 down, got %+v", comp2.ActiveShares)
	}
}

func TestMeshRotationDefaultOffAndTelegramBackupReport(t *testing.T) {
	eng := newTestEngine(t)
	if eng.Store.GetSettings().Failover.MeshRotationEnabled {
		t.Fatal("MeshRotationEnabled MUST be disabled by default")
	}
	if eng.GetNotifyConfig().SendBackupReport {
		t.Fatal("SendBackupReport (12h Telegram backup report) MUST be disabled by default")
	}

	gotMsg := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/sendMessage") {
			gotMsg = r.URL.Path
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	eng.Notifier.SetTelegramBaseURL(srv.URL)
	encTok, _ := eng.Encrypt.EncryptString("123456:report-token")
	eng.SetNotifyConfig(notify.Config{
		Enabled:           true,
		TelegramEnabled:   true,
		TelegramChatID:    "55555",
		TelegramTokenEnc:  encTok,
		SendBackupReport:  true,
		BackupReportHours: 12,
	})
	if err := eng.SendBackupStatusReport(context.Background(), "unit-test"); err != nil {
		t.Fatalf("SendBackupStatusReport failed: %v", err)
	}
	if !strings.Contains(gotMsg, "/sendMessage") {
		t.Fatalf("expected Telegram sendMessage call, got %q", gotMsg)
	}
}

func TestTrafficAuditOverheadAndBillingAnomaly(t *testing.T) {
	srvs := []*models.Server{
		{ID: "ir1", Name: "IR-01", IP: "198.51.100.10", Location: "iran"},
		{ID: "eu1", Name: "EU-01", IP: "203.0.113.20", Location: "foreign"},
	}
	recs := []models.TrafficRecord{
		{ID: "r1", ServerID: "ir1", RealPayloadGB: 100, TunnelRawGB: 118, DatacenterBilledGB: 150},
		{ID: "r2", ServerID: "eu1", RealPayloadGB: 100, TunnelRawGB: 108, DatacenterBilledGB: 105},
	}
	sum := traffic.ComputeAudit(srvs, recs)
	if sum.TotalRealPayloadGB != 200 || sum.TotalOverheadGB != 26 || sum.AnomalyCount != 1 {
		t.Fatalf("unexpected audit summary: %+v", sum)
	}
	if !sum.Items[0].RatioAnomaly || sum.Items[0].BillingMultiplier != 1.5 {
		t.Fatalf("expected billing anomaly 1.5x on IR-01, got %+v", sum.Items[0])
	}
	if sum.Items[1].RatioAnomaly {
		t.Fatalf("EU-01 should not trigger anomaly, got %+v", sum.Items[1])
	}
}

func TestBackhaulRealPlanAndTransports(t *testing.T) {
	transports := []string{"tcp", "tcpmux", "xtcpmux", "ws", "wss", "wsmux", "wssmux", "xwsmux", "anytls", "tun"}
	for _, tr := range transports {
		plan, tok, err := backhaul.BuildPlan(backhaul.PlanRequest{
			ID: "bh-" + tr, Transport: "backhaul_" + tr,
			ServerIP: "198.51.100.10", TunnelPort: 3080,
			Ports: []string{"443", "8080=9000"}, AcceptUDP: true,
		})
		if err != nil {
			t.Fatalf("BuildPlan(%s) failed: %v", tr, err)
		}
		if len(tok) != 64 {
			t.Fatalf("expected 64-hex random token, got len=%d", len(tok))
		}
		if !strings.Contains(plan.ServerConfig, `type = "`+tr+`"`) || !strings.Contains(plan.ServerConfig, `[listener]`) || !strings.Contains(plan.ServerConfig, `[ports]`) || !strings.Contains(plan.ClientConfig, `remote_addr = "198.51.100.10:3080"`) {
			t.Fatalf("unexpected generated config for %s:\n%s\n%s", tr, plan.ServerConfig, plan.ClientConfig)
		}
	}
	if _, _, err := backhaul.BuildPlan(backhaul.PlanRequest{ID: "bad;id", Transport: "tcp", TunnelPort: 3080}); err == nil {
		t.Fatal("expected shell-like ID to be rejected")
	}
}

var _ = provider.Config{}
