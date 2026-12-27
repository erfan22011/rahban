package core

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"sentinel/internal/backup"
	"sentinel/internal/cloudflare"
	"sentinel/internal/config"
	"sentinel/internal/failover"
	"sentinel/internal/healing"
	"sentinel/internal/integrations"
	"sentinel/internal/lb"
	"sentinel/internal/models"
	"sentinel/internal/monitor"
	"sentinel/internal/notify"
	"sentinel/internal/optimize"
	"sentinel/internal/provider"
	"sentinel/internal/security"
	"sentinel/internal/sim"
	"sentinel/internal/store"
	"sentinel/internal/tlsauto"
	"sentinel/internal/tunnel"
	"sentinel/internal/ws"
)

// Engine coordinates monitoring, discovery, backups, failover, self-healing,
// Cloudflare DNS switching, load balancing, PKI, notifications, SSL, and real-time event streaming.
type Engine struct {
	Cfg      config.CoreConfig
	Store    *store.Store
	Encrypt  *security.Encryptor
	PKI      *security.PKIManager
	Auth     *security.AuthManager
	Backup   *backup.Manager
	CF       *cloudflare.Client
	Failover *failover.Engine
	Healing  *healing.Engine
	LB       *lb.Manager
	Monitor  *monitor.Engine
	Notifier *notify.Notifier
	Provider *provider.Manager
	TLSAuto  *tlsauto.Manager
	XUI      *integrations.XUIManager
	Optimize *optimize.Manager
	Hub      *ws.Hub

	notifyMu    sync.RWMutex
	notifyCfg   notify.Config
	providerMu  sync.RWMutex
	providerCfg provider.Config
	xuiMu              sync.RWMutex
	xuiCfg             integrations.XUIConfig
	lastBackupReportAt time.Time
	opMu               sync.Mutex // Prevents conflicting concurrent network reconfigurations (split-brain guard)
}

func NewEngine(cfg config.CoreConfig) (*Engine, error) {
	st, err := store.NewStore(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("init store: %w", err)
	}
	enc := security.NewEncryptor(cfg.MasterKey)
	pki, err := security.NewPKIManager(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("init pki: %w", err)
	}
	// Hydrate persisted CRL revocations so revoked agents remain blocked across restarts.
	for _, c := range st.ListCertificates() {
		if c.Revoked {
			pki.MarkRevoked(c.SerialNumber)
		}
	}
	bkp, err := backup.NewManager(cfg.DataDir, st, enc)
	if err != nil {
		return nil, fmt.Errorf("init backup: %w", err)
	}
	tlsMgr, err := tlsauto.NewManager(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("init tlsauto: %w", err)
	}
	e := &Engine{
		Cfg:      cfg,
		Store:    st,
		Encrypt:  enc,
		PKI:      pki,
		Auth:     security.NewAuthManager(cfg.AdminToken, cfg.RateLimitPerMin, cfg.DevMode),
		Backup:   bkp,
		CF:       cloudflare.NewClient(enc),
		Failover: failover.NewEngine(),
		Healing:  healing.NewEngine(),
		LB:       lb.NewManager(),
		Monitor:  monitor.NewEngine(),
		Notifier: notify.NewNotifier(enc),
		Provider: provider.NewManager(enc),
		TLSAuto:  tlsMgr,
		XUI:      integrations.NewXUIManager(enc),
		Optimize: optimize.NewManager(),
		Hub:      ws.NewHub(),
		notifyCfg: notify.Config{
			Enabled:           false,
			MinSeverity:       "warning",
			AlertOnOutage:     true,
			AlertOnRecovery:   true,
			AlertOnSwitch:     true,
			SendBackupReport:  false, // Optional 12h backup report strictly OFF by default
			BackupReportHours: 12,
		},
		providerCfg: provider.Config{
			Enabled: false, // Optional, strictly OFF by default
		},
		xuiCfg: integrations.XUIConfig{
			Enabled: false, // Optional 3X-UI / Sanaei monitoring, strictly OFF by default
			DryRun:  true,
		},
	}
	if cfg.EnableSim {
		sim.SeedDemoData(st, enc)
	}
	return e, nil
}

// Start launches the adaptive background monitoring and self-healing loop.
// On a fresh non-simulation install with no tunnels registered yet, it performs
// a single read-only auto-discovery of existing interfaces and tunnel services.
func (e *Engine) Start(ctx context.Context) {
	if !e.Cfg.EnableSim && len(e.Store.ListTunnels()) == 0 {
		e.DiscoverLocalTunnels("startup-auto-discovery")
	}
	go func() {
		for {
			interval := e.Monitor.NextInterval(e.Store.ListServers(), e.Store.ListTunnels(), e.Store.GetSettings())
			select {
			case <-ctx.Done():
				return
			case <-time.After(interval):
				e.runCycle(ctx)
			}
		}
	}()
}

// DiscoverLocalTunnels safely scans existing local tunnel interfaces and running systemd
// tunnel services in read-only mode without modifying or overwriting any existing configuration.
func (e *Engine) DiscoverLocalTunnels(actor string) ([]models.Tunnel, int) {
	existing := make(map[string]bool)
	for _, t := range e.Store.ListTunnels() {
		existing[t.ID] = true
		if t.InterfaceName != "" {
			existing[strings.ToLower(t.InterfaceName)] = true
		}
	}
	serverID := "local"
	for _, s := range e.Store.ListServers() {
		serverID = s.ID
		break
	}
	_, ifaceTuns := tunnel.DiscoverLocalInterfaces(serverID)
	svcTuns := tunnel.DiscoverLocalServices(serverID)
	all := append(ifaceTuns, svcTuns...)
	added := 0
	out := make([]models.Tunnel, 0, len(all))
	for i := range all {
		t := all[i]
		out = append(out, t)
		if existing[t.ID] || existing[strings.ToLower(t.InterfaceName)] {
			continue
		}
		if err := e.Store.UpsertTunnel(&t); err == nil {
			added++
		}
	}
	if added > 0 {
		e.RecordEvent(models.Event{
			Type:     "tunnel_discovered",
			Severity: "info",
			ServerID: serverID,
			Message:  fmt.Sprintf("شناسایی خودکار انجام شد: %d تانل/سرویس قبلی ثبت شد (بدون تغییر پیکربندی)", added),
			Actor:    actor,
		})
	}
	return out, added
}

func (e *Engine) runCycle(ctx context.Context) {
	if e.Cfg.EnableSim {
		sim.Tick(e.Store)
	}
	e.EvaluateCluster(ctx)
	e.maybeSendScheduledBackupReport(ctx)
	e.BroadcastState()
}

func (e *Engine) maybeSendScheduledBackupReport(ctx context.Context) {
	cfg := e.GetNotifyConfig()
	if !cfg.Enabled || !cfg.TelegramEnabled || !cfg.SendBackupReport {
		return
	}
	hours := cfg.BackupReportHours
	if hours <= 0 {
		hours = 12
	}
	interval := time.Duration(hours) * time.Hour
	e.notifyMu.RLock()
	last := e.lastBackupReportAt
	e.notifyMu.RUnlock()
	if !last.IsZero() && time.Since(last) < interval {
		return
	}
	_ = e.SendBackupStatusReport(ctx, "scheduler-12h")
}

// SendBackupStatusReport creates an encrypted AES-256-GCM snapshot and sends a concise
// status + backup summary via Telegram (used by both the 12h scheduler and manual test button).
func (e *Engine) SendBackupStatusReport(ctx context.Context, actor string) error {
	servers := e.Store.ListServers()
	tunnels := e.Store.ListTunnels()
	healthySrv, failedSrv := 0, 0
	for _, s := range servers {
		if s.Status == models.StatusFailed {
			failedSrv++
		} else {
			healthySrv++
		}
	}
	activeTun, downTun := 0, 0
	for _, t := range tunnels {
		if t.Status == models.TunnelDown {
			downTun++
		} else if !t.Disabled {
			activeTun++
		}
	}
	snap, _ := json.Marshal(map[string]any{
		"servers": len(servers),
		"tunnels": len(tunnels),
		"at":      time.Now().UTC(),
	})
	rec, err := e.Backup.CreateSnapshot("cluster", "scheduled_report", "12h automated backup report", snap)
	if err != nil {
		return err
	}
	title := "Rahban — گزارش دوره‌ای و بکاپ رمزنگاری‌شده"
	body := fmt.Sprintf("سرورها: %d سالم / %d قطع\nتانل‌ها: %d فعال / %d قطع\nبکاپ: %s (SHA256: %.12s...)\nزمان: %s",
		healthySrv, failedSrv, activeTun, downTun, rec.ID, rec.SHA256, time.Now().UTC().Format("2006-01-02 15:04 UTC"))
	cfg := e.GetNotifyConfig()
	if err := e.Notifier.SendReport(ctx, cfg, title, body); err != nil {
		return err
	}
	e.notifyMu.Lock()
	e.lastBackupReportAt = time.Now().UTC()
	e.notifyMu.Unlock()
	e.RecordEvent(models.Event{
		Type:     "backup_report_sent",
		Severity: "info",
		Message:  "گزارش دوره‌ای و بکاپ رمزنگاری‌شده به تلگرام ارسال شد",
		Details:  rec.ID,
		Actor:    actor,
	})
	return nil
}

// EvaluateCluster checks server health, classifies failures, triggers safe recovery,
// executes hysteresis-guarded failover, and switches Cloudflare DNS when configured.
func (e *Engine) EvaluateCluster(ctx context.Context) {
	if !e.opMu.TryLock() {
		return
	}
	defer e.opMu.Unlock()

	settings := e.Store.GetSettings()
	servers := e.Store.ListServers()
	tunnels := e.Store.ListTunnels()

	for _, s := range servers {
		if s.AutoHealDisabled {
			continue // Per-server self-healing / auto-failover explicitly disabled by admin
		}
		dec := e.Failover.Step(s, servers, settings.Failover)
		_ = e.Store.UpsertServer(s)

		recoveryThr := settings.Failover.RecoveryThreshold
		if recoveryThr < 2 {
			recoveryThr = 2
		}
		if dec.ShouldFailover {
			e.handleFailover(ctx, dec, s, settings)
		} else if s.Status == models.StatusStandby && s.SuccessCount >= recoveryThr {
			e.handleAutoFailback(ctx, s, settings)
		}
	}

	// Self-heal failed tunnels safely (skip if source server has auto-heal disabled)
	srvByID := make(map[string]*models.Server, len(servers))
	for _, s := range servers {
		srvByID[s.ID] = s
	}
	for _, t := range tunnels {
		if src, ok := srvByID[t.SourceServerID]; ok && src.AutoHealDisabled {
			continue
		}
		if t.Status == models.TunnelDown && !t.Disabled && t.AutoHealEnabled {
			if t.IsPrimary {
				if standby := tunnel.SelectStandbyForTunnel(t, tunnels); standby != nil {
					e.promoteStandbyTunnel(t, standby)
					continue
				}
			}
			e.handleTunnelRecovery(t, settings.Recovery)
		}
	}

	// Recompute optional LB ratios (remains disabled unless explicitly enabled)
	lbCfg := e.LB.ComputeDistribution(e.Store.GetLBConfig(), e.Store.ListServers())
	_ = e.Store.SaveLBConfig(lbCfg)

	// Recompute optional multi-tunnel traffic split shares (remains disabled unless explicitly enabled)
	splitCfg := tunnel.ComputeSplitShares(e.Store.GetTrafficSplit(), e.Store.ListTunnels())
	_ = e.Store.SaveTrafficSplit(splitCfg)
}

func (e *Engine) handleFailover(ctx context.Context, dec failover.Decision, failed *models.Server, settings models.Settings) {
	target, ok := e.Store.GetServer(dec.TargetServerID)
	if !ok {
		return
	}

	cat := e.Healing.ClassifyFailure(failed, nil)
	plan := e.Healing.Plan(failed.ID, cat, failed.HasOOB, settings.Recovery)

	// Mandatory pre-change encrypted backup before modifying failover state or DNS
	snapshot, _ := json.Marshal(map[string]any{
		"failed_server": failed.ID,
		"target_server": target.ID,
		"dns_records":   e.Store.ListDNSRecords(),
		"timestamp":     time.Now().UTC(),
	})
	if _, err := e.Backup.CreateSnapshot(failed.ID, "failover", "pre-failover state snapshot", snapshot); err != nil {
		e.RecordEvent(models.Event{
			Type:     "failover_aborted",
			Severity: "error",
			ServerID: failed.ID,
			Message:  "Failover لغو شد: ایجاد بکاپ امنیتی پیش از تغییر ناموفق بود",
			Details:  err.Error(),
			Actor:    "failover-engine",
		})
		return
	}

	e.RecordEvent(models.Event{
		Type:      "failover_triggered",
		Severity:  "critical",
		Category:  cat,
		ServerID:  failed.ID,
		Message:   fmt.Sprintf("Failover خودکار: ترافیک از %s به %s منتقل شد", failed.Name, target.Name),
		Details:   plan.Description,
		Actor:     "failover-engine",
		Simulated: failed.Simulated,
	})

	// Automatically switch linked Cloudflare DNS records, respecting per-record FallbackOrder,
	// preserving primary tunnel ports, and flagging conflict_policy=pause_and_restore.
	promotedAny := false
	if settings.Failover.AutoSwitchCloudflare {
		bestTun := e.selectBestHealthyTunnel()
		for _, rec := range e.Store.ListDNSRecords() {
			if !rec.AutoFailover || rec.PrimaryServerID != failed.ID {
				continue
			}
			chosenTarget := e.pickFallbackForRecord(rec, failed.ID, target)
			acc, ok := e.Store.GetCloudflareAccount(rec.AccountID)
			if !ok || !acc.Enabled {
				continue
			}
			// Prefer record-specific PreferredTunnel when healthy; otherwise use best scored healthy tunnel
			chosenTun := bestTun
			if rec.PreferredTunnel != "" {
				for _, t := range e.Store.ListTunnels() {
					if t.Status == models.TunnelHealthy && !t.Disabled &&
						(t.ID == rec.PreferredTunnel || string(t.Type) == rec.PreferredTunnel) {
						chosenTun = t
						break
					}
				}
			}
			// Enqueue port-preserving, conflict-safe route activation on replacement server
			params := map[string]string{
				"conflict_policy": "pause_and_restore",
				"preserve_ports":  fmt.Sprintf("%t", rec.PreservePorts),
				"failed_server":   failed.ID,
				"dns_record":      rec.Name,
			}
			if chosenTun != nil {
				params["tunnel_id"] = chosenTun.ID
				params["tunnel_type"] = string(chosenTun.Type)
				if chosenTun.Ports != "" {
					params["ports"] = chosenTun.Ports
				}
			}
			now := time.Now().UTC()
			_ = e.Store.UpsertCommand(&models.AgentCommand{
				ID: security.NewID("cmd"), ServerID: chosenTarget.ID,
				Action: "apply_route", Params: params, Status: "pending",
				CreatedAt: now, UpdatedAt: now,
			})

			res, err := e.CF.UpdateDNSRecord(ctx, acc, rec, chosenTarget.IP, rec.Proxied, "auto-failover from "+failed.Name)
			if err != nil {
				e.RecordEvent(models.Event{
					Type:     "cloudflare_error",
					Severity: "error",
					ServerID: failed.ID,
					Message:  fmt.Sprintf("خطا در تعویض رکورد کلودفلر %s: %s", rec.Name, err.Error()),
					Actor:    "cloudflare-manager",
				})
				continue
			}
			rec.ActiveServerID = chosenTarget.ID
			_ = e.Store.UpsertDNSRecord(rec)
			chosenTarget.Status = models.StatusFailoverActive
			chosenTarget.LastStateChange = now
			_ = e.Store.UpsertServer(chosenTarget)
			promotedAny = true
			e.RecordEvent(models.Event{
				Type:      "cloudflare_switch",
				Severity:  "warning",
				ServerID:  chosenTarget.ID,
				Message:   fmt.Sprintf("رکورد کلودفلر %s از %s به %s تغییر یافت (جایگزین: %s)", rec.Name, res.PreviousContent, res.NewContent, chosenTarget.Name),
				Details:   res.Message,
				Actor:     "cloudflare-manager",
				Simulated: res.Simulated,
			})
		}
	}
	if !promotedAny {
		target.Status = models.StatusFailoverActive
		target.LastStateChange = time.Now().UTC()
		_ = e.Store.UpsertServer(target)
	}
}

func (e *Engine) handleAutoFailback(ctx context.Context, recovered *models.Server, settings models.Settings) {
	if !settings.Failover.AutoSwitchCloudflare || recovered.AutoHealDisabled {
		return
	}
	for _, rec := range e.Store.ListDNSRecords() {
		if !rec.AutoFailback || rec.PrimaryServerID != recovered.ID {
			continue
		}
		if rec.ActiveServerID == "" || rec.ActiveServerID == recovered.ID {
			continue
		}
		acc, ok := e.Store.GetCloudflareAccount(rec.AccountID)
		if !ok || !acc.Enabled {
			continue
		}
		// Mandatory pre-failback encrypted backup
		snap, _ := json.Marshal(map[string]any{
			"dns_record":      rec,
			"recovered":       recovered.ID,
			"previous_active": rec.ActiveServerID,
			"taken_at":        time.Now().UTC(),
		})
		if _, err := e.Backup.CreateSnapshot(recovered.ID, "failback", "pre-failback "+rec.Name, snap); err != nil {
			continue
		}
		prevActiveID := rec.ActiveServerID
		res, err := e.CF.UpdateDNSRecord(ctx, acc, rec, recovered.IP, rec.Proxied, "auto-failback to healthy primary "+recovered.Name)
		if err != nil {
			continue
		}
		rec.ActiveServerID = recovered.ID
		_ = e.Store.UpsertDNSRecord(rec)

		// Restore any temporarily paused ports/services on the temporary replacement server
		now := time.Now().UTC()
		_ = e.Store.UpsertCommand(&models.AgentCommand{
			ID: security.NewID("cmd"), ServerID: prevActiveID,
			Action: "restore_conflicts",
			Params: map[string]string{"dns_record": rec.Name, "reason": "primary_recovered"},
			Status: "pending", CreatedAt: now, UpdatedAt: now,
		})
		if prevSrv, ok := e.Store.GetServer(prevActiveID); ok && prevSrv.Status == models.StatusFailoverActive {
			prevSrv.Status = models.StatusStandby
			prevSrv.LastStateChange = now
			_ = e.Store.UpsertServer(prevSrv)
		}
		recovered.Status = models.StatusHealthy
		recovered.LastStateChange = now
		_ = e.Store.UpsertServer(recovered)

		e.RecordEvent(models.Event{
			Type:      "cloudflare_failback",
			Severity:  "info",
			ServerID:  recovered.ID,
			Message:   fmt.Sprintf("بازگشت خودکار به سرور اصلی: رکورد %s به %s (%s) برگردانده شد", rec.Name, recovered.Name, res.NewContent),
			Details:   "سرویس‌ها/پورت‌های موقتاً متوقف‌شده روی سرور جایگزین در صف بازگردانی قرار گرفتند.",
			Actor:     "self-healing-engine",
			Simulated: res.Simulated,
		})
	}
}

func (e *Engine) pickFallbackForRecord(rec *models.DNSRecord, excludeID string, defaultTarget *models.Server) *models.Server {
	settings := e.Store.GetSettings()
	if settings.Failover.MeshRotationEnabled {
		if rot := e.pickRotatedServer(excludeID); rot != nil {
			return rot
		}
	}
	for _, id := range rec.FallbackOrder {
		if id == excludeID {
			continue
		}
		if s, ok := e.Store.GetServer(id); ok && !s.AutoHealDisabled &&
			(s.Status == models.StatusHealthy || s.Status == models.StatusStandby) && s.Metrics.ServiceHealthy {
			return s
		}
	}
	return defaultTarget
}

// pickRotatedServer selects any healthy Iran/Foreign candidate across the whole mesh
// when optional MeshRotationEnabled is ON, avoiding pinning recovery to a single node.
func (e *Engine) pickRotatedServer(excludeID string) *models.Server {
	var best *models.Server
	bestScore := -1e9
	for _, s := range e.Store.ListServers() {
		if s.ID == excludeID || s.AutoHealDisabled {
			continue
		}
		if (s.Status != models.StatusHealthy && s.Status != models.StatusStandby) || !s.Metrics.ServiceHealthy {
			continue
		}
		sc := (100 - s.Metrics.CPUPercent)*0.4 + (100 - s.Metrics.RAMPercent)*0.3 - s.Metrics.LatencyMs*0.3
		if sc > bestScore {
			bestScore = sc
			best = s
		}
	}
	return best
}

func (e *Engine) selectBestHealthyTunnel() *models.Tunnel {
	var best *models.Tunnel
	bestScore := -1.0
	for _, t := range e.Store.ListTunnels() {
		if t.Status != models.TunnelHealthy || t.Disabled {
			continue
		}
		if sc := tunnel.ScorePath(t); sc > bestScore {
			bestScore = sc
			best = t
		}
	}
	return best
}

func (e *Engine) promoteStandbyTunnel(failed *models.Tunnel, standby *models.Tunnel) {
	snap, _ := json.Marshal(map[string]any{
		"failed_tunnel":  failed.ID,
		"standby_tunnel": standby.ID,
		"failover_group": failed.FailoverGroup,
		"config_ports":   failed.Ports,
		"taken_at":       time.Now().UTC(),
	})
	if _, err := e.Backup.CreateSnapshot(failed.SourceServerID, "tunnel_failover", "pre-switch "+failed.Name+" -> "+standby.Name, snap); err != nil {
		e.RecordEvent(models.Event{
			Type:     "tunnel_failover_aborted",
			Severity: "error",
			ServerID: failed.SourceServerID,
			TunnelID: failed.ID,
			Message:  "تعویض خودکار تانل لغو شد: ایجاد بکاپ امنیتی پیش از تغییر ناموفق بود",
			Details:  err.Error(),
			Actor:    "self-healing-engine",
		})
		return
	}
	failed.IsPrimary = false
	failed.IsBackup = true
	standby.IsPrimary = true
	standby.IsBackup = false
	now := time.Now().UTC()
	failed.LastVerified = now
	standby.LastVerified = now
	_ = e.Store.UpsertTunnel(failed)
	_ = e.Store.UpsertTunnel(standby)

	params := map[string]string{
		"conflict_policy": "pause_and_restore",
		"tunnel_id":       standby.ID,
		"tunnel_type":     string(standby.Type),
		"config_ports":    standby.Ports,
		"failover_group":  standby.FailoverGroup,
	}
	if standby.TunnelPort > 0 {
		params["tunnel_port"] = fmt.Sprintf("%d", standby.TunnelPort)
	}
	_ = e.Store.UpsertCommand(&models.AgentCommand{
		ID: security.NewID("cmd"), ServerID: standby.SourceServerID,
		Action: "apply_route", Params: params, Status: "pending",
		CreatedAt: now, UpdatedAt: now,
	})
	e.RecordEvent(models.Event{
		Type:      "tunnel_failover_switch",
		Severity:  "warning",
		Category:  models.FailTunnel,
		ServerID:  standby.SourceServerID,
		TunnelID:  standby.ID,
		Message:   fmt.Sprintf("تعویض خودکار تانل: مسیر از %s به تانل جایگزین %s (پورت تانل %d / پورت کانفیگ %s) منتقل شد", failed.Name, standby.Name, standby.TunnelPort, standby.Ports),
		Actor:     "self-healing-engine",
		Simulated: standby.Simulated,
	})
}

func (e *Engine) handleTunnelRecovery(t *models.Tunnel, policy models.RecoveryPolicy) {
	plan := e.Healing.Plan(t.ID, models.FailTunnel, false, policy)
	if !plan.AllowedByCircuit {
		return
	}
	action, svc := tunnel.RecoveryCommandForTunnel(*t)
	cmd := &models.AgentCommand{
		ID:        security.NewID("cmd"),
		ServerID:  t.SourceServerID,
		Action:    action,
		Params:    map[string]string{"tunnel_id": t.ID, "service": svc},
		Status:    "pending",
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	_ = e.Store.UpsertCommand(cmd)

	e.RecordEvent(models.Event{
		Type:      "tunnel_recovery",
		Severity:  "warning",
		Category:  models.FailTunnel,
		ServerID:  t.SourceServerID,
		TunnelID:  t.ID,
		Message:   fmt.Sprintf("درخواست خودترمیمی تانل %s (%s) صادر شد", t.Name, action),
		Details:   plan.Description,
		Actor:     "self-healing-engine",
		Simulated: t.Simulated,
	})
}

func (e *Engine) RecordEvent(ev models.Event) {
	if ev.ID == "" {
		ev.ID = security.NewID("evt")
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	ev.Message = security.RedactLog(ev.Message)
	ev.Details = security.RedactLog(ev.Details)
	_ = e.Store.AppendEvent(ev)
	e.Hub.Broadcast("event", ev)
	// Asynchronous Telegram/Webhook delivery when enabled
	e.notifyMu.RLock()
	nc := e.notifyCfg
	e.notifyMu.RUnlock()
	if nc.Enabled {
		go func(event models.Event, cfg notify.Config) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = e.Notifier.SendEvent(ctx, cfg, event)
		}(ev, nc)
	}
}

func (e *Engine) GetNotifyConfig() notify.Config {
	e.notifyMu.RLock()
	defer e.notifyMu.RUnlock()
	return e.notifyCfg
}

func (e *Engine) SetNotifyConfig(cfg notify.Config) {
	e.notifyMu.Lock()
	defer e.notifyMu.Unlock()
	e.notifyCfg = cfg
}

func (e *Engine) GetProviderConfig() provider.Config {
	e.providerMu.RLock()
	defer e.providerMu.RUnlock()
	return e.providerCfg
}

func (e *Engine) SetProviderConfig(cfg provider.Config) {
	e.providerMu.Lock()
	defer e.providerMu.Unlock()
	e.providerCfg = cfg
}

func (e *Engine) GetXUIConfig() integrations.XUIConfig {
	e.xuiMu.RLock()
	defer e.xuiMu.RUnlock()
	return e.xuiCfg
}

func (e *Engine) SetXUIConfig(cfg integrations.XUIConfig) {
	e.xuiMu.Lock()
	defer e.xuiMu.Unlock()
	e.xuiCfg = cfg
}

func (e *Engine) RecordAudit(actor, role, action, target, outcome, details, ip string) {
	a := models.AuditLog{
		ID:        security.NewID("aud"),
		Actor:     actor,
		Role:      role,
		Action:    action,
		Target:    target,
		Outcome:   outcome,
		Details:   security.RedactLog(details),
		IP:        ip,
		CreatedAt: time.Now().UTC(),
	}
	_ = e.Store.AppendAudit(a)
}

func (e *Engine) Summary() models.DashboardSummary {
	servers := e.Store.ListServers()
	tunnels := e.Store.ListTunnels()
	sum := models.DashboardSummary{
		TotalServers:      len(servers),
		ActiveBackups:     len(e.Store.ListBackups()),
		CloudflareRecords: len(e.Store.ListDNSRecords()),
		LBEnabled:         e.Store.GetLBConfig().Enabled,
		SimulationMode:    e.Cfg.EnableSim,
		LeaderID:          e.Cfg.LeaderID,
		MTLSActive:        e.Cfg.EnableMTLS,
		UpdatedAt:         time.Now().UTC(),
	}
	var cpuSum, ramSum float64
	for _, s := range servers {
		switch s.Status {
		case models.StatusHealthy, models.StatusFailoverActive:
			sum.HealthyServers++
		case models.StatusStandby:
			sum.StandbyServers++
		case models.StatusFailed, models.StatusSuspect:
			sum.FailedServers++
		}
		cpuSum += s.Metrics.CPUPercent
		ramSum += s.Metrics.RAMPercent
		sum.TotalTrafficMbps += s.Metrics.RxMbps + s.Metrics.TxMbps
	}
	if len(servers) > 0 {
		sum.AvgCPUPercent = cpuSum / float64(len(servers))
		sum.AvgRAMPercent = ramSum / float64(len(servers))
	}
	for _, t := range tunnels {
		switch t.Status {
		case models.TunnelHealthy:
			sum.ActiveTunnels++
		case models.TunnelDegraded:
			sum.DegradedTunnels++
		case models.TunnelDown:
			sum.FailedTunnels++
		}
	}
	return sum
}

func (e *Engine) BroadcastState() {
	e.Hub.Broadcast("summary", e.Summary())
	e.Hub.Broadcast("topology", tunnel.BuildTopology(e.Store.ListServers(), e.Store.ListTunnels()))
}
