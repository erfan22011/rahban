package core

import (
	"context"
	"encoding/json"
	"fmt"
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
	Hub      *ws.Hub

	notifyMu    sync.RWMutex
	notifyCfg   notify.Config
	providerMu  sync.RWMutex
	providerCfg provider.Config
	xuiMu       sync.RWMutex
	xuiCfg      integrations.XUIConfig
	opMu        sync.Mutex // Prevents conflicting concurrent network reconfigurations (split-brain guard)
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
		Hub:      ws.NewHub(),
		notifyCfg: notify.Config{
			Enabled:     false,
			MinSeverity: "warning",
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
func (e *Engine) Start(ctx context.Context) {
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

func (e *Engine) runCycle(ctx context.Context) {
	if e.Cfg.EnableSim {
		sim.Tick(e.Store)
	}
	e.EvaluateCluster(ctx)
	e.BroadcastState()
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
		dec := e.Failover.Step(s, servers, settings.Failover)
		_ = e.Store.UpsertServer(s)

		if dec.ShouldFailover {
			e.handleFailover(ctx, dec, s, settings)
		}
	}

	// Self-heal failed tunnels safely
	for _, t := range tunnels {
		if t.Status == models.TunnelDown && t.AutoHealEnabled {
			e.handleTunnelRecovery(t, settings.Recovery)
		}
	}

	// Recompute optional LB ratios (remains disabled unless explicitly enabled)
	lbCfg := e.LB.ComputeDistribution(e.Store.GetLBConfig(), e.Store.ListServers())
	_ = e.Store.SaveLBConfig(lbCfg)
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

	target.Status = models.StatusFailoverActive
	target.LastStateChange = time.Now().UTC()
	_ = e.Store.UpsertServer(target)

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

	// Automatically switch linked Cloudflare DNS records if enabled
	if settings.Failover.AutoSwitchCloudflare {
		for _, rec := range e.Store.ListDNSRecords() {
			if !rec.AutoFailover || rec.PrimaryServerID != failed.ID {
				continue
			}
			acc, ok := e.Store.GetCloudflareAccount(rec.AccountID)
			if !ok || !acc.Enabled {
				continue
			}
			res, err := e.CF.UpdateDNSRecord(ctx, acc, rec, target.IP, rec.Proxied, "auto-failover from "+failed.Name)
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
			_ = e.Store.UpsertDNSRecord(rec)
			e.RecordEvent(models.Event{
				Type:      "cloudflare_switch",
				Severity:  "warning",
				ServerID:  target.ID,
				Message:   fmt.Sprintf("رکورد کلودفلر %s از %s به %s تغییر یافت", rec.Name, res.PreviousContent, res.NewContent),
				Details:   res.Message,
				Actor:     "cloudflare-manager",
				Simulated: res.Simulated,
			})
		}
	}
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
