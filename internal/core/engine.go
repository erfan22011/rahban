package core

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"sentinel/internal/arvancloud"
	"sentinel/internal/backup"
	"sentinel/internal/cloudflare"
	"sentinel/internal/cluster"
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
	Arvan    *arvancloud.Client
	Failover *failover.Engine
	Healing  *healing.Engine
	LB       *lb.Manager
	Monitor  *monitor.Engine
	Notifier *notify.Notifier
	Provider *provider.Manager
	TLSAuto  *tlsauto.Manager
	XUI        *integrations.XUIManager
	Optimize   *optimize.Manager
	Hub        *ws.Hub
	EventDedup *cluster.EventDeduplicator

	notifyMu    sync.RWMutex
	notifyCfg   notify.Config
	notifySem   chan struct{} // Bounded concurrency for async notification delivery
	providerMu  sync.RWMutex
	providerCfg provider.Config
	xuiMu              sync.RWMutex
	xuiCfg             integrations.XUIConfig
	lastBackupReportAt time.Time
	opMu               sync.Mutex // Prevents conflicting concurrent network reconfigurations (split-brain guard)
	dnsTunMu           sync.Mutex
	dnsTunFail         map[string]int
	dnsTunOK           map[string]int
	groupSwitchAt      map[string]time.Time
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
	// Persist single-controller cluster identity and advance fencing epoch on Core boot.
	cl := st.GetCluster()
	if cl.ID == "" {
		cl.ID = "default"
	}
	if cl.Name == "" {
		cl.Name = "rahban-default"
	}
	cl.LeaderID = cfg.LeaderID
	cl.Epoch++
	cl.Scope = "single_controller"
	cl.LeaseExpiresAt = time.Now().UTC().Add(5 * time.Minute)
	_ = st.SaveCluster(cl)

	initRPM := cfg.RateLimitPerMin
	if stRPM := st.GetSettings().RateLimitPerMin; stRPM > 0 {
		initRPM = stRPM
	}
	e := &Engine{
		Cfg:        cfg,
		Store:      st,
		Encrypt:    enc,
		PKI:        pki,
		Auth:       security.NewAuthManager(cfg.AdminToken, initRPM, cfg.DevMode),
		Backup:     bkp,
		CF:         cloudflare.NewClient(enc),
		Arvan:      arvancloud.NewClient(enc),
		Failover:   failover.NewEngine(),
		Healing:    healing.NewEngine(),
		LB:         lb.NewManager(),
		Monitor:    monitor.NewEngine(),
		Notifier:   notify.NewNotifier(enc),
		Provider:   provider.NewManager(enc),
		TLSAuto:    tlsMgr,
		XUI:        integrations.NewXUIManager(enc),
		Optimize:   optimize.NewManager(),
		Hub:        ws.NewHub(),
		EventDedup: cluster.NewEventDeduplicator(512),
		notifySem:  make(chan struct{}, 16),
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
	// Restore persisted notification, provider OOB, and 3X-UI configs so Core restarts never wipe them.
	var nc notify.Config
	if st.LoadExtraConfig("notify", &nc) {
		e.notifyCfg = nc
	}
	var pc provider.Config
	if st.LoadExtraConfig("provider", &pc) {
		e.providerCfg = pc
	}
	var xc integrations.XUIConfig
	if st.LoadExtraConfig("xui", &xc) {
		e.xuiCfg = xc
	}
	return e, nil
}

// Start launches the adaptive background monitoring and self-healing loop.
// On a fresh non-simulation install with no tunnels registered yet, it performs
// a single read-only auto-discovery of existing interfaces and tunnel services.
func (e *Engine) Start(ctx context.Context) {
	if !e.Cfg.EnableSim && e.Store.GetSettings().DiscoverExternalTunnels && len(e.Store.ListTunnels()) == 0 {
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
	dnsRecs := e.Store.ListDNSRecords()
	settings := e.Store.GetSettings()
	snap, _ := json.Marshal(map[string]any{
		"servers":  servers,
		"tunnels":  tunnels,
		"dns":      dnsRecs,
		"settings": settings,
		"taken_at": time.Now().UTC(),
	})
	rec, err := e.Backup.CreateSnapshot("cluster", "scheduled_report", "12h automated full encrypted backup report", snap)
	if err != nil {
		return err
	}
	if maxKeep := settings.BackupRetention; maxKeep > 0 {
		_ = e.Backup.Prune(maxKeep)
	}
	title := "Rahban — گزارش دوره‌ای و بکاپ رمزنگاری‌شده"
	body := fmt.Sprintf("سرورها: %d سالم / %d قطع\nتانل‌ها: %d فعال / %d قطع\nبکاپ کامل: %s (SHA256: %.12s...)\nزمان: %s",
		healthySrv, failedSrv, activeTun, downTun, rec.ID, rec.SHA256, time.Now().UTC().Format("2006-01-02 15:04 UTC"))
	cfg := e.GetNotifyConfig()
	sentDoc := false
	if encBytes, readErr := os.ReadFile(rec.FilePath); readErr == nil && len(encBytes) > 0 && len(encBytes) <= 45*1024*1024 {
		caption := title + "\n" + body
		if err := e.Notifier.SendDocument(ctx, cfg, filepath.Base(rec.FilePath), encBytes, caption); err == nil {
			sentDoc = true
		}
	}
	if !sentDoc {
		if err := e.Notifier.SendReport(ctx, cfg, title, body); err != nil {
			return err
		}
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

// WithOpLock serializes authoritative cluster/membership mutations with EvaluateCluster
// to prevent concurrent conflicting reconfigurations.
func (e *Engine) WithOpLock(fn func() error) error {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	return fn()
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
		// Never leave a non-simulated server marked healthy/degraded/recovering once its agent heartbeat is stale (>90s).
		if !s.Simulated && !s.LastHeartbeat.IsZero() && time.Since(s.LastHeartbeat) > 90*time.Second {
			if s.Status != models.StatusUnknown && s.Status != models.StatusFailed {
				s.Status = models.StatusUnknown
				s.LastStateChange = time.Now().UTC()
				_ = e.Store.UpsertServer(s)
				e.RecordEvent(models.Event{
					Type:     "agent_heartbeat_stale",
					Severity: "warning",
					ServerID: s.ID,
					Message:  fmt.Sprintf("هارت‌بیت ایجنت سرور %s متوقف شده است (بیش از ۹۰ ثانیه) — ارتباط آفلاین است", s.Name),
					Actor:    "monitor-engine",
				})
			}
			// Mark managed tunnels referencing this stale/offline server as down (never leave fake healthy/100 score).
			for _, t := range tunnels {
				if t.Discovered || t.Disabled {
					continue
				}
				if (t.SourceServerID == s.ID || t.TargetServerID == s.ID) && (t.Status != models.TunnelDown || t.Score > 0) {
					t.Status = models.TunnelDown
					t.PacketLossPct = 100
					t.LatencyMs = 0
					t.ThroughputMbps = 0
					t.Score = 0
					t.FailureReason = fmt.Sprintf("عدم دریافت Heartbeat از سرور %s (بیش از ۹۰ ثانیه)", s.Name)
					_ = e.Store.UpsertTunnel(t)
				}
			}
			continue
		}
	}
	now := time.Now().UTC()
	for _, s := range servers {
		ns := cluster.SyncNodeState(s, now, cluster.DefaultMaxHeartbeatAge)
		if ns != s.NodeState {
			prev := s.NodeState
			s.NodeState = ns
			_ = e.Store.UpsertServer(s)
			if prev != "" {
				e.RecordEvent(models.Event{
					Type:     models.EventNodeHealthChanged,
					Severity: "info",
					ServerID: s.ID,
					Message:  fmt.Sprintf("وضعیت مشترک نود %s تغییر کرد: %s → %s", s.Name, prev, ns),
					Actor:    "control-plane",
				})
			}
		}
		if s.Maintenance || s.Isolated || s.MembershipState == models.MembershipRemoved || s.MembershipState == models.MembershipRevoked {
			continue
		}
		if s.AutoHealDisabled {
			continue // Per-server self-healing / auto-failover explicitly disabled by admin
		}
		// Multi-signal health check: don't rely ONLY on Agent heartbeat!
		// If a server has >=1 managed tunnel and ALL of them are down, treat tunnel health as failed
		// even when the Agent is still online sending heartbeats.
		managedCnt, healthyCnt := 0, 0
		for _, t := range tunnels {
			if t.Discovered || t.Disabled {
				continue
			}
			if t.SourceServerID == s.ID || t.TargetServerID == s.ID {
				managedCnt++
				if t.Status == models.TunnelHealthy {
					healthyCnt++
				}
			}
		}
		if managedCnt > 0 && healthyCnt == 0 && s.Metrics.TunnelHealthy {
			s.Metrics.TunnelHealthy = false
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

	// Exact per-record bound-tunnel DNS failover/failback (supports BOTH Rahban-managed and
	// read-only discovered external tunnels without ever modifying external tunnel services!).
	e.evaluateBoundTunnelDNSRecords(ctx, tunnels, servers, settings)

	// Self-heal failed tunnels safely (check authoritative CanAutoHeal on source AND target nodes)
	srvByID := make(map[string]*models.Server, len(servers))
	for _, s := range servers {
		srvByID[s.ID] = s
	}
	for _, t := range tunnels {
		if t.Discovered {
			continue // Never silently modify/restart pre-existing discovered tunnels
		}
		if src, ok := srvByID[t.SourceServerID]; ok {
			if can, _ := cluster.CanAutoHeal(src, now, cluster.DefaultMaxHeartbeatAge); !can {
				continue
			}
		}
		if dst, ok := srvByID[t.TargetServerID]; ok {
			if can, _ := cluster.CanAutoHeal(dst, now, cluster.DefaultMaxHeartbeatAge); !can {
				continue
			}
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

	// Recompute optional LB ratios WITH real tunnel health (remains disabled unless explicitly enabled)
	lbCfg := e.LB.ComputeDistributionWithTunnels(e.Store.GetLBConfig(), e.Store.ListServers(), e.Store.ListTunnels())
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
	if !plan.AllowedByCircuit {
		e.RecordEvent(models.Event{
			Type:           models.EventRecoveryFailed,
			Severity:       "warning",
			ServerID:       failed.ID,
			IdempotencyKey: "circuit:" + failed.ID + ":" + time.Now().UTC().Format("200601021504"),
			Message:        fmt.Sprintf("Failover سرور %s به‌دلیل فعال بودن Circuit Breaker متوقف شد", failed.Name),
			Actor:          "control-plane",
		})
		return
	}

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

	// Enforce 5-minute DNS grace period (default 300s) before removing a server from DNS on transient outage.
	graceSec := settings.Failover.DNSGraceSec
	if graceSec <= 0 {
		graceSec = 300
	}
	if !failed.Simulated && !failed.LastHeartbeat.IsZero() && time.Since(failed.LastHeartbeat) < time.Duration(graceSec)*time.Second {
		// Still within DNS grace window; avoid flapping or premature removal.
		// Only proceed immediately if Metrics explicitly report sustained unhealthy service + high fail count.
		if failed.FailCount < settings.Failover.MinIndependentChecks*2 {
			e.RecordEvent(models.Event{
				Type:           "dns_grace_hold",
				Severity:       "info",
				ServerID:       failed.ID,
				IdempotencyKey: "dnsgrace:" + failed.ID + ":" + time.Now().UTC().Format("200601021504"),
				Message:        fmt.Sprintf("حفظ موقت سرور %s در DNS (دوره محافظت %d ثانیه برای جلوگیری از Split-brain/نوسان)", failed.Name, graceSec),
				Actor:          "control-plane",
			})
			return
		}
	}

	// Automatically switch linked Cloudflare / ArvanCloud DNS records, respecting per-record FallbackOrder,
	// preserving primary tunnel ports, and flagging conflict_policy=pause_and_restore.
	promotedAny := false
	if settings.Failover.AutoSwitchCloudflare {
		bestTun := e.selectBestHealthyTunnel()
		for _, rec := range e.Store.ListDNSRecords() {
			if !rec.AutoFailover || rec.PrimaryServerID != failed.ID {
				continue
			}
			// If this DNS record is bound to a specific tunnel, do NOT switch it for an unrelated tunnel outage
			// unless the primary server itself is offline (stale heartbeat or service unhealthy).
			serverOffline := (!failed.LastHeartbeat.IsZero() && time.Since(failed.LastHeartbeat) > 90*time.Second) || !failed.Metrics.ServiceHealthy
			if rec.PreferredTunnel != "" && !serverOffline {
				if bt := findTunnelByRef(e.Store.ListTunnels(), rec.PreferredTunnel); bt != nil && bt.Status == models.TunnelHealthy {
					continue
				}
			}
			chosenTarget := e.pickFallbackForRecord(rec, failed.ID, target)
			acc, ok := e.Store.GetCloudflareAccount(rec.AccountID)
			if !ok || !acc.Enabled {
				continue
			}
			// Prefer record-specific PreferredTunnel when healthy and Rahban-managed (never touch discovered external tunnels).
			chosenTun := bestTun
			if rec.PreferredTunnel != "" {
				for _, t := range e.Store.ListTunnels() {
					if !t.Discovered && t.Status == models.TunnelHealthy && !t.Disabled &&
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
				params["rahban_id"] = chosenTun.ID
				params["tunnel_type"] = string(chosenTun.Type)
				params["interface_name"] = chosenTun.InterfaceName
				params["local_endpoint"] = chosenTun.LocalEndpoint
				params["remote_endpoint"] = chosenTun.RemoteEndpoint
				if chosenTun.Ports != "" {
					params["ports"] = chosenTun.Ports
				}
				if chosenTun.TunnelPort > 0 {
					params["tunnel_port"] = fmt.Sprintf("%d", chosenTun.TunnelPort)
				}
				if len(chosenTun.RoutingDeps) > 0 && chosenTun.RoutingDeps[0] != "" {
					params["tunnel_cidr"] = chosenTun.RoutingDeps[0]
				}
				now := time.Now().UTC()
				_ = e.Store.UpsertCommand(&models.AgentCommand{
					ID: security.NewID("cmd"), ServerID: chosenTarget.ID,
					Action: "apply_route", Params: params, Status: "pending",
					CreatedAt: now, UpdatedAt: now,
				})
			}

			// Prefer explicit FallbackIPs (up to 5 IPs configured per subdomain) when present.
			targetIP := chosenTarget.IP
			if len(rec.FallbackIPs) > 0 {
				for _, fip := range rec.FallbackIPs {
					fip = strings.TrimSpace(fip)
					if fip != "" && fip != rec.PrimaryIP {
						targetIP = fip
						break
					}
				}
			}
			if rec.PrimaryIP == "" {
				rec.PrimaryIP = rec.Content
			}
			// Idempotent: skip redundant API updates and duplicate logs when already pointing to targetIP.
			if rec.Content == targetIP {
				continue
			}
			res, err := e.UpdateDNSRecordAny(ctx, acc, rec, targetIP, rec.Proxied, "auto-failover from "+failed.Name)
			if err != nil {
				// Encrypted mTLS DNS Relay fallback when direct access to Cloudflare/ArvanCloud fails.
				if relayID, rerr := e.QueueEncryptedDNSRelay(acc, rec, targetIP, rec.Proxied); rerr == nil {
					e.RecordEvent(models.Event{
						Type:     "dns_relay_queued",
						Severity: "warning",
						ServerID: relayID,
						Message:  fmt.Sprintf("دسترسی مستقیم DNS برای %s قطع بود؛ درخواست رمزنگاری‌شده از طریق ایجنت متصل ارسال شد", rec.Name),
						Details:  err.Error(),
						Actor:    "dns-relay",
					})
					continue
				}
				e.RecordEvent(models.Event{
					Type:     "cloudflare_error",
					Severity: "error",
					ServerID: failed.ID,
					Message:  fmt.Sprintf("خطا در تعویض رکورد DNS %s: %s", rec.Name, err.Error()),
					Actor:    "dns-manager",
				})
				continue
			}
			rec.ActiveServerID = chosenTarget.ID
			_ = e.Store.UpsertDNSRecord(rec)
			chosenTarget.Status = models.StatusFailoverActive
			chosenTarget.LastStateChange = time.Now().UTC()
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
		restoreIP := strings.TrimSpace(rec.PrimaryIP)
		if restoreIP == "" {
			restoreIP = recovered.IP
		}
		res, err := e.UpdateDNSRecordAny(ctx, acc, rec, restoreIP, rec.Proxied, "auto-failback to healthy primary "+recovered.Name)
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

// UpdateDNSRecordAny dispatches DNS updates to either Cloudflare or ArvanCloud transparently.
func (e *Engine) UpdateDNSRecordAny(ctx context.Context, acc *models.CloudflareAccount, rec *models.DNSRecord, newContent string, proxied bool, reason string) (cloudflare.SwitchResult, error) {
	if strings.EqualFold(acc.Provider, "arvancloud") {
		ares, err := e.Arvan.UpdateDNSRecord(ctx, acc, rec, newContent, proxied, reason)
		if err != nil {
			return cloudflare.SwitchResult{}, err
		}
		return cloudflare.SwitchResult{
			RecordID:        ares.RecordID,
			Name:            ares.Name,
			PreviousContent: ares.PreviousContent,
			NewContent:      ares.NewContent,
			Proxied:         ares.Proxied,
			Simulated:       ares.Simulated,
			Message:         ares.Message,
			SwitchedAt:      ares.SwitchedAt,
		}, nil
	}
	return e.CF.UpdateDNSRecord(ctx, acc, rec, newContent, proxied, reason)
}

// QueueEncryptedDNSRelay sends a DNS update request encrypted over mTLS 1.3 through a healthy
// connected agent when Core cannot reach Cloudflare/ArvanCloud directly.
func (e *Engine) QueueEncryptedDNSRelay(acc *models.CloudflareAccount, rec *models.DNSRecord, newContent string, proxied bool) (string, error) {
	if acc == nil || rec == nil || acc.DryRun || rec.CloudflareRecID == "" {
		return "", fmt.Errorf("dns relay requires live account with record_id")
	}
	var relaySrv *models.Server
	now := time.Now().UTC()
	for _, s := range e.Store.ListServers() {
		if s.Status == models.StatusHealthy || s.Status == models.StatusStandby || s.Status == models.StatusFailoverActive {
			if !s.Simulated && !s.LastHeartbeat.IsZero() && now.Sub(s.LastHeartbeat) < 90*time.Second {
				relaySrv = s
				break
			}
		}
	}
	if relaySrv == nil {
		return "", fmt.Errorf("no healthy connected agent available for DNS relay")
	}
	token, err := e.Encrypt.DecryptString(acc.TokenEncrypted)
	if err != nil {
		return "", err
	}
	var endpoint string
	var body []byte
	var authHeader string
	if strings.EqualFold(acc.Provider, "arvancloud") {
		endpoint = fmt.Sprintf("https://napi.arvancloud.ir/cdn/4.0/domains/%s/dns-records/%s", url.PathEscape(acc.Domain), url.PathEscape(rec.CloudflareRecID))
		ttl := rec.TTL
		if ttl < 120 {
			ttl = 120
		}
		shortName := strings.TrimSuffix(rec.Name, "."+acc.Domain)
		if shortName == acc.Domain || shortName == "" {
			shortName = "@"
		}
		body, _ = json.Marshal(map[string]any{
			"name":  shortName,
			"type":  strings.ToLower(rec.Type),
			"value": []map[string]any{{"ip": newContent}},
			"ttl":   ttl,
			"cloud": proxied,
		})
		authHeader = "Apikey " + token
	} else {
		endpoint = fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records/%s", url.PathEscape(acc.ZoneID), url.PathEscape(rec.CloudflareRecID))
		ttl := rec.TTL
		if ttl < 1 {
			ttl = 60
		}
		body, _ = json.Marshal(map[string]any{
			"type":    rec.Type,
			"name":    rec.Name,
			"content": newContent,
			"ttl":     ttl,
			"proxied": proxied,
		})
		authHeader = "Bearer " + token
	}
	cid := security.NewID("cmd")
	_ = e.Store.UpsertCommand(&models.AgentCommand{
		ID: cid, ServerID: relaySrv.ID, Action: "dns_relay_request",
		Params: map[string]string{
			"endpoint": endpoint,
			"method":   "PUT",
			"auth":     authHeader,
			"body":     string(body),
		},
		Status: "pending", CreatedAt: now, UpdatedAt: now,
	})
	return relaySrv.ID, nil
}

func (e *Engine) pickFallbackForRecord(rec *models.DNSRecord, excludeID string, defaultTarget *models.Server) *models.Server {
	settings := e.Store.GetSettings()
	if settings.Failover.MeshRotationEnabled {
		targetIsIran := false
		hasRegion := false
		if orig, ok := e.Store.GetServer(excludeID); ok {
			hasRegion = true
			loc := strings.ToLower(strings.TrimSpace(orig.Location))
			targetIsIran = loc == "iran" || strings.Contains(strings.ToLower(orig.Region), "iran") || strings.Contains(strings.ToLower(orig.Region), "ir")
		}
		if rot := e.pickRotatedServer(excludeID, hasRegion, targetIsIran); rot != nil {
			return rot
		}
	}
	now := time.Now().UTC()
	tuns := e.Store.ListTunnels()
	for _, id := range rec.FallbackOrder {
		if id == excludeID {
			continue
		}
		if s, ok := e.Store.GetServer(id); ok && !s.AutoHealDisabled &&
			cluster.EvaluateEligibility(s, tuns, now, cluster.DefaultMaxHeartbeatAge).Eligible {
			return s
		}
	}
	return defaultTarget
}

// pickRotatedServer selects the best healthy, eligible candidate within the same region
// (Iran -> Iran, Foreign -> Foreign) when MeshRotationEnabled is ON, avoiding cross-region jumps.
func (e *Engine) pickRotatedServer(excludeID string, filterRegion, wantIran bool) *models.Server {
	now := time.Now().UTC()
	tuns := e.Store.ListTunnels()
	var best *models.Server
	bestScore := -1e9
	for _, s := range e.Store.ListServers() {
		if s.ID == excludeID || s.AutoHealDisabled {
			continue
		}
		if filterRegion {
			loc := strings.ToLower(strings.TrimSpace(s.Location))
			isIran := loc == "iran" || strings.Contains(strings.ToLower(s.Region), "iran") || strings.Contains(strings.ToLower(s.Region), "ir")
			if isIran != wantIran {
				continue
			}
		}
		if !cluster.EvaluateEligibility(s, tuns, now, cluster.DefaultMaxHeartbeatAge).Eligible {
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
		if t.Status != models.TunnelHealthy || t.Disabled || t.Discovered {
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
	if failed == nil || standby == nil || failed.Discovered || standby.Discovered {
		return
	}
	if standby.Disabled || standby.Status != models.TunnelHealthy {
		return
	}
	settings := e.Store.GetSettings()
	cooldown := time.Duration(settings.Failover.CooldownSec) * time.Second
	if cooldown < 30*time.Second {
		cooldown = 30 * time.Second
	}
	groupKey := strings.TrimSpace(failed.FailoverGroup)
	if groupKey == "" {
		groupKey = failed.ID + ":" + standby.ID
	}
	now := time.Now().UTC()
	e.dnsTunMu.Lock()
	if e.groupSwitchAt == nil {
		e.groupSwitchAt = make(map[string]time.Time)
	}
	if last, ok := e.groupSwitchAt[groupKey]; ok && now.Sub(last) < cooldown {
		e.dnsTunMu.Unlock()
		return
	}
	e.dnsTunMu.Unlock()

	plan := e.Healing.Plan(failed.ID, models.FailTunnel, false, settings.Recovery)
	if !plan.AllowedByCircuit {
		e.RecordEvent(models.Event{
			Type:           models.EventRecoveryFailed,
			Severity:       "warning",
			ServerID:       failed.SourceServerID,
			TunnelID:       failed.ID,
			IdempotencyKey: "promote-circuit:" + failed.ID + ":" + now.Format("200601021504"),
			Message:        "تعویض خودکار به تانل جایگزین به‌دلیل فعال‌بودن Circuit Breaker متوقف شد: " + failed.Name,
			Actor:          "self-healing-engine",
		})
		return
	}
	snap, _ := json.Marshal(map[string]any{
		"failed_tunnel":  failed.ID,
		"standby_tunnel": standby.ID,
		"failover_group": failed.FailoverGroup,
		"config_ports":   failed.Ports,
		"taken_at":       now,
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
	e.dnsTunMu.Lock()
	e.groupSwitchAt[groupKey] = now
	e.dnsTunMu.Unlock()

	failed.IsPrimary = false
	failed.IsBackup = true
	standby.IsPrimary = true
	standby.IsBackup = false
	failed.LastVerified = now
	standby.LastVerified = now
	_ = e.Store.UpsertTunnel(failed)
	_ = e.Store.UpsertTunnel(standby)

	// Resolve literal outer IPv4 endpoints from server inventory (fixes IPX non-literal IP errors).
	srcEP, dstEP := standby.LocalEndpoint, standby.RemoteEndpoint
	srcSrv, srcHas := e.Store.GetServer(standby.SourceServerID)
	dstSrv, dstHas := e.Store.GetServer(standby.TargetServerID)
	if srcHas && srcSrv.IP != "" && dstHas && dstSrv.IP != "" && standby.TargetServerID != standby.SourceServerID {
		srcEP = srcSrv.IP
		dstEP = dstSrv.IP
	}
	srcCIDR, dstCIDR := "", ""
	if len(standby.RoutingDeps) > 0 && strings.TrimSpace(standby.RoutingDeps[0]) != "" {
		srcCIDR, dstCIDR = pairRecoveryCIDRs(strings.TrimSpace(standby.RoutingDeps[0]))
	}
	isIranNode := func(srv *models.Server) bool {
		if srv == nil {
			return false
		}
		return strings.ToLower(srv.Location) == "iran" || strings.Contains(strings.ToLower(srv.Region), "iran")
	}
	srcEnableFwd, dstEnableFwd := "false", "false"
	if strings.TrimSpace(standby.Ports) != "" && srcCIDR != "" && dstCIDR != "" {
		if srcHas && isIranNode(srcSrv) {
			srcEnableFwd = "true"
		} else if dstHas && isIranNode(dstSrv) {
			dstEnableFwd = "true"
		} else {
			srcEnableFwd = "true"
		}
	}
	params := map[string]string{
		"conflict_policy": "pause_and_restore",
		"tunnel_id":       standby.ID,
		"rahban_id":       standby.ID,
		"tunnel_type":     string(standby.Type),
		"interface_name":  standby.InterfaceName,
		"local_endpoint":  srcEP,
		"remote_endpoint": dstEP,
		"enable_fwd":      srcEnableFwd,
		"ports":           standby.Ports,
		"failover_group":  standby.FailoverGroup,
	}
	if strings.EqualFold(string(standby.Type), "gre") && standby.InterfaceName != "" {
		params["gre_key"] = healing.DeterministicGREKey(standby.InterfaceName)
	}
	if srcCIDR != "" {
		params["tunnel_cidr"] = srcCIDR
	}
	if dstCIDR != "" {
		params["peer_inner_ip"] = strings.SplitN(dstCIDR, "/", 2)[0]
	}
	if standby.TunnelPort > 0 {
		params["tunnel_port"] = fmt.Sprintf("%d", standby.TunnelPort)
	}
	if dstEP != "" && !strings.Contains(dstEP, ":") && standby.TunnelPort > 0 {
		params["endpoint"] = net.JoinHostPort(dstEP, fmt.Sprintf("%d", standby.TunnelPort))
	}
	_ = e.Store.UpsertCommand(&models.AgentCommand{
		ID: security.NewID("cmd"), ServerID: standby.SourceServerID,
		Action: "apply_route", Params: params, Status: "pending",
		CreatedAt: now, UpdatedAt: now,
	})
	// Mirror apply_route to the peer endpoint for dual-endpoint tunnels so neither side is left half-configured.
	tLower := strings.ToLower(string(standby.Type))
	isDualEndpoint := tLower == "gre" || tLower == "gre6" || tLower == "gre_link" ||
		tLower == "ipip" || tLower == "vxlan" || tLower == "sit" ||
		strings.HasPrefix(tLower, "backhaul") ||
		tLower == "rahban_stealth" || tLower == "rahban_stealth_l3"
	if standby.TargetServerID != "" && standby.TargetServerID != standby.SourceServerID && isDualEndpoint {
		peerParams := make(map[string]string, len(params))
		for k, v := range params {
			peerParams[k] = v
		}
		peerParams["local_endpoint"] = dstEP
		peerParams["remote_endpoint"] = srcEP
		peerParams["enable_fwd"] = dstEnableFwd
		if srcEP != "" && !strings.Contains(srcEP, ":") && standby.TunnelPort > 0 {
			peerParams["endpoint"] = net.JoinHostPort(srcEP, fmt.Sprintf("%d", standby.TunnelPort))
		}
		if dstCIDR != "" {
			peerParams["tunnel_cidr"] = dstCIDR
		}
		if srcCIDR != "" {
			peerParams["peer_inner_ip"] = strings.SplitN(srcCIDR, "/", 2)[0]
		}
		_ = e.Store.UpsertCommand(&models.AgentCommand{
			ID: security.NewID("cmd"), ServerID: standby.TargetServerID,
			Action: "apply_route", Params: peerParams, Status: "pending",
			CreatedAt: now, UpdatedAt: now,
		})
	}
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
	// Never attempt automatic destructive/recovery commands on pre-existing discovered tunnels.
	if t == nil || t.Discovered {
		return
	}
	diag := healing.DiagnoseCommandError(t.FailureReason)
	if !diag.SafeToRetry {
		e.RecordEvent(models.Event{
			Type:      "tunnel_recovery_escalated",
			Severity:  "warning",
			Category:  models.FailTunnel,
			ServerID:  t.SourceServerID,
			TunnelID:  t.ID,
			Message:   fmt.Sprintf("خودترمیمی تانل %s متوقف شد (نیاز به بررسی ادمین): %s", t.Name, diag.Signature),
			Details:   diag.Summary,
			Actor:     "self-healing-engine",
			Simulated: t.Simulated,
		})
		return
	}
	plan := e.Healing.Plan(t.ID, models.FailTunnel, false, policy)
	if !plan.AllowedByCircuit {
		return
	}
	action, svc := tunnel.RecoveryCommandForTunnel(*t)
	now := time.Now().UTC()
	srcEP, dstEP := t.LocalEndpoint, t.RemoteEndpoint
	srcSrv, srcHas := e.Store.GetServer(t.SourceServerID)
	dstSrv, dstHas := e.Store.GetServer(t.TargetServerID)
	if srcHas && srcSrv.IP != "" && dstHas && dstSrv.IP != "" && t.TargetServerID != t.SourceServerID {
		srcEP = srcSrv.IP
		dstEP = dstSrv.IP
	}
	srcCIDR, dstCIDR := "", ""
	if len(t.RoutingDeps) > 0 && strings.TrimSpace(t.RoutingDeps[0]) != "" {
		srcCIDR, dstCIDR = pairRecoveryCIDRs(strings.TrimSpace(t.RoutingDeps[0]))
	}
	isIranNode := func(srv *models.Server) bool {
		if srv == nil {
			return false
		}
		return strings.ToLower(srv.Location) == "iran" || strings.Contains(strings.ToLower(srv.Region), "iran")
	}
	srcEnableFwd, dstEnableFwd := "false", "false"
	if strings.TrimSpace(t.Ports) != "" && srcCIDR != "" && dstCIDR != "" {
		if srcHas && isIranNode(srcSrv) {
			srcEnableFwd = "true"
		} else if dstHas && isIranNode(dstSrv) {
			dstEnableFwd = "true"
		} else {
			srcEnableFwd = "true"
		}
	}
	baseParams := map[string]string{
		"tunnel_id":       t.ID,
		"rahban_id":       t.ID,
		"service":         svc,
		"tunnel_type":     string(t.Type),
		"interface_name":  t.InterfaceName,
		"local_endpoint":  srcEP,
		"remote_endpoint": dstEP,
		"enable_fwd":      srcEnableFwd,
	}
	for k, v := range diag.AutoParams {
		baseParams[k] = v
	}
	if strings.EqualFold(string(t.Type), "gre") && t.InterfaceName != "" {
		baseParams["gre_key"] = healing.DeterministicGREKey(t.InterfaceName)
	}
	if strings.EqualFold(string(t.Type), "rahban_stealth") || strings.EqualFold(string(t.Type), "rahban_stealth_l3") {
		baseParams["token"] = e.DeriveStealthPSK(t.ID)
	}
	if t.Ports != "" {
		baseParams["ports"] = t.Ports
	}
	if t.TunnelPort > 0 {
		baseParams["tunnel_port"] = fmt.Sprintf("%d", t.TunnelPort)
	}
	if dstEP != "" {
		if strings.Contains(dstEP, ":") {
			baseParams["endpoint"] = dstEP
		} else if t.TunnelPort > 0 {
			baseParams["endpoint"] = net.JoinHostPort(dstEP, fmt.Sprintf("%d", t.TunnelPort))
		}
	}
	if srcCIDR != "" {
		baseParams["tunnel_cidr"] = srcCIDR
	}
	if dstCIDR != "" {
		baseParams["peer_inner_ip"] = strings.SplitN(dstCIDR, "/", 2)[0]
	}
	if t.SourceServerID != "" {
		_ = e.Store.UpsertCommand(&models.AgentCommand{
			ID:        security.NewID("cmd"),
			ServerID:  t.SourceServerID,
			Action:    action,
			Params:    baseParams,
			Status:    "pending",
			CreatedAt: now,
			UpdatedAt: now,
		})
	}
	// Mirror recovery to peer server for dual-endpoint tunnels (kernel, backhaul, stealth).
	tLower := strings.ToLower(string(t.Type))
	isDualEndpoint := tLower == "gre" || tLower == "gre6" || tLower == "gre_link" ||
		tLower == "ipip" || tLower == "vxlan" || tLower == "sit" ||
		strings.HasPrefix(tLower, "backhaul") ||
		tLower == "rahban_stealth" || tLower == "rahban_stealth_l3"
	mirrored := false
	if t.TargetServerID != "" && t.TargetServerID != t.SourceServerID && isDualEndpoint {
		peerParams := make(map[string]string, len(baseParams))
		for k, v := range baseParams {
			peerParams[k] = v
		}
		peerParams["local_endpoint"] = dstEP
		peerParams["remote_endpoint"] = srcEP
		peerParams["enable_fwd"] = dstEnableFwd
		if srcEP != "" && !strings.Contains(srcEP, ":") && t.TunnelPort > 0 {
			peerParams["endpoint"] = net.JoinHostPort(srcEP, fmt.Sprintf("%d", t.TunnelPort))
		}
		if dstCIDR != "" {
			peerParams["tunnel_cidr"] = dstCIDR
		}
		if srcCIDR != "" {
			peerParams["peer_inner_ip"] = strings.SplitN(srcCIDR, "/", 2)[0]
		}
		_ = e.Store.UpsertCommand(&models.AgentCommand{
			ID:        security.NewID("cmd"),
			ServerID:  t.TargetServerID,
			Action:    action,
			Params:    peerParams,
			Status:    "pending",
			CreatedAt: now,
			UpdatedAt: now,
		})
		mirrored = true
	}

	dirLabel := "تک‌طرفه"
	if mirrored {
		dirLabel = "دوطرفه"
	}
	e.RecordEvent(models.Event{
		Type:      "tunnel_recovery",
		Severity:  "warning",
		Category:  models.FailTunnel,
		ServerID:  t.SourceServerID,
		TunnelID:  t.ID,
		Message:   fmt.Sprintf("درخواست خودترمیمی %s تانل %s (%s / %s) صادر شد", dirLabel, t.Name, action, diag.Signature),
		Details:   diag.Summary,
		Actor:     "self-healing-engine",
		Simulated: t.Simulated,
	})
}

func pairRecoveryCIDRs(raw string) (string, string) {
	ip, ipNet, err := net.ParseCIDR(strings.TrimSpace(raw))
	if err != nil {
		return raw, ""
	}
	v4 := ip.To4()
	if v4 == nil {
		return raw, ""
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones != 30 {
		return raw, ""
	}
	base := ipNet.IP.To4()
	h1 := fmt.Sprintf("%d.%d.%d.%d/30", base[0], base[1], base[2], base[3]+1)
	h2 := fmt.Sprintf("%d.%d.%d.%d/30", base[0], base[1], base[2], base[3]+2)
	switch v4[3] {
	case base[3], base[3] + 1:
		return h1, h2
	case base[3] + 2:
		return h2, h1
	default:
		return raw, ""
	}
}

func (e *Engine) RecordEvent(ev models.Event) {
	if e.EventDedup != nil && ev.IdempotencyKey != "" {
		if !e.EventDedup.MarkAndCheck(ev.IdempotencyKey) {
			return // Drop duplicate event safely
		}
	}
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
	if nc.Enabled && e.notifySem != nil {
		select {
		case e.notifySem <- struct{}{}:
			go func(event models.Event, cfg notify.Config) {
				defer func() { <-e.notifySem }()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				_ = e.Notifier.SendEvent(ctx, cfg, event)
			}(ev, nc)
		default:
			// Drop notification dispatch when bounded worker semaphore is full (event is still persisted in store).
		}
	}
}

func (e *Engine) GetNotifyConfig() notify.Config {
	e.notifyMu.RLock()
	defer e.notifyMu.RUnlock()
	return e.notifyCfg
}

func (e *Engine) SetNotifyConfig(cfg notify.Config) {
	e.notifyMu.Lock()
	e.notifyCfg = cfg
	e.notifyMu.Unlock()
	_ = e.Store.SaveExtraConfig("notify", cfg)
}

func (e *Engine) GetProviderConfig() provider.Config {
	e.providerMu.RLock()
	defer e.providerMu.RUnlock()
	return e.providerCfg
}

func (e *Engine) SetProviderConfig(cfg provider.Config) {
	e.providerMu.Lock()
	e.providerCfg = cfg
	e.providerMu.Unlock()
	_ = e.Store.SaveExtraConfig("provider", cfg)
}

func (e *Engine) GetXUIConfig() integrations.XUIConfig {
	e.xuiMu.RLock()
	defer e.xuiMu.RUnlock()
	return e.xuiCfg
}

func (e *Engine) SetXUIConfig(cfg integrations.XUIConfig) {
	e.xuiMu.Lock()
	e.xuiCfg = cfg
	e.xuiMu.Unlock()
	_ = e.Store.SaveExtraConfig("xui", cfg)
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
		LeaderID:          e.Store.GetCluster().LeaderID,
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
	showExt := e.Store.GetSettings().DiscoverExternalTunnels
	for _, t := range tunnels {
		if t.Discovered && !showExt {
			continue
		}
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

// DeriveStealthPSK returns a stable, unique 256-bit secret per tunnel derived via HMAC-SHA256
// from the Core's secret MasterKey. Both endpoints always receive the exact same PSK across
// creates, updates, sync-all, and self-healing retries — eliminating PSK mismatch races.
func (e *Engine) DeriveStealthPSK(tunnelID string) string {
	mac := hmac.New(sha256.New, []byte(e.Cfg.MasterKey))
	mac.Write([]byte("rahban-stealth-psk-v1:" + strings.TrimSpace(tunnelID)))
	return hex.EncodeToString(mac.Sum(nil))
}

func (e *Engine) BroadcastState() {
	showExt := e.Store.GetSettings().DiscoverExternalTunnels
	allTuns := e.Store.ListTunnels()
	tuns := allTuns
	if !showExt {
		tuns = make([]*models.Tunnel, 0, len(allTuns))
		for _, t := range allTuns {
			if !t.Discovered {
				tuns = append(tuns, t)
			}
		}
	}
	e.Hub.Broadcast("summary", e.Summary())
	e.Hub.Broadcast("topology", tunnel.BuildTopology(e.Store.ListServers(), tuns))
}

func findTunnelByRef(tunnels []*models.Tunnel, ref string) *models.Tunnel {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil
	}
	for _, t := range tunnels {
		if t.ID == ref || t.InterfaceName == ref || t.Name == ref {
			return t
		}
	}
	return nil
}

// evaluateBoundTunnelDNSRecords triggers DNS failover/failback based on the exact
// tunnel bound to each DNS record (rec.PreferredTunnel). Supports BOTH Rahban-managed
// tunnels AND discovered external tunnels (strictly read-only — never touches OS services).
func (e *Engine) evaluateBoundTunnelDNSRecords(ctx context.Context, tunnels []*models.Tunnel, servers []*models.Server, settings models.Settings) {
	if !settings.Failover.AutoSwitchCloudflare {
		return
	}
	minChecks := settings.Failover.MinIndependentChecks
	if minChecks < 2 {
		minChecks = 2
	}
	recoveryThr := settings.Failover.RecoveryThreshold
	if recoveryThr < 2 {
		recoveryThr = 2
	}
	e.dnsTunMu.Lock()
	if e.dnsTunFail == nil {
		e.dnsTunFail = make(map[string]int)
	}
	if e.dnsTunOK == nil {
		e.dnsTunOK = make(map[string]int)
	}
	e.dnsTunMu.Unlock()

	for _, rec := range e.Store.ListDNSRecords() {
		if !rec.AutoFailover || strings.TrimSpace(rec.PreferredTunnel) == "" {
			continue
		}
		bt := findTunnelByRef(tunnels, rec.PreferredTunnel)
		if bt == nil {
			continue
		}
		acc, ok := e.Store.GetCloudflareAccount(rec.AccountID)
		if !ok || !acc.Enabled {
			continue
		}
		if rec.PrimaryIP == "" {
			rec.PrimaryIP = rec.Content
		}
		if bt.Status == models.TunnelDown {
			e.dnsTunMu.Lock()
			e.dnsTunOK[rec.ID] = 0
			e.dnsTunFail[rec.ID]++
			cnt := e.dnsTunFail[rec.ID]
			e.dnsTunMu.Unlock()
			if cnt < minChecks {
				continue
			}
			targetIP := ""
			for _, fip := range rec.FallbackIPs {
				fip = strings.TrimSpace(fip)
				if fip != "" && fip != rec.PrimaryIP {
					targetIP = fip
					break
				}
			}
			if targetIP == "" {
				// Fall back to a healthy replacement server IP if no explicit FallbackIPs set.
				if rep := e.Failover.SelectReplacement(rec.PrimaryServerID, servers); rep != nil {
					targetIP = rep.IP
				}
			}
			if targetIP == "" || rec.Content == targetIP {
				continue
			}
			res, err := e.UpdateDNSRecordAny(ctx, acc, rec, targetIP, rec.Proxied, "bound tunnel down: "+bt.Name)
			if err != nil {
				_, _ = e.QueueEncryptedDNSRelay(acc, rec, targetIP, rec.Proxied)
				continue
			}
			_ = e.Store.UpsertDNSRecord(rec)
			e.RecordEvent(models.Event{
				Type:     "cloudflare_switch",
				Severity: "warning",
				ServerID: rec.PrimaryServerID,
				TunnelID: bt.ID,
				Message:  fmt.Sprintf("تعویض خودکار DNS %s: تانل متصل (%s) قطع شد ← %s به %s", rec.Name, bt.Name, res.PreviousContent, res.NewContent),
				Actor:    "dns-tunnel-monitor",
			})
		} else if bt.Status == models.TunnelHealthy && rec.AutoFailback && rec.PrimaryIP != "" && rec.Content != rec.PrimaryIP {
			e.dnsTunMu.Lock()
			e.dnsTunFail[rec.ID] = 0
			e.dnsTunOK[rec.ID]++
			cnt := e.dnsTunOK[rec.ID]
			e.dnsTunMu.Unlock()
			if cnt < recoveryThr {
				continue
			}
			res, err := e.UpdateDNSRecordAny(ctx, acc, rec, rec.PrimaryIP, rec.Proxied, "bound tunnel recovered: "+bt.Name)
			if err != nil {
				continue
			}
			if rec.PrimaryServerID != "" {
				rec.ActiveServerID = rec.PrimaryServerID
			}
			_ = e.Store.UpsertDNSRecord(rec)
			e.RecordEvent(models.Event{
				Type:     "cloudflare_failback",
				Severity: "info",
				ServerID: rec.PrimaryServerID,
				TunnelID: bt.ID,
				Message:  fmt.Sprintf("بازگشت خودکار DNS %s: تانل متصل (%s) سالم شد ← %s به %s", rec.Name, bt.Name, res.PreviousContent, res.NewContent),
				Actor:    "dns-tunnel-monitor",
			})
		} else if bt.Status == models.TunnelHealthy {
			e.dnsTunMu.Lock()
			e.dnsTunFail[rec.ID] = 0
			e.dnsTunMu.Unlock()
		}
	}
}
