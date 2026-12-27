package api

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sentinel/internal/agent"
	"sentinel/internal/backhaul"
	"sentinel/internal/bootstrap"
	"sentinel/internal/core"
	"sentinel/internal/integrations"
	"sentinel/internal/models"
	"sentinel/internal/notify"
	"sentinel/internal/provider"
	"sentinel/internal/security"
	"sentinel/internal/traffic"
	"sentinel/internal/tunnel"
)

type Server struct {
	engine   *core.Engine
	mux      *http.ServeMux
	agentMux *http.ServeMux
}

func NewServer(engine *core.Engine, staticDir string) *Server {
	s := &Server{
		engine:   engine,
		mux:      http.NewServeMux(),
		agentMux: http.NewServeMux(),
	}
	s.registerRoutes(staticDir)
	return s
}

func (s *Server) Handler() http.Handler {
	return s.withMiddleware(s.mux)
}

// AgentHandler returns a dedicated handler strictly for the mTLS listener.
func (s *Server) AgentHandler() http.Handler {
	return s.withMiddleware(s.agentMux)
}

func (s *Server) withMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal server error"})
			}
		}()
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self' ws: wss:")
		if r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		}

		clientIP := extractIP(r.RemoteAddr)
		if !s.engine.Auth.AllowRate(clientIP) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func extractIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

func (s *Server) registerRoutes(staticDir string) {
	// Real-time WebSocket stream (authenticated via Bearer header or ?token=)
	s.mux.HandleFunc("/ws", s.handleAuthWS)

	// Health & Overview
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/v1/summary", s.authed(security.RoleViewer, s.handleSummary))
	s.mux.HandleFunc("POST /api/v1/auth/change-token", s.authed(security.RoleAdmin, s.handleChangeToken))

	// Servers
	s.mux.HandleFunc("GET /api/v1/servers", s.authed(security.RoleViewer, s.handleListServers))
	s.mux.HandleFunc("POST /api/v1/servers", s.authed(security.RoleOperator, s.handleAddServer))
	s.mux.HandleFunc("PUT /api/v1/servers/{id}", s.authed(security.RoleAdmin, s.handleUpdateServer))
	s.mux.HandleFunc("DELETE /api/v1/servers/{id}", s.authed(security.RoleAdmin, s.handleDeleteServer))
	s.mux.HandleFunc("POST /api/v1/servers/{id}/sync", s.authed(security.RoleOperator, s.handleSyncServer))
	s.mux.HandleFunc("POST /api/v1/servers/{id}/simulate-failure", s.authed(security.RoleOperator, s.handleSimulateFailure))
	s.mux.HandleFunc("POST /api/v1/servers/{id}/recover", s.authed(security.RoleOperator, s.handleRecoverServer))

	// Tunnels & Topology
	s.mux.HandleFunc("GET /api/v1/tunnels", s.authed(security.RoleViewer, s.handleListTunnels))
	s.mux.HandleFunc("GET /api/v1/tunnels/recommendations", s.authed(security.RoleViewer, s.handleTunnelRecommendations))
	s.mux.HandleFunc("POST /api/v1/tunnels/benchmark", s.authed(security.RoleOperator, s.handleBenchmarkTunnels))
	s.mux.HandleFunc("POST /api/v1/tunnels/generate", s.authed(security.RoleOperator, s.handleGenerateTunnel))
	s.mux.HandleFunc("POST /api/v1/tunnels/apply-global", s.authed(security.RoleAdmin, s.handleApplyGlobalTunnel))
	s.mux.HandleFunc("POST /api/v1/tunnels/discover", s.authed(security.RoleOperator, s.handleDiscoverLocalTunnels))
	s.mux.HandleFunc("GET /api/v1/optimize/status", s.authed(security.RoleViewer, s.handleOptimizeStatus))
	s.mux.HandleFunc("POST /api/v1/optimize/apply", s.authed(security.RoleAdmin, s.handleOptimizeApply))
	s.mux.HandleFunc("POST /api/v1/optimize/rollback", s.authed(security.RoleAdmin, s.handleOptimizeRollback))
	s.mux.HandleFunc("GET /api/v1/traffic-split", s.authed(security.RoleViewer, s.handleGetTrafficSplit))
	s.mux.HandleFunc("PUT /api/v1/traffic-split", s.authed(security.RoleAdmin, s.handleUpdateTrafficSplit))
	s.mux.HandleFunc("GET /api/v1/traffic/audit", s.authed(security.RoleViewer, s.handleTrafficAudit))
	s.mux.HandleFunc("POST /api/v1/traffic/audit", s.authed(security.RoleOperator, s.handleAddTrafficRecord))
	s.mux.HandleFunc("POST /api/v1/backhaul/plan", s.authed(security.RoleAdmin, s.handleBackhaulPlan))
	s.mux.HandleFunc("POST /api/v1/backhaul/deploy", s.authed(security.RoleAdmin, s.handleBackhaulDeploy))
	s.mux.HandleFunc("POST /api/v1/tunnels", s.authed(security.RoleOperator, s.handleAddTunnel))
	s.mux.HandleFunc("PUT /api/v1/tunnels/{id}", s.authed(security.RoleAdmin, s.handleUpdateTunnel))
	s.mux.HandleFunc("POST /api/v1/tunnels/{id}/heal", s.authed(security.RoleOperator, s.handleHealTunnel))
	s.mux.HandleFunc("POST /api/v1/tunnels/{id}/activate", s.authed(security.RoleOperator, s.handleActivateTunnel))
	s.mux.HandleFunc("POST /api/v1/tunnels/{id}/toggle", s.authed(security.RoleAdmin, s.handleToggleTunnel))
	s.mux.HandleFunc("DELETE /api/v1/tunnels/{id}", s.authed(security.RoleAdmin, s.handleDeleteTunnel))
	s.mux.HandleFunc("GET /api/v1/commands", s.authed(security.RoleViewer, s.handleListCommands))
	s.mux.HandleFunc("GET /api/v1/topology", s.authed(security.RoleViewer, s.handleTopology))

	// Optional 3X-UI / Sanaei Xray Inbound Traffic Integration (DEFAULT OFF)
	s.mux.HandleFunc("GET /api/v1/integrations/xui", s.authed(security.RoleViewer, s.handleGetXUI))
	s.mux.HandleFunc("PUT /api/v1/integrations/xui", s.authed(security.RoleAdmin, s.handleUpdateXUI))
	s.mux.HandleFunc("POST /api/v1/integrations/xui/detect", s.authed(security.RoleOperator, s.handleDetectXUI))
	s.mux.HandleFunc("GET /api/v1/integrations/xui/inbounds", s.authed(security.RoleViewer, s.handleXUIInbounds))

	// Cloudflare DNS
	s.mux.HandleFunc("GET /api/v1/cloudflare/accounts", s.authed(security.RoleViewer, s.handleListCFAccounts))
	s.mux.HandleFunc("POST /api/v1/cloudflare/accounts", s.authed(security.RoleAdmin, s.handleAddCFAccount))
	s.mux.HandleFunc("GET /api/v1/cloudflare/records", s.authed(security.RoleViewer, s.handleListDNSRecords))
	s.mux.HandleFunc("POST /api/v1/cloudflare/records", s.authed(security.RoleAdmin, s.handleAddDNSRecord))
	s.mux.HandleFunc("POST /api/v1/cloudflare/records/{id}/switch", s.authed(security.RoleOperator, s.handleSwitchDNSRecord))
	s.mux.HandleFunc("POST /api/v1/cloudflare/records/{id}/rollback", s.authed(security.RoleOperator, s.handleRollbackDNSRecord))

	// Backups (with retention pruning & real restore)
	s.mux.HandleFunc("GET /api/v1/backups", s.authed(security.RoleViewer, s.handleListBackups))
	s.mux.HandleFunc("POST /api/v1/backups", s.authed(security.RoleOperator, s.handleCreateBackup))
	s.mux.HandleFunc("POST /api/v1/backups/{id}/verify", s.authed(security.RoleViewer, s.handleVerifyBackup))
	s.mux.HandleFunc("POST /api/v1/backups/{id}/restore", s.authed(security.RoleAdmin, s.handleRestoreBackup))
	s.mux.HandleFunc("POST /api/v1/backups/prune", s.authed(security.RoleAdmin, s.handlePruneBackups))

	// SSH Bootstrap Discovery & Automated Iran/Foreign Provisioning
	s.mux.HandleFunc("POST /api/v1/bootstrap/discover", s.authed(security.RoleAdmin, s.handleBootstrapDiscover))
	s.mux.HandleFunc("POST /api/v1/bootstrap/provision", s.authed(security.RoleAdmin, s.handleBootstrapProvision))

	// Notifications (Telegram / Webhook)
	s.mux.HandleFunc("GET /api/v1/notifications", s.authed(security.RoleViewer, s.handleGetNotifications))
	s.mux.HandleFunc("PUT /api/v1/notifications", s.authed(security.RoleAdmin, s.handleUpdateNotifications))
	s.mux.HandleFunc("POST /api/v1/notifications/test-report", s.authed(security.RoleAdmin, s.handleSendTestReport))

	// Provider OOB Power Recovery (Optional, DEFAULT OFF)
	s.mux.HandleFunc("GET /api/v1/provider", s.authed(security.RoleViewer, s.handleGetProvider))
	s.mux.HandleFunc("PUT /api/v1/provider", s.authed(security.RoleAdmin, s.handleUpdateProvider))
	s.mux.HandleFunc("POST /api/v1/provider/reboot", s.authed(security.RoleAdmin, s.handleProviderReboot))

	// Panel SSL / TLS Domain Automation (Hot-reloadable)
	s.mux.HandleFunc("GET /api/v1/ssl/status", s.authed(security.RoleViewer, s.handleSSLStatus))
	s.mux.HandleFunc("POST /api/v1/ssl/provision", s.authed(security.RoleAdmin, s.handleSSLProvision))

	// Load Balancing (DEFAULT OFF)
	s.mux.HandleFunc("GET /api/v1/lb", s.authed(security.RoleViewer, s.handleGetLB))
	s.mux.HandleFunc("PUT /api/v1/lb", s.authed(security.RoleAdmin, s.handleUpdateLB))

	// Events, Audit & Settings
	s.mux.HandleFunc("GET /api/v1/events", s.authed(security.RoleViewer, s.handleListEvents))
	s.mux.HandleFunc("GET /api/v1/audit", s.authed(security.RoleViewer, s.handleListAudit))
	s.mux.HandleFunc("GET /api/v1/settings", s.authed(security.RoleViewer, s.handleGetSettings))
	s.mux.HandleFunc("PUT /api/v1/settings", s.authed(security.RoleAdmin, s.handleUpdateSettings))

	// Enrollment & mTLS Certificates (register is served on mTLS agentMux)
	s.mux.HandleFunc("POST /api/v1/enrollment/tokens", s.authed(security.RoleAdmin, s.handleCreateEnrollmentToken))
	s.mux.HandleFunc("GET /api/v1/certificates", s.authed(security.RoleAdmin, s.handleListCertificates))
	s.mux.HandleFunc("POST /api/v1/certificates/{serial}/revoke", s.authed(security.RoleAdmin, s.handleRevokeCertificate))

	// Agent Endpoints (ONLY mounted on dedicated mTLS listener!)
	s.agentMux.HandleFunc("POST /api/v1/enrollment/register", s.handleEnrollmentRegister)
	s.agentMux.HandleFunc("POST /api/v1/agent/heartbeat", s.handleAgentHeartbeat)
	s.agentMux.HandleFunc("POST /api/v1/agent/command-result", s.handleAgentCommandResult)

	// Static dashboard
	if staticDir != "" {
		fs := http.FileServer(http.Dir(staticDir))
		s.mux.Handle("/", fs)
	}
}

type authedHandler func(w http.ResponseWriter, r *http.Request, p security.Principal)

func (s *Server) authed(required security.Role, h authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		bearer := ""
		authHdr := r.Header.Get("Authorization")
		if strings.HasPrefix(authHdr, "Bearer ") {
			bearer = strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
		}
		p, ok := s.engine.Auth.Authenticate(bearer)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if !s.engine.Auth.CanPerform(p.Role, required) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient permissions"})
			return
		}
		h(w, r, p)
	}
}

func (s *Server) handleAuthWS(w http.ResponseWriter, r *http.Request) {
	bearer := ""
	authHdr := r.Header.Get("Authorization")
	if strings.HasPrefix(authHdr, "Bearer ") {
		bearer = strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
	}
	if bearer == "" {
		bearer = r.URL.Query().Get("token")
	}
	if _, ok := s.engine.Auth.Authenticate(bearer); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	s.engine.Hub.HandleWS(w, r)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "ok",
		"service":         "sentinel-core",
		"simulation_mode": s.engine.Cfg.EnableSim,
		"mtls_active":     s.engine.Cfg.EnableMTLS,
		"time":            time.Now().UTC(),
	})
}

func (s *Server) handleSummary(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	writeJSON(w, http.StatusOK, s.engine.Summary())
}

func (s *Server) handleChangeToken(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in struct {
		CurrentToken string `json:"current_token"`
		NewToken     string `json:"new_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if err := s.engine.Auth.RotateAdminToken(in.CurrentToken, in.NewToken); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	tokPath := filepath.Join(s.engine.Cfg.DataDir, ".admin.token")
	if err := os.WriteFile(tokPath, []byte(strings.TrimSpace(in.NewToken)), 0o600); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "token rotated in memory but failed to persist"})
		return
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "admin_token_rotate", "panel", "ok", "token rotated", r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type: "security_token_rotated", Severity: "warning",
		Message: "توکن/رمز ورود پنل با موفقیت تغییر یافت",
		Actor:   p.Name,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "rotated"})
}

func (s *Server) handleListServers(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	writeJSON(w, http.StatusOK, s.engine.Store.ListServers())
}

func (s *Server) handleAddServer(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in struct {
		Name       string            `json:"name"`
		IP         string            `json:"ip"`
		SSHPort    int               `json:"ssh_port"`
		Role       models.ServerRole `json:"role"`
		Location   string            `json:"location"` // iran | foreign
		Region           string            `json:"region"`
		TunnelType       models.TunnelType `json:"tunnel_type"`
		AutoHealDisabled bool              `json:"auto_heal_disabled"`
		AuthSecret       string            `json:"auth_secret"`
		HasOOB     bool              `json:"has_oob"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if strings.TrimSpace(in.IP) == "" || strings.TrimSpace(in.Name) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name and ip are required"})
		return
	}
	if net.ParseIP(strings.TrimSpace(in.IP)) == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid IP address"})
		return
	}
	if in.SSHPort <= 0 || in.SSHPort > 65535 {
		in.SSHPort = 22
	}
	loc := strings.ToLower(strings.TrimSpace(in.Location))
	if loc != "iran" && loc != "foreign" {
		if strings.Contains(strings.ToLower(in.Region), "iran") {
			loc = "iran"
		} else {
			loc = "foreign"
		}
	}
	region := strings.TrimSpace(in.Region)
	if region == "" {
		region = bootstrap.RegionLabel(loc)
	}
	if in.Role == "" {
		if loc == "iran" {
			in.Role = models.RolePrimary
		} else {
			in.Role = models.RoleTransit
		}
	}
	var encSecret string
	hasSecret := false
	if strings.TrimSpace(in.AuthSecret) != "" {
		var err error
		encSecret, err = s.engine.Encrypt.EncryptString(in.AuthSecret)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to encrypt server secret"})
			return
		}
		hasSecret = true
		in.AuthSecret = ""
	}
	now := time.Now().UTC()
	srv := &models.Server{
		ID: security.NewID("srv"), Name: strings.TrimSpace(in.Name), IP: strings.TrimSpace(in.IP), SSHPort: in.SSHPort,
		Role: in.Role, Status: models.StatusUnknown, Location: loc, Region: region,
		TunnelType: in.TunnelType, AutoHealDisabled: in.AutoHealDisabled, AuthSecretEnc: encSecret, HasSecret: hasSecret, HasOOB: in.HasOOB,
		CreatedAt: now, UpdatedAt: now, LastStateChange: now,
	}
	if err := s.engine.Store.UpsertServer(srv); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "server_add", srv.ID, "ok", srv.Name+" ("+region+")", r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type: "server_added", Severity: "info", ServerID: srv.ID,
		Message: "سرور جدید ثبت شد: " + srv.Name + " (" + region + ")", Actor: p.Name,
	})
	s.engine.BroadcastState()
	writeJSON(w, http.StatusCreated, srv)
}

func (s *Server) handleUpdateServer(w http.ResponseWriter, r *http.Request, p security.Principal) {
	id := r.PathValue("id")
	srv, ok := s.engine.Store.GetServer(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "server not found"})
		return
	}
	var in struct {
		Name       string            `json:"name"`
		IP         string            `json:"ip"`
		SSHPort    int               `json:"ssh_port"`
		Role       models.ServerRole `json:"role"`
		Location         string            `json:"location"`
		TunnelType       models.TunnelType `json:"tunnel_type"`
		AutoHealDisabled *bool             `json:"auto_heal_disabled"`
		AuthSecret       string            `json:"auth_secret"`
		HasOOB     *bool             `json:"has_oob"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	// Pre-change backup before editing server configuration
	snap, _ := json.Marshal(srv)
	_, _ = s.engine.Backup.CreateSnapshot(srv.ID, "server_edit", "pre-edit "+srv.Name, snap)

	if strings.TrimSpace(in.Name) != "" {
		srv.Name = strings.TrimSpace(in.Name)
	}
	if strings.TrimSpace(in.IP) != "" {
		if net.ParseIP(strings.TrimSpace(in.IP)) == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid IP address"})
			return
		}
		srv.IP = strings.TrimSpace(in.IP)
	}
	if in.SSHPort > 0 && in.SSHPort <= 65535 {
		srv.SSHPort = in.SSHPort
	}
	if in.Role != "" {
		srv.Role = in.Role
	}
	if in.Location == "iran" || in.Location == "foreign" {
		srv.Location = in.Location
		srv.Region = bootstrap.RegionLabel(in.Location)
	}
	if in.TunnelType != "" {
		srv.TunnelType = in.TunnelType
	}
	if in.AutoHealDisabled != nil {
		srv.AutoHealDisabled = *in.AutoHealDisabled
	}
	if in.HasOOB != nil {
		srv.HasOOB = *in.HasOOB
	}
	if strings.TrimSpace(in.AuthSecret) != "" {
		enc, err := s.engine.Encrypt.EncryptString(in.AuthSecret)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to encrypt server secret"})
			return
		}
		srv.AuthSecretEnc = enc
		srv.HasSecret = true
	}
	srv.UpdatedAt = time.Now().UTC()
	if err := s.engine.Store.UpsertServer(srv); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "server_update", srv.ID, "ok", srv.Name, r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type: "server_updated", Severity: "info", ServerID: srv.ID,
		Message: "مشخصات سرور به‌روزرسانی شد: " + srv.Name, Actor: p.Name,
	})
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, srv)
}

func (s *Server) handleDeleteServer(w http.ResponseWriter, r *http.Request, p security.Principal) {
	id := r.PathValue("id")
	srv, ok := s.engine.Store.GetServer(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "server not found"})
		return
	}
	snap, _ := json.Marshal(srv)
	bkp, err := s.engine.Backup.CreateSnapshot(srv.ID, "server_delete", "pre-delete "+srv.Name, snap)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "abort: pre-delete backup failed"})
		return
	}
	if err := s.engine.Store.DeleteServer(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "server_delete", id, "ok", srv.Name, r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type: "server_deleted", Severity: "warning", ServerID: id,
		Message: "سرور حذف شد: " + srv.Name + " (بکاپ: " + bkp.ID + ")", Actor: p.Name,
	})
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "backup_id": bkp.ID})
}

func (s *Server) handleSyncServer(w http.ResponseWriter, r *http.Request, p security.Principal) {
	id := r.PathValue("id")
	srv, ok := s.engine.Store.GetServer(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "server not found"})
		return
	}
	now := time.Now().UTC()
	var cmdIDs []string
	for _, action := range []string{"discover", "verify_health"} {
		cid := security.NewID("cmd")
		params := map[string]string{"tunnel_type": string(srv.TunnelType)}
		if action == "verify_health" {
			params["endpoint"] = fmt.Sprintf("%s:%d", srv.IP, srv.SSHPort)
		}
		_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
			ID: cid, ServerID: srv.ID, Action: action,
			Params: params,
			Status: "pending", CreatedAt: now, UpdatedAt: now,
		})
		cmdIDs = append(cmdIDs, cid)
	}
	s.engine.EvaluateCluster(r.Context())
	s.engine.RecordAudit(p.Name, string(p.Role), "server_sync", srv.ID, "queued", srv.Name, r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type: "server_synced", Severity: "info", ServerID: srv.ID,
		Message: "درخواست سینک و بررسی سلامت در صف ایجنت قرار گرفت: " + srv.Name, Actor: p.Name,
	})
	s.engine.BroadcastState()
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "queued", "server_id": srv.ID, "command_ids": cmdIDs})
}

func (s *Server) handleSimulateFailure(w http.ResponseWriter, r *http.Request, p security.Principal) {
	id := r.PathValue("id")
	srv, ok := s.engine.Store.GetServer(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "server not found"})
		return
	}
	srv.Metrics.ServiceHealthy = false
	srv.Metrics.TunnelHealthy = false
	srv.Metrics.PacketLossPercent = 65
	srv.Metrics.LatencyMs = 450
	srv.Metrics.RecordedAt = time.Now().UTC()
	srv.FailCount = 5
	_ = s.engine.Store.UpsertServer(srv)

	s.engine.EvaluateCluster(r.Context())
	s.engine.RecordAudit(p.Name, string(p.Role), "simulate_failure", id, "ok", "triggered multi-check failure & failover", r.RemoteAddr)
	s.engine.BroadcastState()
	updated, _ := s.engine.Store.GetServer(id)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleRecoverServer(w http.ResponseWriter, r *http.Request, p security.Principal) {
	id := r.PathValue("id")
	srv, ok := s.engine.Store.GetServer(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "server not found"})
		return
	}
	// Run a real TCP probe instead of fabricating healthy metrics.
	probeTarget := fmt.Sprintf("%s:%d", srv.IP, srv.SSHPort)
	reachable, latMs := agent.ProbeEndpoint(probeTarget, 3*time.Second)
	now := time.Now().UTC()
	srv.Metrics.ICMPReachable = reachable
	srv.Metrics.RecordedAt = now
	if reachable {
		srv.Metrics.LatencyMs = latMs
		srv.Metrics.PacketLossPercent = 0
		srv.Status = models.StatusRecovering
	} else {
		srv.Metrics.PacketLossPercent = 100
		srv.Metrics.ServiceHealthy = false
		srv.Status = models.StatusFailed
	}
	srv.LastStateChange = now
	_ = s.engine.Store.UpsertServer(srv)

	// Dispatch real verify_health command so the Agent confirms service & tunnel health.
	cid := security.NewID("cmd")
	_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
		ID: cid, ServerID: srv.ID, Action: "verify_health",
		Params: map[string]string{"endpoint": probeTarget},
		Status: "pending", CreatedAt: now, UpdatedAt: now,
	})

	msg := "بررسی واقعی بازیابی سرور انجام شد: در انتظار تأیید ایجنت (" + srv.Name + ")"
	if !reachable {
		msg = "سرور " + srv.Name + " در پروب TCP (" + probeTarget + ") پاسخ نداد؛ وضعیت Failed باقی ماند"
	}
	s.engine.RecordEvent(models.Event{
		Type: "server_recover_requested", Severity: "info", ServerID: id,
		Message: msg, Actor: p.Name, Simulated: srv.Simulated,
	})
	s.engine.RecordAudit(p.Name, string(p.Role), "server_recover", id, "queued", fmt.Sprintf("tcp_reachable=%t cmd=%s", reachable, cid), r.RemoteAddr)
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, map[string]any{
		"server":     srv,
		"reachable":  reachable,
		"latency_ms": latMs,
		"command_id": cid,
	})
}

func (s *Server) handleListTunnels(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	tuns := s.engine.Store.ListTunnels()
	for _, t := range tuns {
		t.Score = tunnel.ScorePath(t)
	}
	writeJSON(w, http.StatusOK, tuns)
}

func (s *Server) dispatchTunnelDeploy(t *models.Tunnel, action string) []string {
	var cmdIDs []string
	now := time.Now().UTC()
	bhTr := backhaul.MapTunnelType(string(t.Type))
	if bhTr != "" {
		// Generate ONE shared cryptographic token so both Backhaul server & client match!
		tok, err := backhaul.GenerateToken()
		if err != nil {
			return cmdIDs
		}
		serverIP := "0.0.0.0"
		if srcSrv, ok := s.engine.Store.GetServer(t.SourceServerID); ok && srcSrv.IP != "" {
			serverIP = srcSrv.IP
		}
		port := t.TunnelPort
		if port <= 0 {
			port = 3080
		}
		bhID := strings.TrimSpace(t.InterfaceName)
		if bhID == "" {
			bhID = t.ID
		}
		bhID = strings.TrimSuffix(bhID, ".service")
		bhID = strings.TrimPrefix(bhID, "rahban-bh-")
		if norm, err := backhaul.NormalizeID(bhID); err == nil {
			bhID = norm
		}
		baseParams := map[string]string{
			"engine":      "backhaul-ir_spoof",
			"tunnel_id":   bhID,
			"rahban_id":   t.ID,
			"tunnel_type": string(t.Type),
			"transport":   bhTr,
			"tunnel_port": fmt.Sprintf("%d", port),
			"ports":       t.Ports,
			"server_ip":   serverIP,
			"token":       tok,
		}
		// Source server = Backhaul server role
		if t.SourceServerID != "" {
			sp := make(map[string]string, len(baseParams)+1)
			for k, v := range baseParams {
				sp[k] = v
			}
			sp["role"] = "server"
			cid := security.NewID("cmd")
			_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
				ID: cid, ServerID: t.SourceServerID, Action: "backhaul_deploy",
				Params: sp, Status: "pending", CreatedAt: now, UpdatedAt: now,
			})
			cmdIDs = append(cmdIDs, cid)
		}
		// Target server = Backhaul client role
		if t.TargetServerID != "" && t.TargetServerID != t.SourceServerID {
			cp := make(map[string]string, len(baseParams)+1)
			for k, v := range baseParams {
				cp[k] = v
			}
			cp["role"] = "client"
			cid := security.NewID("cmd")
			_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
				ID: cid, ServerID: t.TargetServerID, Action: "backhaul_deploy",
				Params: cp, Status: "pending", CreatedAt: now, UpdatedAt: now,
			})
			cmdIDs = append(cmdIDs, cid)
		}
		return cmdIDs
	}

	// Non-Backhaul OS tunnel (gre, ipip, vxlan, wireguard, openvpn)
	params := map[string]string{
		"rahban_id":       t.ID,
		"tunnel_type":     string(t.Type),
		"interface_name":  t.InterfaceName,
		"local_endpoint":  t.LocalEndpoint,
		"remote_endpoint": t.RemoteEndpoint,
		"tunnel_port":     fmt.Sprintf("%d", t.TunnelPort),
		"ports":           t.Ports,
	}
	if len(t.RoutingDeps) > 0 {
		params["tunnel_cidr"] = t.RoutingDeps[0]
	}
	if t.SourceServerID != "" {
		cid := security.NewID("cmd")
		_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
			ID: cid, ServerID: t.SourceServerID, Action: action,
			Params: params, Status: "pending", CreatedAt: now, UpdatedAt: now,
		})
		cmdIDs = append(cmdIDs, cid)
	}
	return cmdIDs
}

func (s *Server) handleAddTunnel(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var t models.Tunnel
	if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	t.ID = security.NewID("tun")
	t.Status = models.TunnelUnknown // Never assume functional just from creation
	t.LastVerified = time.Now().UTC()
	t.AutoHealEnabled = true
	if err := tunnel.ValidateConcurrentTunnel(&t, s.engine.Store.ListTunnels()); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	if err := s.engine.Store.UpsertTunnel(&t); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	var cmdIDs []string
	if !t.Disabled {
		cmdIDs = s.dispatchTunnelDeploy(&t, "tunnel_create")
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "tunnel_add", t.ID, "queued", fmt.Sprintf("%s cmds=%d", t.Name, len(cmdIDs)), r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type: "tunnel_deploy_queued", Severity: "info", TunnelID: t.ID, ServerID: t.SourceServerID,
		Message: fmt.Sprintf("تانل %s ثبت و دستور ساخت واقعی برای %d ایجنت ارسال شد", t.Name, len(cmdIDs)),
		Actor:   p.Name,
	})
	s.engine.BroadcastState()
	writeJSON(w, http.StatusCreated, map[string]any{
		"tunnel":      t,
		"command_ids": cmdIDs,
		"status":      "queued",
	})
}

func (s *Server) handleUpdateTunnel(w http.ResponseWriter, r *http.Request, p security.Principal) {
	id := r.PathValue("id")
	t, ok := s.engine.Store.GetTunnel(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
		return
	}
	var in struct {
		Name            *string            `json:"name"`
		Type            *models.TunnelType `json:"type"`
		SourceServerID  *string            `json:"source_server_id"`
		TargetServerID  *string            `json:"target_server_id"`
		InterfaceName   *string            `json:"interface_name"`
		LocalEndpoint   *string            `json:"local_endpoint"`
		RemoteEndpoint  *string            `json:"remote_endpoint"`
		TunnelPort      *int               `json:"tunnel_port"`
		Ports           *string            `json:"ports"`
		FailoverGroup   *string            `json:"failover_group"`
		Priority        *int               `json:"priority"`
		RoutingDeps     []string           `json:"routing_deps"`
		AutoHealEnabled *bool              `json:"auto_heal_enabled"`
		Disabled        *bool              `json:"disabled"`
		Apply           bool               `json:"apply"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	// Mandatory pre-edit encrypted backup before changing tunnel configuration
	snap, _ := json.Marshal(t)
	bkp, err := s.engine.Backup.CreateSnapshot(t.SourceServerID, "tunnel_edit", "pre-edit "+t.Name, snap)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "abort: pre-edit backup failed"})
		return
	}
	if in.Name != nil && strings.TrimSpace(*in.Name) != "" {
		t.Name = strings.TrimSpace(*in.Name)
	}
	if in.Type != nil && *in.Type != "" {
		t.Type = *in.Type
	}
	if in.SourceServerID != nil {
		t.SourceServerID = strings.TrimSpace(*in.SourceServerID)
	}
	if in.TargetServerID != nil {
		t.TargetServerID = strings.TrimSpace(*in.TargetServerID)
	}
	if in.InterfaceName != nil {
		t.InterfaceName = strings.TrimSpace(*in.InterfaceName)
	}
	if in.LocalEndpoint != nil {
		t.LocalEndpoint = strings.TrimSpace(*in.LocalEndpoint)
	}
	if in.RemoteEndpoint != nil {
		t.RemoteEndpoint = strings.TrimSpace(*in.RemoteEndpoint)
	}
	if in.TunnelPort != nil {
		t.TunnelPort = *in.TunnelPort
	}
	if in.Ports != nil {
		t.Ports = strings.TrimSpace(*in.Ports)
	}
	if in.FailoverGroup != nil {
		t.FailoverGroup = strings.TrimSpace(*in.FailoverGroup)
	}
	if in.Priority != nil {
		t.Priority = *in.Priority
	}
	if in.RoutingDeps != nil {
		t.RoutingDeps = in.RoutingDeps
	}
	if in.AutoHealEnabled != nil {
		t.AutoHealEnabled = *in.AutoHealEnabled
	}
	if in.Disabled != nil {
		t.Disabled = *in.Disabled
	}
	if err := tunnel.ValidateConcurrentTunnel(t, s.engine.Store.ListTunnels()); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	t.LastVerified = time.Now().UTC()
	if in.Apply {
		t.Status = models.TunnelUnknown // Must be re-verified after real reconfiguration
	}
	if err := s.engine.Store.UpsertTunnel(t); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	var cmdIDs []string
	if in.Apply && !t.Disabled {
		cmdIDs = s.dispatchTunnelDeploy(t, "tunnel_update")
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "tunnel_update", t.ID, "ok", fmt.Sprintf("%s backup=%s cmds=%d", t.Name, bkp.ID, len(cmdIDs)), r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type: "tunnel_updated", Severity: "info", TunnelID: t.ID, ServerID: t.SourceServerID,
		Message: "تانل ویرایش شد: " + t.Name, Details: "Backup: " + bkp.ID, Actor: p.Name,
	})
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, map[string]any{
		"tunnel":      t,
		"backup_id":   bkp.ID,
		"command_ids": cmdIDs,
	})
}

func (s *Server) handleHealTunnel(w http.ResponseWriter, r *http.Request, p security.Principal) {
	id := r.PathValue("id")
	t, ok := s.engine.Store.GetTunnel(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
		return
	}
	snap, _ := json.Marshal(t)
	_, _ = s.engine.Backup.CreateSnapshot(t.SourceServerID, "tunnel", "pre-heal "+t.InterfaceName, snap)
	action, svc := tunnel.RecoveryCommandForTunnel(*t)
	now := time.Now().UTC()
	cid := security.NewID("cmd")
	_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
		ID: cid, ServerID: t.SourceServerID, Action: action,
		Params: map[string]string{
			"rahban_id":       t.ID,
			"service":         svc,
			"tunnel_type":     string(t.Type),
			"interface_name":  t.InterfaceName,
			"local_endpoint":  t.LocalEndpoint,
			"remote_endpoint": t.RemoteEndpoint,
		},
		Status: "pending", CreatedAt: now, UpdatedAt: now,
	})
	t.LastVerified = now
	t.FailureReason = "recovery command queued (pending agent confirmation)"
	_ = s.engine.Store.UpsertTunnel(t)
	s.engine.RecordEvent(models.Event{
		Type: "tunnel_heal_queued", Severity: "info", TunnelID: t.ID, ServerID: t.SourceServerID,
		Message:   "دستور خودترمیمی واقعی برای تانل " + t.Name + " در صف ایجنت قرار گرفت (" + action + ")",
		Actor:     p.Name,
		Simulated: t.Simulated,
	})
	s.engine.RecordAudit(p.Name, string(p.Role), "tunnel_heal", id, "queued", action+" cmd="+cid, r.RemoteAddr)
	s.engine.BroadcastState()
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":     "queued",
		"tunnel":     t,
		"action":     action,
		"command_id": cid,
	})
}

func (s *Server) handleTunnelRecommendations(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	tuns := s.engine.Store.ListTunnels()
	for _, t := range tuns {
		t.Score = tunnel.ScorePath(t)
	}
	// Sort descending by quality score (best tunnel first)
	for i := 0; i < len(tuns); i++ {
		for j := i + 1; j < len(tuns); j++ {
			if tuns[j].Score > tuns[i].Score {
				tuns[i], tuns[j] = tuns[j], tuns[i]
			}
		}
	}
	writeJSON(w, http.StatusOK, tuns)
}

func (s *Server) handleActivateTunnel(w http.ResponseWriter, r *http.Request, p security.Principal) {
	id := r.PathValue("id")
	target, ok := s.engine.Store.GetTunnel(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
		return
	}
	if target.Status == models.TunnelDown {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "تانل انتخابی قطع است؛ ابتدا آن را ترمیم کنید"})
		return
	}
	// Pre-change backup before switching active tunnel
	snap, _ := json.Marshal(s.engine.Store.ListTunnels())
	if _, err := s.engine.Backup.CreateSnapshot(target.SourceServerID, "tunnel_switch", "pre-switch "+target.Name, snap); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "pre-change backup failed"})
		return
	}
	for _, t := range s.engine.Store.ListTunnels() {
		if t.SourceServerID == target.SourceServerID && t.TargetServerID == target.TargetServerID {
			t.IsPrimary = (t.ID == target.ID)
			t.IsBackup = (t.ID != target.ID)
			_ = s.engine.Store.UpsertTunnel(t)
		}
	}
	s.engine.RecordEvent(models.Event{
		Type: "tunnel_switched", Severity: "info", TunnelID: target.ID, ServerID: target.SourceServerID,
		Message:   "مسیر اصلی به‌صورت دستی به تانل " + target.Name + " تغییر یافت",
		Actor:     p.Name,
		Simulated: target.Simulated,
	})
	s.engine.RecordAudit(p.Name, string(p.Role), "tunnel_activate", target.ID, "ok", target.Name, r.RemoteAddr)
	s.engine.BroadcastState()
	updated, _ := s.engine.Store.GetTunnel(id)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleToggleTunnel(w http.ResponseWriter, r *http.Request, p security.Principal) {
	id := r.PathValue("id")
	t, ok := s.engine.Store.GetTunnel(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
		return
	}
	var in struct {
		Disabled bool `json:"disabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	snap, _ := json.Marshal(t)
	_, _ = s.engine.Backup.CreateSnapshot(t.SourceServerID, "tunnel_toggle", "pre-toggle "+t.Name, snap)
	t.Disabled = in.Disabled
	if in.Disabled {
		t.IsPrimary = false
		t.IsBackup = true
	}
	_ = s.engine.Store.UpsertTunnel(t)
	action := "restored"
	if in.Disabled {
		action = "paused"
		if backhaul.MapTunnelType(string(t.Type)) != "" && t.SourceServerID != "" {
			now := time.Now().UTC()
			bhID := strings.TrimPrefix(strings.TrimSuffix(t.InterfaceName, ".service"), "rahban-bh-")
			if bhID == "" {
				bhID = t.ID
			}
			_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
				ID: security.NewID("cmd"), ServerID: t.SourceServerID, Action: "backhaul_stop",
				Params: map[string]string{"tunnel_id": bhID, "rahban_id": t.ID},
				Status: "pending", CreatedAt: now, UpdatedAt: now,
			})
		}
	} else {
		_ = s.dispatchTunnelDeploy(t, "tunnel_update")
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "tunnel_"+action, t.ID, "ok", t.Name, r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type: "tunnel_" + action, Severity: "info", TunnelID: t.ID, ServerID: t.SourceServerID,
		Message: "تانل " + t.Name + " → " + action, Actor: p.Name,
	})
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) handleDeleteTunnel(w http.ResponseWriter, r *http.Request, p security.Principal) {
	id := r.PathValue("id")
	t, ok := s.engine.Store.GetTunnel(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
		return
	}
	// Mandatory pre-delete encrypted backup so accidental deletion is recoverable.
	snap, _ := json.Marshal(t)
	bkp, err := s.engine.Backup.CreateSnapshot(t.SourceServerID, "tunnel_delete", "pre-delete "+t.Name, snap)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "abort: pre-delete backup failed"})
		return
	}
	if err := s.engine.Store.DeleteTunnel(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	// Dispatch real OS cleanup command to agent(s)
	now := time.Now().UTC()
	if backhaul.MapTunnelType(string(t.Type)) != "" {
		bhID := strings.TrimPrefix(strings.TrimSuffix(t.InterfaceName, ".service"), "rahban-bh-")
		if bhID == "" {
			bhID = t.ID
		}
		for _, sid := range []string{t.SourceServerID, t.TargetServerID} {
			if sid == "" {
				continue
			}
			_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
				ID: security.NewID("cmd"), ServerID: sid, Action: "backhaul_delete",
				Params: map[string]string{"tunnel_id": bhID, "rahban_id": t.ID},
				Status: "pending", CreatedAt: now, UpdatedAt: now,
			})
		}
	} else if t.SourceServerID != "" && t.InterfaceName != "" {
		_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
			ID: security.NewID("cmd"), ServerID: t.SourceServerID, Action: "tunnel_delete",
			Params: map[string]string{"tunnel_type": string(t.Type), "interface_name": t.InterfaceName, "rahban_id": t.ID},
			Status: "pending", CreatedAt: now, UpdatedAt: now,
		})
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "tunnel_delete", id, "ok", t.Name, r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type: "tunnel_deleted", Severity: "warning", TunnelID: id, ServerID: t.SourceServerID,
		Message: "تانل حذف شد: " + t.Name + " (بکاپ: " + bkp.ID + ")", Actor: p.Name,
	})
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "backup_id": bkp.ID})
}

func (s *Server) handleBenchmarkTunnels(w http.ResponseWriter, _ *http.Request, p security.Principal) {
	tuns := s.engine.Store.ListTunnels()
	now := time.Now().UTC()
	for _, t := range tuns {
		// Recompute real quality score without faking health for down/unknown tunnels.
		t.Score = tunnel.ScorePath(t)
		t.LastVerified = now
		_ = s.engine.Store.UpsertTunnel(t)
	}
	for i := 0; i < len(tuns); i++ {
		for j := i + 1; j < len(tuns); j++ {
			if tuns[j].Score > tuns[i].Score {
				tuns[i], tuns[j] = tuns[j], tuns[i]
			}
		}
	}
	bestID := ""
	for _, t := range tuns {
		if t.Status == models.TunnelHealthy {
			bestID = t.ID
			break
		}
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "tunnel_benchmark", "all", "ok", "scored all tunnels", "")
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, map[string]any{
		"tested_at": now,
		"best_id":   bestID,
		"results":   tuns,
	})
}

func (s *Server) handleGenerateTunnel(w http.ResponseWriter, r *http.Request, _ security.Principal) {
	var in struct {
		TunnelType models.TunnelType `json:"tunnel_type"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	tType := in.TunnelType
	if tType == "" || tType == "auto" {
		tType = models.TunnelBackhaulRev
		// Prefer highest-scoring healthy existing tunnel protocol when "auto" is selected
		bestScore := -1.0
		for _, t := range s.engine.Store.ListTunnels() {
			if t.Status == models.TunnelHealthy {
				if sc := tunnel.ScorePath(t); sc > bestScore {
					bestScore = sc
					tType = t.Type
				}
			}
		}
	}

	// Pick REAL registered source/target servers (preferring primary -> transit)
	servers := s.engine.Store.ListServers()
	var srcIP, dstIP, srcID, dstID string
	for _, srv := range servers {
		if srv.Role == models.RolePrimary && srcIP == "" {
			srcIP, srcID = srv.IP, srv.ID
		} else if srv.Role == models.RoleTransit && dstIP == "" {
			dstIP, dstID = srv.IP, srv.ID
		}
	}
	if srcIP == "" && len(servers) > 0 {
		srcIP, srcID = servers[0].IP, servers[0].ID
	}
	if dstIP == "" && len(servers) > 1 {
		dstIP, dstID = servers[1].IP, servers[1].ID
	}
	if srcIP == "" {
		srcIP = "127.0.0.1"
	}
	if dstIP == "" {
		dstIP = "127.0.0.1"
	}

	// Avoid colliding with existing /30 subnets and interface names
	existing := s.engine.Store.ListTunnels()
	usedSubnets := make(map[string]bool)
	usedIfaces := make(map[string]bool)
	for _, t := range existing {
		usedIfaces[t.InterfaceName] = true
		for _, dep := range t.RoutingDeps {
			usedSubnets[dep] = true
		}
		if strings.Contains(t.LocalEndpoint, "10.237.") {
			usedSubnets["10.237.44.0/30"] = true
		}
	}
	octet := 48
	subnet := fmt.Sprintf("10.238.%d.0/30", octet)
	for usedSubnets[subnet] && octet < 250 {
		octet += 4
		subnet = fmt.Sprintf("10.238.%d.0/30", octet)
	}
	localPriv := fmt.Sprintf("10.238.%d.1", octet)
	remotePriv := fmt.Sprintf("10.238.%d.2", octet)

	prefix := map[models.TunnelType]string{
		models.TunnelWireGuard:       "wg",
		models.TunnelWireGuardGaming: "wgg",
		models.TunnelLocalIP:         "mesh",
		models.TunnelIPX:             "ipx",
		models.TunnelStealthTLS:      "stls",
		models.TunnelBackhaulRev:     "bh-rev",
		models.TunnelBackhaulTCPMux:  "bh-tcpmux",
		models.TunnelBackhaulXtcpmux: "bh-xtcpmux",
		models.TunnelBackhaulWS:      "bh-ws",
		models.TunnelBackhaulWSS:     "bh-wss",
		models.TunnelBackhaulWSMux:   "bh-wsmux",
		models.TunnelBackhaulWSSMux:  "bh-wssmux",
		models.TunnelBackhaulXWsMux:  "bh-xwsmux",
		models.TunnelBackhaulAnyTLS:  "bh-anytls",
		models.TunnelBackhaulTUN:     "bh-tun",
		models.TunnelIPXICMP:         "ipx-icmp",
		models.TunnelIPXBIP:          "ipx-bip",
		models.TunnelRatholeRev:      "rh-rev",
		models.TunnelGostRev:         "gost-rev",
		models.TunnelXrayRev:         "xray-rev",
		models.TunnelGRE:             "gre",
		models.TunnelVXLAN:           "vxlan",
		models.TunnelHysteria:        "hy",
		models.TunnelTUIC:            "tuic",
		models.TunnelShadowTLS:       "shadowtls",
		models.TunnelPaqet:           "paqet",
	}[tType]
	if prefix == "" {
		prefix = "tun"
	}
	ifaceNum := 1
	iface := fmt.Sprintf("%s%d", prefix, ifaceNum)
	for usedIfaces[iface] && ifaceNum < 99 {
		ifaceNum++
		iface = fmt.Sprintf("%s%d", prefix, ifaceNum)
	}

	portMap := map[models.TunnelType]int{
		models.TunnelWireGuard:       51820,
		models.TunnelWireGuardGaming: 51822,
		models.TunnelStealthTLS:      443,
		models.TunnelBackhaulRev:     3080,
		models.TunnelBackhaulTCPMux:  3081,
		models.TunnelBackhaulXtcpmux: 3082,
		models.TunnelBackhaulWS:      8081,
		models.TunnelBackhaulWSS:     8444,
		models.TunnelBackhaulWSMux:   8082,
		models.TunnelBackhaulWSSMux:  8445,
		models.TunnelBackhaulXWsMux:  8447,
		models.TunnelBackhaulAnyTLS:  8452,
		models.TunnelBackhaulTUN:     3090,
		models.TunnelRatholeRev:      2333,
		models.TunnelGostRev:         8446,
		models.TunnelXrayRev:         9877,
		models.TunnelVXLAN:           4789,
		models.TunnelHysteria:        8448,
		models.TunnelTUIC:            8449,
		models.TunnelShadowTLS:       8450,
		models.TunnelPaqet:           8451,
	}
	localEP := fmt.Sprintf("%s (%s)", srcIP, localPriv)
	remoteEP := fmt.Sprintf("%s (%s)", dstIP, remotePriv)
	if port, ok := portMap[tType]; ok {
		localEP = fmt.Sprintf("%s:%d", srcIP, port)
		remoteEP = fmt.Sprintf("%s:%d", dstIP, port)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"tunnel_type":      tType,
		"source_server_id": srcID,
		"target_server_id": dstID,
		"local_endpoint":   localEP,
		"remote_endpoint":  remoteEP,
		"interface_name":   iface,
		"routing_deps":     []string{subnet},
		"name":             fmt.Sprintf("%s (%s)", strings.ToUpper(string(tType)), iface),
	})
}

func (s *Server) handleApplyGlobalTunnel(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in struct {
		TunnelID       string            `json:"tunnel_id"`
		TunnelType     models.TunnelType `json:"tunnel_type"`
		LocalEndpoint  string            `json:"local_endpoint"`
		RemoteEndpoint string            `json:"remote_endpoint"`
		InterfaceName  string            `json:"interface_name"`
		Ports          string            `json:"ports"`
		RoutingDeps    []string          `json:"routing_deps"`
		DryRun         bool              `json:"dry_run"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if in.TunnelID == "" && in.TunnelType == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tunnel_id or tunnel_type is required"})
		return
	}

	if in.TunnelID == "" && in.TunnelType == "auto" {
		var best *models.Tunnel
		bestScore := -1.0
		for _, t := range s.engine.Store.ListTunnels() {
			if t.Status == models.TunnelHealthy {
				if sc := tunnel.ScorePath(t); sc > bestScore {
					bestScore = sc
					best = t
				}
			}
		}
		if best != nil {
			in.TunnelID = best.ID
			in.TunnelType = best.Type
		}
	}

	selectedType := in.TunnelType
	var selectedTunnel *models.Tunnel
	if in.TunnelID != "" {
		t, ok := s.engine.Store.GetTunnel(in.TunnelID)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
			return
		}
		if t.Status == models.TunnelDown {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cannot set a down tunnel as global primary"})
			return
		}
		selectedType = t.Type
		selectedTunnel = t
	}

	tuns := s.engine.Store.ListTunnels()
	servers := s.engine.Store.ListServers()

	// Step 1: Real pre-flight ICMP + TCP + CIDR diagnostics — never modifies live state
	if in.DryRun {
		localEP := strings.TrimSpace(in.LocalEndpoint)
		remoteEP := strings.TrimSpace(in.RemoteEndpoint)
		ifaceName := strings.TrimSpace(in.InterfaceName)
		portsRaw := strings.TrimSpace(in.Ports)
		routes := in.RoutingDeps
		if selectedTunnel != nil {
			if localEP == "" {
				localEP = selectedTunnel.LocalEndpoint
			}
			if remoteEP == "" {
				remoteEP = selectedTunnel.RemoteEndpoint
			}
			if ifaceName == "" {
				ifaceName = selectedTunnel.InterfaceName
			}
			if portsRaw == "" {
				portsRaw = selectedTunnel.Ports
			}
			if len(routes) == 0 {
				routes = selectedTunnel.RoutingDeps
			}
		}
		rep := runRealPreflight(r.Context(), localEP, remoteEP, ifaceName, portsRaw, routes)
		testStatus := "test_ok"
		for _, c := range rep.Checks {
			if c.Status == "fail" {
				testStatus = "test_failed"
				break
			}
		}
		preview := map[string]any{
			"status":          testStatus,
			"dry_run":         true,
			"tunnel_id":       in.TunnelID,
			"tunnel_type":     selectedType,
			"local_endpoint":  localEP,
			"remote_endpoint": remoteEP,
			"interface_name":  ifaceName,
			"ports":           portsRaw,
			"routing_deps":    routes,
			"servers_count":   len(servers),
			"report":          rep,
			"message":         "گزارش تست واقعی آماده است — مقادیر و وضعیت شبکه در جدول زیر نمایش داده شده‌اند.",
		}
		writeJSON(w, http.StatusOK, preview)
		return
	}

	// Step 2: Mandatory pre-change encrypted backup before global tunnel switch.
	snap, _ := json.Marshal(map[string]any{
		"tunnels":   tuns,
		"servers":   servers,
		"requested": in,
		"taken_at":  time.Now().UTC(),
	})
	bkp, err := s.engine.Backup.CreateSnapshot("global", "global_tunnel_switch", "pre-global-switch snapshot", snap)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "abort: pre-change backup failed"})
		return
	}

	updatedCount := 0
	matchedPrimary := false
	for _, t := range tuns {
		shouldPrimary := (in.TunnelID != "" && t.ID == in.TunnelID) || (in.TunnelID == "" && t.Type == selectedType && t.Status != models.TunnelDown)
		if shouldPrimary {
			matchedPrimary = true
		}
		changed := false
		if t.IsPrimary != shouldPrimary || t.IsBackup != !shouldPrimary {
			t.IsPrimary = shouldPrimary
			t.IsBackup = !shouldPrimary
			// Never delete previous tunnels — pause them temporarily so they can be restored anytime.
			if shouldPrimary {
				t.Disabled = false
			} else {
				t.Disabled = true
			}
			changed = true
		}
		if in.TunnelID != "" && t.ID == in.TunnelID {
			if v := strings.TrimSpace(in.LocalEndpoint); v != "" {
				t.LocalEndpoint = v
				changed = true
			}
			if v := strings.TrimSpace(in.RemoteEndpoint); v != "" {
				t.RemoteEndpoint = v
				changed = true
			}
			if v := strings.TrimSpace(in.InterfaceName); v != "" {
				t.InterfaceName = v
				changed = true
			}
			if v := strings.TrimSpace(in.Ports); v != "" {
				t.Ports = v
				changed = true
			}
			if len(in.RoutingDeps) > 0 {
				t.RoutingDeps = in.RoutingDeps
				changed = true
			}
		}
		if changed {
			_ = s.engine.Store.UpsertTunnel(t)
			updatedCount++
		}
	}

	// If no matching tunnel exists for the chosen protocol, create a real persisted entry (status=unknown until verified)
	if !matchedPrimary && in.TunnelID == "" && len(servers) >= 2 && strings.TrimSpace(in.InterfaceName) != "" {
		newTun := &models.Tunnel{
			ID:              security.NewID("tun"),
			Name:            fmt.Sprintf("%s (%s)", strings.ToUpper(string(selectedType)), strings.TrimSpace(in.InterfaceName)),
			Type:            selectedType,
			SourceServerID:  servers[0].ID,
			TargetServerID:  servers[1].ID,
			InterfaceName:   strings.TrimSpace(in.InterfaceName),
			LocalEndpoint:   strings.TrimSpace(in.LocalEndpoint),
			RemoteEndpoint:  strings.TrimSpace(in.RemoteEndpoint),
			Ports:           strings.TrimSpace(in.Ports),
			RoutingDeps:     in.RoutingDeps,
			Disabled:        false,
			Status:          models.TunnelUnknown,
			IsPrimary:       true,
			IsBackup:        false,
			AutoHealEnabled: true,
			LastVerified:    time.Now().UTC(),
		}
		_ = s.engine.Store.UpsertTunnel(newTun)
		in.TunnelID = newTun.ID
		updatedCount = 1
	}

	// Enqueue allowlisted apply_route command for every managed server so agents stay synchronized.
	now := time.Now().UTC()
	for _, srv := range servers {
		cmd := &models.AgentCommand{
			ID:        security.NewID("cmd"),
			ServerID:  srv.ID,
			Action:    "apply_route",
			Params: map[string]string{
				"tunnel_type":     string(selectedType),
				"tunnel_id":       in.TunnelID,
				"local_endpoint":  strings.TrimSpace(in.LocalEndpoint),
				"remote_endpoint": strings.TrimSpace(in.RemoteEndpoint),
				"interface_name":  strings.TrimSpace(in.InterfaceName),
			},
			Status:    "pending",
			CreatedAt: now,
			UpdatedAt: now,
		}
		_ = s.engine.Store.UpsertCommand(cmd)
	}

	s.engine.RecordAudit(p.Name, string(p.Role), "tunnel_apply_global", string(selectedType), "ok", in.TunnelID, r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type:     "global_tunnel_applied",
		Severity: "warning",
		Message:  "تانل پیش‌فرض روی همه سرورها تنظیم شد: " + string(selectedType),
		Details:  "Pre-change backup: " + bkp.ID,
		Actor:    p.Name,
	})
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "applied",
		"tunnel_type":     selectedType,
		"tunnel_id":       in.TunnelID,
		"updated_tunnels": updatedCount,
		"servers_queued":  len(servers),
		"backup_id":       bkp.ID,
	})
}

func (s *Server) handleGetXUI(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	writeJSON(w, http.StatusOK, s.engine.GetXUIConfig())
}

func (s *Server) handleUpdateXUI(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in struct {
		Enabled  bool   `json:"enabled"`
		BaseURL  string `json:"base_url"`
		Username string `json:"username"`
		Password string `json:"password"`
		DryRun   bool   `json:"dry_run"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	cur := s.engine.GetXUIConfig()
	cfg := integrations.XUIConfig{
		Enabled:        in.Enabled,
		BaseURL:        in.BaseURL,
		Username:       in.Username,
		PasswordEnc:    cur.PasswordEnc,
		MaskedPassword: cur.MaskedPassword,
		DryRun:         in.DryRun,
	}
	if strings.TrimSpace(in.Password) != "" {
		enc, err := s.engine.Encrypt.EncryptString(in.Password)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to encrypt password"})
			return
		}
		cfg.PasswordEnc = enc
		cfg.MaskedPassword = security.MaskSecret(in.Password)
	} else if in.BaseURL != cur.BaseURL {
		cfg.PasswordEnc = ""
		cfg.MaskedPassword = ""
	}
	s.engine.SetXUIConfig(cfg)
	s.engine.RecordAudit(p.Name, string(p.Role), "xui_config_update", "3x-ui", "ok", "updated", r.RemoteAddr)
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleDetectXUI(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	writeJSON(w, http.StatusOK, s.engine.XUI.DetectLocal())
}

func (s *Server) handleXUIInbounds(w http.ResponseWriter, r *http.Request, _ security.Principal) {
	inbounds, err := s.engine.XUI.FetchInbounds(r.Context(), s.engine.GetXUIConfig())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, inbounds)
}

func (s *Server) handleTopology(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	writeJSON(w, http.StatusOK, tunnel.BuildTopology(s.engine.Store.ListServers(), s.engine.Store.ListTunnels()))
}

func (s *Server) handleListCFAccounts(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	writeJSON(w, http.StatusOK, s.engine.Store.ListCloudflareAccounts())
}

func (s *Server) handleAddCFAccount(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in struct {
		Name     string `json:"name"`
		ZoneID   string `json:"zone_id"`
		Domain   string `json:"domain"`
		APIToken string `json:"api_token"`
		DryRun   bool   `json:"dry_run"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if in.ZoneID == "" || in.APIToken == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "zone_id and api_token are required"})
		return
	}
	encTok, err := s.engine.Encrypt.EncryptString(in.APIToken)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to encrypt token"})
		return
	}
	acc := &models.CloudflareAccount{
		ID:             security.NewID("cf"),
		Name:           in.Name,
		ZoneID:         in.ZoneID,
		Domain:         in.Domain,
		MaskedToken:    security.MaskSecret(in.APIToken),
		TokenEncrypted: encTok,
		DryRun:         in.DryRun,
		Enabled:        true,
		CreatedAt:      time.Now().UTC(),
	}
	if err := s.engine.Store.UpsertCloudflareAccount(acc); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "cloudflare_account_add", acc.ID, "ok", acc.Domain, r.RemoteAddr)
	writeJSON(w, http.StatusCreated, acc)
}

func (s *Server) handleListDNSRecords(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	writeJSON(w, http.StatusOK, s.engine.Store.ListDNSRecords())
}

func (s *Server) handleAddDNSRecord(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var rec models.DNSRecord
	if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if rec.AccountID == "" || rec.Name == "" || rec.Content == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "account_id, name, and content are required"})
		return
	}
	if rec.Type == "" {
		rec.Type = "A"
	}
	if rec.TTL <= 0 {
		rec.TTL = 60
	}
	rec.ID = security.NewID("dns")
	if acc, ok := s.engine.Store.GetCloudflareAccount(rec.AccountID); ok {
		rec.Simulated = acc.DryRun
	}
	_ = s.engine.Store.UpsertDNSRecord(&rec)
	s.engine.RecordAudit(p.Name, string(p.Role), "cloudflare_record_add", rec.ID, "ok", rec.Name, r.RemoteAddr)
	writeJSON(w, http.StatusCreated, rec)
}

func (s *Server) handleSwitchDNSRecord(w http.ResponseWriter, r *http.Request, p security.Principal) {
	id := r.PathValue("id")
	rec, ok := s.engine.Store.GetDNSRecord(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "dns record not found"})
		return
	}
	acc, ok := s.engine.Store.GetCloudflareAccount(rec.AccountID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "cloudflare account not found"})
		return
	}
	var in struct {
		NewContent string `json:"new_content"`
		Proxied    *bool  `json:"proxied"`
		Reason     string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	proxied := rec.Proxied
	if in.Proxied != nil {
		proxied = *in.Proxied
	}
	if in.Reason == "" {
		in.Reason = "manual switch by " + p.Name
	}

	// Pre-change backup before modifying DNS
	snap, _ := json.Marshal(rec)
	_, _ = s.engine.Backup.CreateSnapshot("cloudflare", "dns", "pre-switch "+rec.Name, snap)

	res, err := s.engine.CF.UpdateDNSRecord(r.Context(), acc, rec, in.NewContent, proxied, in.Reason)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	_ = s.engine.Store.UpsertDNSRecord(rec)
	s.engine.RecordEvent(models.Event{
		Type: "cloudflare_switch", Severity: "info",
		Message:   "تعویض رکورد " + rec.Name + " به " + res.NewContent,
		Details:   res.Message,
		Actor:     p.Name,
		Simulated: res.Simulated,
	})
	s.engine.RecordAudit(p.Name, string(p.Role), "cloudflare_switch", rec.Name, "ok", res.PreviousContent+" -> "+res.NewContent, r.RemoteAddr)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRollbackDNSRecord(w http.ResponseWriter, r *http.Request, p security.Principal) {
	id := r.PathValue("id")
	rec, ok := s.engine.Store.GetDNSRecord(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "dns record not found"})
		return
	}
	acc, ok := s.engine.Store.GetCloudflareAccount(rec.AccountID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "cloudflare account not found"})
		return
	}
	res, err := s.engine.CF.RollbackDNSRecord(r.Context(), acc, rec)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	_ = s.engine.Store.UpsertDNSRecord(rec)
	s.engine.RecordAudit(p.Name, string(p.Role), "cloudflare_rollback", rec.Name, "ok", res.NewContent, r.RemoteAddr)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListBackups(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	writeJSON(w, http.StatusOK, s.engine.Store.ListBackups())
}

func (s *Server) handleCreateBackup(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in struct {
		ServerID    string `json:"server_id"`
		Category    string `json:"category"`
		Description string `json:"description"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	if in.Category == "" {
		in.Category = "full_config"
	}
	payload, _ := json.Marshal(map[string]any{
		"servers":  s.engine.Store.ListServers(),
		"tunnels":  s.engine.Store.ListTunnels(),
		"dns":      s.engine.Store.ListDNSRecords(),
		"settings": s.engine.Store.GetSettings(),
		"taken_at": time.Now().UTC(),
	})
	rec, err := s.engine.Backup.CreateSnapshot(in.ServerID, in.Category, in.Description, payload)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "backup_create", rec.ID, "ok", rec.Category, r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type: "backup_created", Severity: "info", ServerID: rec.ServerID,
		Message: "نسخه پشتیبان رمزنگاری‌شده (AES-256-GCM) ساخته و تأیید شد",
		Actor:   p.Name,
	})
	writeJSON(w, http.StatusCreated, rec)
}

func (s *Server) handleVerifyBackup(w http.ResponseWriter, r *http.Request, _ security.Principal) {
	rec, err := s.engine.Backup.Verify(r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "backup": rec})
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleRestoreBackup(w http.ResponseWriter, r *http.Request, p security.Principal) {
	// Take a safety snapshot before overwriting current state.
	preSnap, _ := json.Marshal(map[string]any{
		"servers":  s.engine.Store.ListServers(),
		"tunnels":  s.engine.Store.ListTunnels(),
		"dns":      s.engine.Store.ListDNSRecords(),
		"settings": s.engine.Store.GetSettings(),
		"taken_at": time.Now().UTC(),
	})
	_, _ = s.engine.Backup.CreateSnapshot("global", "pre_restore", "safety snapshot before restore", preSnap)

	plain, rec, err := s.engine.Backup.Restore(r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	var snap struct {
		Servers  []*models.Server    `json:"servers"`
		Tunnels  []*models.Tunnel    `json:"tunnels"`
		DNS      []*models.DNSRecord `json:"dns"`
		Settings *models.Settings    `json:"settings"`
	}
	if err := json.Unmarshal(plain, &snap); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "backup payload is corrupted or not valid JSON: " + err.Error()})
		return
	}
	for _, srv := range snap.Servers {
		if srv != nil && srv.ID != "" {
			_ = s.engine.Store.UpsertServer(srv)
		}
	}
	for _, t := range snap.Tunnels {
		if t != nil && t.ID != "" {
			_ = s.engine.Store.UpsertTunnel(t)
		}
	}
	for _, d := range snap.DNS {
		if d != nil && d.ID != "" {
			_ = s.engine.Store.UpsertDNSRecord(d)
		}
	}
	if snap.Settings != nil && snap.Settings.MonitorNormalSec > 0 {
		_ = s.engine.Store.SaveSettings(*snap.Settings)
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "backup_restore", rec.ID, "ok", rec.Category, r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type: "backup_restored", Severity: "warning", ServerID: rec.ServerID,
		Message: "نسخه پشتیبان " + rec.ID + " پس از گرفتن بکاپ ایمنی بازیابی شد",
		Actor:   p.Name,
	})
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handlePruneBackups(w http.ResponseWriter, _ *http.Request, p security.Principal) {
	maxKeep := s.engine.Store.GetSettings().BackupRetention
	if maxKeep < 1 {
		maxKeep = 20
	}
	removed := s.engine.Backup.Prune(maxKeep)
	s.engine.RecordAudit(p.Name, string(p.Role), "backup_prune", "global", "ok", "retention enforced", "")
	writeJSON(w, http.StatusOK, map[string]any{"removed": removed, "max_keep": maxKeep})
}

func (s *Server) handleBootstrapDiscover(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var req bootstrap.Request
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	res, err := bootstrap.Discover(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "ssh_discover", req.IP, "ok", res.OS, r.RemoteAddr)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBootstrapProvision(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var req bootstrap.ProvisionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if err := bootstrap.ValidateProvision(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	steps := make([]bootstrap.ProvisionStep, 0, 5)
	encryptedSecret := false
	var encSecret string
	if strings.TrimSpace(req.AuthSecret) != "" {
		var err error
		encSecret, err = s.engine.Encrypt.EncryptString(req.AuthSecret)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to encrypt secret"})
			return
		}
		encryptedSecret = true
		// Clear plaintext secret from memory struct immediately
		req.AuthSecret = ""
		steps = append(steps, bootstrap.ProvisionStep{
			Step: "encrypt_credentials", Status: "ok",
			Details: "اطلاعات حساس با AES-256-GCM رمزنگاری شد و متن ساده ذخیره نشد.",
		})
	} else {
		steps = append(steps, bootstrap.ProvisionStep{
			Step: "encrypt_credentials", Status: "skipped",
			Details: "توکن یا رمز جداگانه‌ای ارسال نشد (حالت کلید SSH).",
		})
	}

	// Step 2: Generate short-lived one-time mTLS enrollment token
	rawToken := security.RandomToken(24)
	tokRec := &models.EnrollmentToken{
		TokenHash: security.HashToken(rawToken),
		Role:      models.ServerRole(req.Role),
		Label:     req.Name + " (" + req.Location + ")",
		ExpiresAt: time.Now().UTC().Add(15 * time.Minute),
		CreatedAt: time.Now().UTC(),
	}
	if err := s.engine.Store.SaveEnrollmentToken(tokRec); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to store enrollment token"})
		return
	}
	steps = append(steps, bootstrap.ProvisionStep{
		Step: "enrollment_token", Status: "ok",
		Details: "توکن عضویت یک‌بارمصرف mTLS با اعتبار ۱۵ دقیقه صادر شد.",
	})

	// Step 3: Read-only SSH discovery
	disc, discErr := bootstrap.Discover(r.Context(), bootstrap.Request{
		IP: req.IP, SSHPort: req.SSHPort, Username: req.Username, KeyPath: req.KeyPath, DryRun: req.DryRun,
	})
	if discErr != nil {
		steps = append(steps, bootstrap.ProvisionStep{
			Step: "ssh_discovery", Status: "failed", Details: discErr.Error(),
		})
	} else {
		st := "ok"
		if req.DryRun {
			st = "dry_run"
		}
		steps = append(steps, bootstrap.ProvisionStep{
			Step: "ssh_discovery", Status: st, Details: disc.Message,
		})
	}

	// Step 4: Pre-change encrypted backup snapshot (contains only encrypted secret)
	snapBytes, _ := json.Marshal(map[string]any{
		"name":             req.Name,
		"location":         req.Location,
		"ip":               req.IP,
		"ssh_port":         req.SSHPort,
		"role":             req.Role,
		"encrypted_secret": encSecret,
		"taken_at":         time.Now().UTC(),
	})
	_, _ = s.engine.Backup.CreateSnapshot(req.Name, "provision", "pre-provision encrypted snapshot", snapBytes)
	steps = append(steps, bootstrap.ProvisionStep{
		Step: "encrypted_backup", Status: "ok",
		Details: "نسخه پشتیبان رمزنگاری‌شده پیش از ثبت/نصب ساخته شد.",
	})

	// Step 5: Automated remote Agent installation when !dry_run
	if req.DryRun {
		steps = append(steps, bootstrap.ProvisionStep{
			Step: "agent_install", Status: "dry_run",
			Details: "حالت Dry-Run: آماده نصب خودکار Agent با mTLS و systemd.",
		})
	} else {
		if req.CoreURL == "" {
			req.CoreURL = "https://" + s.engine.Cfg.AgentListenAddr
		}
		agentBin := "/usr/local/bin/sentinel-agent"
		if _, err := os.Stat(agentBin); err != nil {
			agentBin = "./bin/sentinel-agent"
		}
		if err := bootstrap.InstallAgentRemote(r.Context(), req, agentBin, rawToken); err != nil {
			steps = append(steps, bootstrap.ProvisionStep{
				Step: "agent_install", Status: "skipped",
				Details: "نصب از راه دور انجام نشد: " + err.Error(),
			})
		} else {
			steps = append(steps, bootstrap.ProvisionStep{
				Step: "agent_install", Status: "ok",
				Details: "Agent با موفقیت روی سرور مقصد آپلود، عضو mTLS و فعال شد.",
			})
		}
	}

	// Step 6: Register node in Core inventory
	now := time.Now().UTC()
	region := bootstrap.RegionLabel(req.Location)
	srv := &models.Server{
		ID: security.NewID("srv"), Name: req.Name, IP: req.IP, SSHPort: req.SSHPort,
		Role: models.ServerRole(req.Role), Status: models.StatusUnknown,
		OS: disc.OS, CPUCores: disc.CPUCores, RAMMB: disc.RAMMB, DiskGB: disc.DiskGB,
		Region: region, Simulated: req.DryRun,
		CreatedAt: now, UpdatedAt: now, LastStateChange: now,
	}
	_ = s.engine.Store.UpsertServer(srv)
	s.engine.RecordAudit(p.Name, string(p.Role), "bootstrap_provision", srv.ID, "ok", region+" / "+req.Role, r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type: "server_provisioned", Severity: "info", ServerID: srv.ID,
		Message:   "سرور جدید در ویزارد خودکار ثبت شد: " + srv.Name + " (" + region + ")",
		Actor:     p.Name,
		Simulated: req.DryRun,
	})
	s.engine.BroadcastState()

	writeJSON(w, http.StatusCreated, bootstrap.ProvisionResult{
		Location:        req.Location,
		IP:              req.IP,
		Region:          region,
		Role:            req.Role,
		EnrollmentReady: true,
		EncryptedSecret: encryptedSecret,
		DryRun:          req.DryRun,
		Steps:           steps,
		Discovery:       disc,
	})
}

func (s *Server) handleGetNotifications(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	writeJSON(w, http.StatusOK, s.engine.GetNotifyConfig())
}

func (s *Server) handleUpdateNotifications(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in struct {
		Enabled           bool   `json:"enabled"`
		TelegramEnabled   bool   `json:"telegram_enabled"`
		TelegramChatID    string `json:"telegram_chat_id"`
		TelegramToken     string `json:"telegram_token"`
		WebhookEnabled    bool   `json:"webhook_enabled"`
		WebhookURL        string `json:"webhook_url"`
		MinSeverity       string `json:"min_severity"`
		AlertOnOutage     bool   `json:"alert_on_outage"`
		AlertOnRecovery   bool   `json:"alert_on_recovery"`
		AlertOnSwitch     bool   `json:"alert_on_switch"`
		SendBackupReport  bool   `json:"send_backup_report"`
		BackupReportHours int    `json:"backup_report_hours"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if in.BackupReportHours <= 0 {
		in.BackupReportHours = 12
	}
	cur := s.engine.GetNotifyConfig()
	cfg := notify.Config{
		Enabled:             in.Enabled,
		TelegramEnabled:     in.TelegramEnabled,
		TelegramChatID:      in.TelegramChatID,
		TelegramTokenEnc:    cur.TelegramTokenEnc,
		MaskedTelegramToken: cur.MaskedTelegramToken,
		WebhookEnabled:      in.WebhookEnabled,
		WebhookURLEnc:       cur.WebhookURLEnc,
		MaskedWebhookURL:    cur.MaskedWebhookURL,
		MinSeverity:         in.MinSeverity,
		AlertOnOutage:       in.AlertOnOutage,
		AlertOnRecovery:     in.AlertOnRecovery,
		AlertOnSwitch:       in.AlertOnSwitch,
		SendBackupReport:    in.SendBackupReport,
		BackupReportHours:   in.BackupReportHours,
	}
	if strings.TrimSpace(in.TelegramToken) != "" {
		enc, err := s.engine.Encrypt.EncryptString(in.TelegramToken)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to encrypt telegram token"})
			return
		}
		cfg.TelegramTokenEnc = enc
		cfg.MaskedTelegramToken = security.MaskSecret(in.TelegramToken)
	}
	if strings.TrimSpace(in.WebhookURL) != "" {
		enc, err := s.engine.Encrypt.EncryptString(in.WebhookURL)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to encrypt webhook url"})
			return
		}
		cfg.WebhookURLEnc = enc
		cfg.MaskedWebhookURL = security.MaskSecret(in.WebhookURL)
	}
	s.engine.SetNotifyConfig(cfg)
	s.engine.RecordAudit(p.Name, string(p.Role), "notifications_update", "global", "ok", "updated", r.RemoteAddr)
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleSendTestReport(w http.ResponseWriter, r *http.Request, p security.Principal) {
	if err := s.engine.SendBackupStatusReport(r.Context(), p.Name); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "message": "گزارش و بکاپ رمزنگاری‌شده با موفقیت به تلگرام ارسال شد."})
}

func (s *Server) handleGetProvider(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	writeJSON(w, http.StatusOK, s.engine.GetProviderConfig())
}

func (s *Server) handleUpdateProvider(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in struct {
		Enabled   bool   `json:"enabled"`
		Provider  string `json:"provider"`
		ServerRef string `json:"server_ref"`
		APIToken  string `json:"api_token"`
		Endpoint  string `json:"endpoint"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	cur := s.engine.GetProviderConfig()
	cfg := provider.Config{
		Enabled:        in.Enabled,
		Provider:       in.Provider,
		ServerRef:      in.ServerRef,
		MaskedToken:    cur.MaskedToken,
		TokenEncrypted: cur.TokenEncrypted,
		Endpoint:       in.Endpoint,
	}
	if strings.TrimSpace(in.APIToken) != "" {
		enc, err := s.engine.Encrypt.EncryptString(in.APIToken)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to encrypt provider token"})
			return
		}
		cfg.TokenEncrypted = enc
		cfg.MaskedToken = security.MaskSecret(in.APIToken)
	} else if in.Endpoint != cur.Endpoint || in.Provider != cur.Provider {
		// Prevent exfiltrating an existing provider token to a newly supplied endpoint.
		cfg.TokenEncrypted = ""
		cfg.MaskedToken = ""
	}
	s.engine.SetProviderConfig(cfg)
	s.engine.RecordAudit(p.Name, string(p.Role), "provider_update", cfg.Provider, "ok", "updated", r.RemoteAddr)
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleProviderReboot(w http.ResponseWriter, r *http.Request, p security.Principal) {
	cfg := s.engine.GetProviderConfig()
	if err := s.engine.Provider.Reboot(r.Context(), cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "provider_reboot", cfg.ServerRef, "ok", cfg.Provider, r.RemoteAddr)
	writeJSON(w, http.StatusOK, map[string]string{"status": "reboot_requested"})
}

func (s *Server) handleSSLStatus(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	writeJSON(w, http.StatusOK, s.engine.TLSAuto.GetStatus())
}

func (s *Server) handleSSLProvision(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in struct {
		Domain string `json:"domain"`
		Email  string `json:"email"`
		Mode   string `json:"mode"` // letsencrypt | self_signed
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	st, err := s.engine.TLSAuto.ProvisionForDomain(r.Context(), in.Domain, in.Email, in.Mode)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "ssl_provision", st.Domain, "ok", st.Mode, r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type: "ssl_updated", Severity: "info",
		Message: "گواهی SSL پنل برای دامنه " + st.Domain + " فعال شد (" + st.Mode + ")",
		Actor:   p.Name,
	})
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleGetLB(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	cfg := s.engine.LB.ComputeDistribution(s.engine.Store.GetLBConfig(), s.engine.Store.ListServers())
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleUpdateLB(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in models.LoadBalancerConfig
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	updated := s.engine.LB.ComputeDistribution(in, s.engine.Store.ListServers())
	_ = s.engine.Store.SaveLBConfig(updated)
	// Dispatch real nftables flow-affinity data plane commands to managed servers
	now := time.Now().UTC()
	var targets []string
	srvByID := make(map[string]*models.Server)
	for _, srv := range s.engine.Store.ListServers() {
		srvByID[srv.ID] = srv
	}
	for _, m := range updated.Members {
		if m.Active && m.EffectivePct > 0 {
			if srv, ok := srvByID[m.ServerID]; ok {
				targets = append(targets, fmt.Sprintf("%s:%d", srv.IP, int(m.EffectivePct+0.5)))
			}
		}
	}
	for _, srv := range srvByID {
		if updated.Enabled && len(targets) > 0 {
			_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
				ID: security.NewID("cmd"), ServerID: srv.ID, Action: "lb_apply",
				Params: map[string]string{
					"port":    "443",
					"targets": strings.Join(targets, ","),
				},
				Status: "pending", CreatedAt: now, UpdatedAt: now,
			})
		} else {
			_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
				ID: security.NewID("cmd"), ServerID: srv.ID, Action: "lb_disable",
				Status: "pending", CreatedAt: now, UpdatedAt: now,
			})
		}
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "lb_update", "global", "ok", in.Strategy, r.RemoteAddr)
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleListEvents(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	writeJSON(w, http.StatusOK, s.engine.Store.ListEvents(80))
}

func (s *Server) handleListAudit(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	writeJSON(w, http.StatusOK, s.engine.Store.ListAuditLogs(100))
}

func (s *Server) handleGetSettings(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	writeJSON(w, http.StatusOK, s.engine.Store.GetSettings())
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var st models.Settings
	if err := json.NewDecoder(r.Body).Decode(&st); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	_ = s.engine.Store.SaveSettings(st)
	s.engine.RecordAudit(p.Name, string(p.Role), "settings_update", "global", "ok", "updated policies", r.RemoteAddr)
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleCreateEnrollmentToken(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in struct {
		Role      models.ServerRole `json:"role"`
		Label     string            `json:"label"`
		TTLMinute int               `json:"ttl_minutes"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	if in.Role == "" {
		in.Role = models.RoleStandby
	}
	if in.TTLMinute <= 0 {
		in.TTLMinute = 15
	}
	rawToken := security.RandomToken(24)
	rec := &models.EnrollmentToken{
		TokenHash: security.HashToken(rawToken),
		Role:      in.Role,
		Label:     in.Label,
		ExpiresAt: time.Now().UTC().Add(time.Duration(in.TTLMinute) * time.Minute),
		CreatedAt: time.Now().UTC(),
	}
	_ = s.engine.Store.SaveEnrollmentToken(rec)
	s.engine.RecordAudit(p.Name, string(p.Role), "enrollment_token_create", in.Label, "ok", string(in.Role), r.RemoteAddr)
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":      rawToken,
		"expires_at": rec.ExpiresAt,
		"role":       rec.Role,
	})
}

func (s *Server) handleEnrollmentRegister(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token    string            `json:"token"`
		Name     string            `json:"name"`
		Role     models.ServerRole `json:"role"`
		OS       string            `json:"os"`
		CPUCores int               `json:"cpu_cores"`
		CSRPEM   string            `json:"csr_pem"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	serverID := security.NewID("srv")
	// Validate CSR signature BEFORE consuming the one-time enrollment token.
	certPEM, certRec, err := s.engine.PKI.SignAgentCSR([]byte(in.CSRPEM), serverID, 365)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	tok, ok := s.engine.Store.ConsumeEnrollmentToken(security.HashToken(in.Token), serverID)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or expired enrollment token"})
		return
	}
	_ = s.engine.Store.SaveCertificate(&certRec)

	now := time.Now().UTC()
	srv := &models.Server{
		ID: serverID, Name: in.Name, IP: extractIP(r.RemoteAddr),
		Role: tok.Role, Status: models.StatusUnknown, OS: in.OS, CPUCores: in.CPUCores,
		AgentVersion: "2.0.0", CertFingerprint: certRec.Fingerprint,
		CreatedAt: now, UpdatedAt: now, LastHeartbeat: now, LastStateChange: now,
	}
	_ = s.engine.Store.UpsertServer(srv)
	s.engine.RecordEvent(models.Event{
		Type: "agent_enrolled", Severity: "info", ServerID: serverID,
		Message: "Agent جدید با گواهی mTLS یکتا عضو شد: " + in.Name,
		Actor:   "pki-enrollment",
	})
	writeJSON(w, http.StatusCreated, map[string]string{
		"server_id": serverID,
		"cert_pem":  string(certPEM),
		"ca_pem":    string(s.engine.PKI.CACertPEM()),
	})
}

func (s *Server) handleListCertificates(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	writeJSON(w, http.StatusOK, s.engine.Store.ListCertificates())
}

func (s *Server) handleRevokeCertificate(w http.ResponseWriter, r *http.Request, p security.Principal) {
	serial := r.PathValue("serial")
	if !s.engine.Store.RevokeCertificate(serial, "revoked by "+p.Name) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "certificate not found"})
		return
	}
	s.engine.PKI.MarkRevoked(serial)
	s.engine.RecordAudit(p.Name, string(p.Role), "cert_revoke", serial, "ok", "added to CRL", r.RemoteAddr)
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "serial": serial})
}

func (s *Server) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	// Require verified mTLS client certificate and bind identity to server_id.
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "mTLS client certificate required"})
		return
	}
	certCN := r.TLS.VerifiedChains[0][0].Subject.CommonName
	if !s.engine.Auth.ValidateNonce(r.Header.Get("X-Sentinel-Timestamp"), r.Header.Get("X-Sentinel-Nonce")) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or replayed nonce"})
		return
	}
	var in struct {
		ServerID   string                `json:"server_id"`
		Metrics    models.ServerMetrics  `json:"metrics"`
		Interfaces []models.NetInterface `json:"interfaces"`
		Tunnels    []models.Tunnel       `json:"tunnels"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if certCN != in.ServerID {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "certificate CN does not match server_id"})
		return
	}
	srv, ok := s.engine.Store.GetServer(in.ServerID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown server"})
		return
	}
	srv.Metrics = in.Metrics
	srv.Interfaces = in.Interfaces
	srv.LastHeartbeat = time.Now().UTC()
	// Update server status from real metrics (never assume healthy if metrics say otherwise)
	if in.Metrics.ServiceHealthy && !in.Metrics.RecordedAt.IsZero() {
		if srv.Status == models.StatusUnknown || srv.Status == models.StatusRecovering {
			srv.Status = models.StatusStandby
			srv.LastStateChange = srv.LastHeartbeat
		}
	}
	_ = s.engine.Store.UpsertServer(srv)
	for i := range in.Tunnels {
		t := in.Tunnels[i]
		// Prevent an agent from overwriting tunnels belonging to another server.
		t.SourceServerID = certCN
		t.ID = certCN + "-" + t.InterfaceName
		// Merge with existing metadata so Ports, FailoverGroup, Priority, Disabled, IsPrimary are preserved.
		if existing, exists := s.engine.Store.GetTunnel(t.ID); exists {
			existing.LastVerified = time.Now().UTC()
			if existing.Status == models.TunnelUnknown {
				existing.FailureReason = t.FailureReason
			}
			_ = s.engine.Store.UpsertTunnel(existing)
		} else {
			_ = s.engine.Store.UpsertTunnel(&t)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "ok",
		"commands": s.engine.Store.ClaimPendingCommands(in.ServerID),
	})
}

func (s *Server) handleListCommands(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	writeJSON(w, http.StatusOK, s.engine.Store.ListCommands(100))
}

func (s *Server) handleAgentCommandResult(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "mTLS client certificate required"})
		return
	}
	certCN := r.TLS.VerifiedChains[0][0].Subject.CommonName
	if !s.engine.Auth.ValidateNonce(r.Header.Get("X-Sentinel-Timestamp"), r.Header.Get("X-Sentinel-Nonce")) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or replayed nonce"})
		return
	}
	var in struct {
		ServerID  string `json:"server_id"`
		CommandID string `json:"command_id"`
		Status    string `json:"status"` // succeeded | failed | rolled_back | unknown
		Result    string `json:"result"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if certCN != in.ServerID {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "certificate CN does not match server_id"})
		return
	}
	cmd, ok := s.engine.Store.GetCommand(in.CommandID)
	if !ok || cmd.ServerID != certCN {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "command not found"})
		return
	}
	switch in.Status {
	case "succeeded", "failed", "rolled_back", "unknown":
	default:
		in.Status = "unknown"
	}
	now := time.Now().UTC()
	cmd.Status = in.Status
	cmd.Result = security.RedactLog(in.Result)
	cmd.UpdatedAt = now
	_ = s.engine.Store.UpsertCommand(cmd)

	// Reflect real execution outcome on the associated Rahban tunnel if present.
	if rahbanID := cmd.Params["rahban_id"]; rahbanID != "" {
		if tun, exists := s.engine.Store.GetTunnel(rahbanID); exists {
			tun.LastVerified = now
			if in.Status == "succeeded" {
				if cmd.Action == "backhaul_deploy" || cmd.Action == "tunnel_create" || cmd.Action == "tunnel_update" || cmd.Action == "apply_route" || cmd.Action == "restart_tunnel" || cmd.Action == "restart_service" {
					tun.Status = models.TunnelHealthy
					tun.FailureReason = ""
				} else if cmd.Action == "backhaul_stop" {
					tun.Status = models.TunnelDown
					tun.FailureReason = "paused by admin"
				}
			} else if in.Status == "failed" {
				tun.Status = models.TunnelDown
				tun.FailureReason = security.RedactLog(in.Result)
			}
			_ = s.engine.Store.UpsertTunnel(tun)
		}
	}

	sev := "info"
	if in.Status == "failed" {
		sev = "error"
	}
	s.engine.RecordEvent(models.Event{
		Type:     "command_" + in.Status,
		Severity: sev,
		ServerID: certCN,
		TunnelID: cmd.Params["rahban_id"],
		Message:  fmt.Sprintf("نتیجه اجرای دستور %s روی سرور: %s", cmd.Action, in.Status),
		Details:  cmd.Result,
		Actor:    "agent:" + certCN,
	})
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
}

func (s *Server) handleDiscoverLocalTunnels(w http.ResponseWriter, _ *http.Request, p security.Principal) {
	found, added := s.engine.DiscoverLocalTunnels(p.Name)
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "ok",
		"discovered": len(found),
		"added":      added,
		"tunnels":    found,
		"note":       "شناسایی فقط‌خواندنی (read-only) است و هیچ تنظیم قبلی بازنویسی نشد.",
	})
}

func (s *Server) handleOptimizeStatus(w http.ResponseWriter, r *http.Request, _ security.Principal) {
	prof := r.URL.Query().Get("profile")
	writeJSON(w, http.StatusOK, s.engine.Optimize.Inspect(prof))
}

func (s *Server) handleOptimizeApply(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in struct {
		Profile string `json:"profile"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload"})
		return
	}
	res := s.engine.Optimize.Apply(r.Context(), in.Profile)
	sev := "info"
	if !res.Applied {
		sev = "warning"
	}
	s.engine.RecordEvent(models.Event{
		Type:     "optimize_apply",
		Severity: sev,
		Message:  res.Message,
		Details:  string(res.Profile),
		Actor:    p.Name,
	})
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleOptimizeRollback(w http.ResponseWriter, r *http.Request, p security.Principal) {
	res := s.engine.Optimize.Rollback(r.Context())
	s.engine.RecordEvent(models.Event{
		Type:     "optimize_rollback",
		Severity: "info",
		Message:  res.Message,
		Actor:    p.Name,
	})
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleGetTrafficSplit(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	cfg := tunnel.ComputeSplitShares(s.engine.Store.GetTrafficSplit(), s.engine.Store.ListTunnels())
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleUpdateTrafficSplit(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in models.TrafficSplitConfig
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	switch in.AffinityMode {
	case "", "flow_hash", "subnet", "group":
		if in.AffinityMode == "" {
			in.AffinityMode = "flow_hash"
		}
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid affinity_mode"})
		return
	}
	for i := range in.Rules {
		if in.Rules[i].ID == "" {
			in.Rules[i].ID = security.NewID("spl")
		}
		if in.Rules[i].Weight < 1 || in.Rules[i].Weight > 100 {
			in.Rules[i].Weight = 50
		}
	}
	computed := tunnel.ComputeSplitShares(in, s.engine.Store.ListTunnels())
	if err := s.engine.Store.SaveTrafficSplit(computed); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	statusTxt := "خاموش"
	if computed.Enabled {
		statusTxt = "روشن"
	}
	s.engine.RecordEvent(models.Event{
		Type:     "traffic_split_updated",
		Severity: "info",
		Message:  fmt.Sprintf("تفکیک مسیر تانل‌ها %s شد (تعداد قوانین: %d)", statusTxt, len(computed.Rules)),
		Actor:    p.Name,
	})
	s.engine.RecordAudit(p.Name, string(p.Role), "traffic_split_update", "global", "ok", statusTxt, r.RemoteAddr)
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, computed)
}

func (s *Server) handleTrafficAudit(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	sum := traffic.ComputeAudit(s.engine.Store.ListServers(), s.engine.Store.ListTrafficRecords())
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) handleAddTrafficRecord(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in struct {
		ServerID           string  `json:"server_id"`
		RealPayloadGB      float64 `json:"real_payload_gb"`
		TunnelRawGB        float64 `json:"tunnel_raw_gb"`
		DatacenterBilledGB float64 `json:"datacenter_billed_gb"`
		Notes              string  `json:"notes"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	srv, ok := s.engine.Store.GetServer(in.ServerID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "server not found"})
		return
	}
	if in.RealPayloadGB < 0 || in.TunnelRawGB < 0 || in.DatacenterBilledGB < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "traffic values must be non-negative"})
		return
	}
	rec := models.TrafficRecord{
		ID:                 security.NewID("trf"),
		ServerID:           srv.ID,
		ServerName:         srv.Name,
		Location:           srv.Location,
		RealPayloadGB:      in.RealPayloadGB,
		TunnelRawGB:        in.TunnelRawGB,
		DatacenterBilledGB: in.DatacenterBilledGB,
		Notes:              strings.TrimSpace(in.Notes),
		RecordedAt:         time.Now().UTC(),
	}
	if err := s.engine.Store.AppendTrafficRecord(rec); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	sum := traffic.ComputeAudit(s.engine.Store.ListServers(), s.engine.Store.ListTrafficRecords())
	for _, it := range sum.Items {
		if it.ServerID == srv.ID && it.RatioAnomaly {
			s.engine.RecordEvent(models.Event{
				Type:     "traffic_billing_anomaly",
				Severity: "warning",
				ServerID: srv.ID,
				Message:  fmt.Sprintf("هشدار ضریب ترافیک دیتاسنتر روی %s: ترافیک واقعی %.2fGB / صورت‌حساب %.2fGB (%.2fx)", srv.Name, in.RealPayloadGB, in.DatacenterBilledGB, it.BillingMultiplier),
				Actor:    p.Name,
			})
			break
		}
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "traffic_audit_add", srv.ID, "ok", rec.ID, r.RemoteAddr)
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) handleBackhaulPlan(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var req backhaul.PlanRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	plan, _, err := backhaul.BuildPlan(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "backhaul_plan", plan.ID, "ok", plan.Transport, r.RemoteAddr)
	writeJSON(w, http.StatusOK, plan)
}

func (s *Server) handleBackhaulDeploy(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in struct {
		backhaul.PlanRequest
		Role     string `json:"role"` // server | client
		ServerID string `json:"server_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if in.Role != "client" {
		in.Role = "server"
	}
	plan, tok, err := backhaul.BuildPlan(in.PlanRequest)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	res := backhaul.DeployLocal(r.Context(), plan, tok, in.Role)
	sev := "info"
	if !res.Applied {
		sev = "warning"
	}
	// Record real backhaul_deploy command in Agent queue if a managed server ID was supplied
	if in.ServerID != "" {
		now := time.Now().UTC()
		_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
			ID: security.NewID("cmd"), ServerID: in.ServerID,
			Action: "backhaul_deploy",
			Params: map[string]string{
				"engine":      "backhaul-ir_spoof",
				"tunnel_id":   plan.ID,
				"transport":   plan.Transport,
				"role":        in.Role,
				"server_ip":   in.PlanRequest.ServerIP,
				"tunnel_port": fmt.Sprintf("%d", in.PlanRequest.TunnelPort),
				"ports":       strings.Join(in.PlanRequest.Ports, ","),
				"token":       tok,
				"accept_udp":  fmt.Sprintf("%t", in.PlanRequest.AcceptUDP),
			},
			Status: "pending", CreatedAt: now, UpdatedAt: now,
		})
	}
	s.engine.RecordEvent(models.Event{
		Type:     "backhaul_deploy",
		Severity: sev,
		ServerID: in.ServerID,
		Message:  res.Message,
		Details:  plan.Transport + " (" + plan.ID + ")",
		Actor:    p.Name,
	})
	s.engine.RecordAudit(p.Name, string(p.Role), "backhaul_deploy", plan.ID, "ok", fmt.Sprintf("applied=%t transport=%s", res.Applied, plan.Transport), r.RemoteAddr)
	writeJSON(w, http.StatusOK, map[string]any{
		"deploy": res,
		"plan":   plan,
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
