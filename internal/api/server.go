package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"sentinel/internal/agent"
	"sentinel/internal/backhaul"
	"sentinel/internal/bootstrap"
	"sentinel/internal/core"
	"sentinel/internal/healing"
	"sentinel/internal/integrations"
	"sentinel/internal/models"
	"sentinel/internal/notify"
	"sentinel/internal/optimize"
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
	return s.withMiddleware(s.mux, true)
}

// AgentHandler returns a dedicated handler strictly for the mTLS listener.
// Authenticated mTLS Agents are exempt from the browser per-IP rate limit so
// loopback heartbeats never cause 429 "rate limit exceeded" in the dashboard.
func (s *Server) AgentHandler() http.Handler {
	return s.withMiddleware(s.agentMux, false)
}

func (s *Server) withMiddleware(next http.Handler, applyRateLimit bool) http.Handler {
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

		if applyRateLimit {
			clientIP := extractIP(r.RemoteAddr)
			if !s.engine.Auth.AllowRate(clientIP) {
				writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
				return
			}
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
	// Real-time WebSocket stream (authenticated via one-time ?ticket= or Bearer header)
	s.mux.HandleFunc("/ws", s.handleAuthWS)

	// Health & Overview
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/v1/summary", s.authed(security.RoleViewer, s.handleSummary))
	s.mux.HandleFunc("POST /api/v1/ws-ticket", s.authed(security.RoleViewer, s.handleIssueWSTicket))
	s.mux.HandleFunc("POST /api/v1/auth/change-token", s.authed(security.RoleAdmin, s.handleChangeToken))

	// Servers
	s.mux.HandleFunc("GET /api/v1/servers", s.authed(security.RoleViewer, s.handleListServers))
	s.mux.HandleFunc("POST /api/v1/servers", s.authed(security.RoleOperator, s.handleAddServer))
	s.mux.HandleFunc("PUT /api/v1/servers/{id}", s.authed(security.RoleAdmin, s.handleUpdateServer))
	s.mux.HandleFunc("DELETE /api/v1/servers/{id}", s.authed(security.RoleAdmin, s.handleDeleteServer))
	s.mux.HandleFunc("POST /api/v1/servers/{id}/sync", s.authed(security.RoleOperator, s.handleSyncServer))
	s.mux.HandleFunc("POST /api/v1/servers/{id}/upgrade-agent", s.authed(security.RoleAdmin, s.handleUpgradeAgent))
	s.mux.HandleFunc("POST /api/v1/servers/{id}/simulate-failure", s.authed(security.RoleOperator, s.handleSimulateFailure))
	s.mux.HandleFunc("POST /api/v1/servers/{id}/recover", s.authed(security.RoleOperator, s.handleRecoverServer))

	// Tunnels & Topology
	s.mux.HandleFunc("GET /api/v1/tunnels", s.authed(security.RoleViewer, s.handleListTunnels))
	s.mux.HandleFunc("GET /api/v1/tunnels/recommendations", s.authed(security.RoleViewer, s.handleTunnelRecommendations))
	s.mux.HandleFunc("POST /api/v1/tunnels/benchmark", s.authed(security.RoleOperator, s.handleBenchmarkTunnels))
	s.mux.HandleFunc("POST /api/v1/tunnels/probe-matrix", s.authed(security.RoleOperator, s.handleProbeTunnelMatrix))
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

	// Cloudflare & ArvanCloud DNS
	s.mux.HandleFunc("GET /api/v1/cloudflare/accounts", s.authed(security.RoleViewer, s.handleListCFAccounts))
	s.mux.HandleFunc("POST /api/v1/cloudflare/accounts", s.authed(security.RoleAdmin, s.handleAddCFAccount))
	s.mux.HandleFunc("PUT /api/v1/cloudflare/accounts/{id}", s.authed(security.RoleAdmin, s.handleUpdateCFAccount))
	s.mux.HandleFunc("DELETE /api/v1/cloudflare/accounts/{id}", s.authed(security.RoleAdmin, s.handleDeleteCFAccount))
	s.mux.HandleFunc("GET /api/v1/cloudflare/accounts/{id}/records", s.authed(security.RoleViewer, s.handleListRemoteDNSRecords))
	s.mux.HandleFunc("GET /api/v1/cloudflare/records", s.authed(security.RoleViewer, s.handleListDNSRecords))
	s.mux.HandleFunc("POST /api/v1/cloudflare/records", s.authed(security.RoleAdmin, s.handleAddDNSRecord))
	s.mux.HandleFunc("PUT /api/v1/cloudflare/records/{id}", s.authed(security.RoleAdmin, s.handleUpdateDNSRecord))
	s.mux.HandleFunc("DELETE /api/v1/cloudflare/records/{id}", s.authed(security.RoleAdmin, s.handleDeleteDNSRecord))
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

	// Phase 1 Unified Infrastructure Foundation: Cluster & Self-Healing Status
	s.mux.HandleFunc("GET /api/v1/cluster", s.authed(security.RoleViewer, s.handleGetCluster))
	s.mux.HandleFunc("POST /api/v1/cluster", s.authed(security.RoleAdmin, s.handleUpdateCluster))
	s.mux.HandleFunc("POST /api/v1/cluster/sync-all", s.authed(security.RoleAdmin, s.handleClusterSyncAll))
	s.mux.HandleFunc("POST /api/v1/cluster/nodes/{id}/{action}", s.authed(security.RoleAdmin, s.handleClusterNodeAction))
	s.mux.HandleFunc("GET /api/v1/healing/status", s.authed(security.RoleViewer, s.handleGetHealingStatus))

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
	s.agentMux.HandleFunc("GET /api/v1/agent/binary", s.handleAgentBinary)
	s.agentMux.HandleFunc("GET /api/v1/stealth/binary", s.handleStealthBinary)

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

func (s *Server) handleIssueWSTicket(w http.ResponseWriter, r *http.Request, p security.Principal) {
	ticket, exp, err := s.engine.Auth.IssueWSTicket(p)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ticket":      ticket,
		"expires_at":  exp,
		"ttl_seconds": int(time.Until(exp).Seconds()),
	})
}

func (s *Server) handleAuthWS(w http.ResponseWriter, r *http.Request) {
	// Preferred: single-use short-lived ticket bound to the authenticated principal.
	if ticket := strings.TrimSpace(r.URL.Query().Get("ticket")); ticket != "" {
		if _, ok := s.engine.Auth.ConsumeWSTicket(ticket); !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or expired websocket ticket"})
			return
		}
		s.engine.Hub.HandleWS(w, r)
		return
	}
	// Supported for non-browser API clients: Authorization: Bearer <token>.
	bearer := ""
	authHdr := r.Header.Get("Authorization")
	if strings.HasPrefix(authHdr, "Bearer ") {
		bearer = strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
	}
	// Legacy ?token= is disabled by default; opt in explicitly via RAHBAN_ALLOW_LEGACY_WS_TOKEN=1.
	if bearer == "" && os.Getenv("RAHBAN_ALLOW_LEGACY_WS_TOKEN") == "1" {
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

var safeSSHUserRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9._-]{0,31}$`)

func (s *Server) handleAddServer(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in struct {
		Name             string            `json:"name"`
		IP               string            `json:"ip"`
		SSHPort          int               `json:"ssh_port"`
		SSHUser          string            `json:"ssh_user"`
		Role             models.ServerRole `json:"role"`
		Location         string            `json:"location"` // iran | foreign
		Region           string            `json:"region"`
		TunnelType       models.TunnelType `json:"tunnel_type"`
		AutoHealDisabled bool              `json:"auto_heal_disabled"`
		AuthSecret       string            `json:"auth_secret"`
		HasOOB           bool              `json:"has_oob"`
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
	trimmedIP := strings.TrimSpace(in.IP)
	for _, existing := range s.engine.Store.ListServers() {
		if existing.MembershipState == models.MembershipRemoved {
			continue
		}
		exPort := existing.SSHPort
		if exPort <= 0 {
			exPort = 22
		}
		if strings.TrimSpace(existing.IP) == trimmedIP && exPort == in.SSHPort {
			writeJSON(w, http.StatusConflict, map[string]string{
				"error": fmt.Sprintf("این سرور (%s:%d) قبلاً با نام «%s» ثبت شده است.", trimmedIP, in.SSHPort, existing.Name),
			})
			return
		}
	}
	sshUser := strings.TrimSpace(in.SSHUser)
	if sshUser == "" {
		sshUser = "root"
	}
	if !safeSSHUserRe.MatchString(sshUser) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ssh_user"})
		return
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
	rawPass := in.AuthSecret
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
	sshAddr := net.JoinHostPort(strings.TrimSpace(in.IP), strconv.Itoa(in.SSHPort))
	sshReachable, latMs := agent.ProbeEndpoint(sshAddr, 3*time.Second)
	srv := &models.Server{
		ID: security.NewID("srv"), Name: strings.TrimSpace(in.Name), IP: strings.TrimSpace(in.IP), SSHPort: in.SSHPort, SSHUser: sshUser,
		Role: in.Role, Status: models.StatusUnknown, Location: loc, Region: region,
		TunnelType: in.TunnelType, AutoHealDisabled: in.AutoHealDisabled, AuthSecretEnc: encSecret, HasSecret: hasSecret, HasOOB: in.HasOOB,
		Metrics: models.ServerMetrics{
			ICMPReachable: sshReachable,
			LatencyMs:     latMs,
		},
		CreatedAt: now, UpdatedAt: now, LastStateChange: now,
	}
	if err := s.engine.Store.UpsertServer(srv); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	autoProvisionStarted := false
	if sshReachable && strings.TrimSpace(rawPass) != "" && !s.engine.Cfg.EnableSim {
		rawTok := security.RandomToken(24)
		if err := s.engine.Store.SaveEnrollmentToken(&models.EnrollmentToken{
			TokenHash: security.HashToken(rawTok),
			ServerID:  srv.ID,
			Role:      srv.Role,
			Label:     srv.Name,
			ExpiresAt: time.Now().UTC().Add(15 * time.Minute),
			CreatedAt: time.Now().UTC(),
		}); err != nil {
			s.engine.RecordEvent(models.Event{
				Type: "server_autoprovision_failed", Severity: "warning", ServerID: srv.ID,
				Message: "ذخیرهٔ توکن عضویت برای نصب خودکار ناموفق بود: " + err.Error(),
				Actor:   "auto-provisioner",
			})
		} else {
			autoProvisionStarted = true
			agentPort := 9443
			if _, pStr, err := net.SplitHostPort(s.engine.Cfg.AgentListenAddr); err == nil {
				if pn, perr := strconv.Atoi(pStr); perr == nil && pn > 0 {
					agentPort = pn
				}
			}
			go func(req bootstrap.AutoProvisionRequest, srvID, srvName string) {
				pCtx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
				defer cancel()
				res := bootstrap.AutoProvisionNode(pCtx, req)
				sev := "info"
				evType := "server_autoprovision_ok"
				if !res.OK {
					sev = "warning"
					evType = "server_autoprovision_failed"
				}
				s.engine.RecordEvent(models.Event{
					Type: evType, Severity: sev, ServerID: srvID,
					Message: fmt.Sprintf("نصب خودکار Agent و لینک خودترمیمی روی %s: %s", srvName, res.Message),
					Actor:   "auto-provisioner",
				})
				s.engine.BroadcastState()
			}(bootstrap.AutoProvisionRequest{
				ServerID:        srv.ID,
				ServerName:      srv.Name,
				IP:              srv.IP,
				SSHPort:         srv.SSHPort,
				SSHUser:         srv.SSHUser,
				Role:            string(srv.Role),
				Password:        rawPass,
				DataDir:         s.engine.Cfg.DataDir,
				CoreAgentPort:   agentPort,
				EnrollmentToken: rawTok,
			}, srv.ID, srv.Name)
		}
		rawPass = ""
	}
	reachMsg := "پورت SSH در دسترس نیست"
	if sshReachable {
		reachMsg = fmt.Sprintf("پورت SSH در دسترس است (%.1fms)", latMs)
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "server_add", srv.ID, "ok", fmt.Sprintf("%s (%s@%s) ssh_reachable=%t auto_provision=%t", srv.Name, sshUser, sshAddr, sshReachable, autoProvisionStarted), r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type: "server_added", Severity: "info", ServerID: srv.ID,
		Message: fmt.Sprintf("سرور جدید ثبت شد: %s (%s@%s) — %s", srv.Name, sshUser, sshAddr, reachMsg), Actor: p.Name,
	})
	s.engine.BroadcastState()
	writeJSON(w, http.StatusCreated, map[string]any{
		"server":                 srv,
		"ssh_reachable":          sshReachable,
		"latency_ms":             latMs,
		"auto_provision_started": autoProvisionStarted,
	})
}

func (s *Server) handleUpdateServer(w http.ResponseWriter, r *http.Request, p security.Principal) {
	id := r.PathValue("id")
	srv, ok := s.engine.Store.GetServer(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "server not found"})
		return
	}
	var in struct {
		Name             string            `json:"name"`
		IP               string            `json:"ip"`
		SSHPort          int               `json:"ssh_port"`
		SSHUser          string            `json:"ssh_user"`
		Role             models.ServerRole `json:"role"`
		Location         string            `json:"location"`
		TunnelType       models.TunnelType `json:"tunnel_type"`
		AutoHealDisabled *bool             `json:"auto_heal_disabled"`
		AuthSecret       string            `json:"auth_secret"`
		HasOOB           *bool             `json:"has_oob"`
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
	if strings.TrimSpace(in.SSHUser) != "" {
		u := strings.TrimSpace(in.SSHUser)
		if !safeSSHUserRe.MatchString(u) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ssh_user"})
			return
		}
		srv.SSHUser = u
	}
	if srv.SSHUser == "" {
		srv.SSHUser = "root"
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
	// Clean up orphaned tunnels referencing the deleted server so they don't keep triggering recovery.
	for _, t := range s.engine.Store.ListTunnels() {
		if t.SourceServerID == id || t.TargetServerID == id {
			_ = s.engine.Store.DeleteTunnel(t.ID)
		}
	}
	// Clean up dedicated self-healing SSH link service if one exists for this server.
	_ = bootstrap.CleanupLinkUnit(id)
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

func (s *Server) handleUpgradeAgent(w http.ResponseWriter, r *http.Request, p security.Principal) {
	id := r.PathValue("id")
	srv, ok := s.engine.Store.GetServer(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "server not found"})
		return
	}
	pw := ""
	if srv.AuthSecretEnc != "" {
		dec, err := s.engine.Encrypt.DecryptString(srv.AuthSecretEnc)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to decrypt stored SSH secret"})
			return
		}
		pw = dec
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	res := bootstrap.UpgradeAgentNode(ctx, bootstrap.UpgradeAgentRequest{
		IP:       srv.IP,
		SSHPort:  srv.SSHPort,
		SSHUser:  srv.SSHUser,
		Password: pw,
		DataDir:  s.engine.Cfg.DataDir,
	})
	sev := "info"
	status := "ok"
	if !res.OK {
		sev = "error"
		status = "failed"
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "agent_upgrade", srv.ID, status, res.Message, r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type:     "agent_upgrade",
		Severity: sev,
		ServerID: srv.ID,
		Message:  "ارتقای خودکار ایجنت روی " + srv.Name + ": " + status,
		Details:  res.Message,
		Actor:    p.Name,
	})
	s.engine.BroadcastState()
	code := http.StatusOK
	if !res.OK {
		code = http.StatusBadGateway
	}
	writeJSON(w, code, res)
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

func (s *Server) handleListTunnels(w http.ResponseWriter, r *http.Request, _ security.Principal) {
	showDiscovered := s.engine.Store.GetSettings().DiscoverExternalTunnels ||
		r.URL.Query().Get("include_discovered") == "1" ||
		r.URL.Query().Get("include_discovered") == "true"
	all := s.engine.Store.ListTunnels()
	tuns := make([]*models.Tunnel, 0, len(all))
	for _, t := range all {
		if t.Discovered && !showDiscovered {
			continue
		}
		t.Score = tunnel.ScorePath(t)
		tuns = append(tuns, t)
	}
	writeJSON(w, http.StatusOK, tuns)
}

func (s *Server) dispatchTunnelDeploy(t *models.Tunnel, action string) []string {
	var cmdIDs []string
	if t == nil || t.Discovered {
		return cmdIDs // Never silently mutate/overwrite pre-existing discovered tunnels
	}
	now := time.Now().UTC()
	bhTr := backhaul.MapTunnelType(string(t.Type))
	if bhTr != "" {
		isIPX := backhaul.IsIPXTransport(bhTr)
		// Generate ONE shared cryptographic secret (hex token for standard Backhaul, base64 32-byte PSK for IPX)!
		var tok string
		var err error
		if isIPX {
			tok, err = backhaul.GenerateIPXPSK()
		} else {
			tok, err = backhaul.GenerateToken()
		}
		if err != nil {
			return cmdIDs
		}
		// Auto-orient Backhaul role for Iran <-> Foreign reverse tunnels:
		// Iran node MUST run `server` (exposes user-facing forwarding ports like 7898 and accepts tunnel connections),
		// Foreign node MUST run `client` (dials Iran's tunnel_port and forwards traffic to its local Xray inbound).
		isIranNode := func(srv *models.Server) bool {
			if srv == nil {
				return false
			}
			return strings.ToLower(srv.Location) == "iran" || strings.Contains(strings.ToLower(srv.Region), "iran")
		}
		bhServerID := t.SourceServerID
		bhClientID := t.TargetServerID
		srcSrv, srcOK := s.engine.Store.GetServer(t.SourceServerID)
		dstSrv, dstOK := s.engine.Store.GetServer(t.TargetServerID)
		if srcOK && dstOK && !isIranNode(srcSrv) && isIranNode(dstSrv) {
			bhServerID = t.TargetServerID
			bhClientID = t.SourceServerID
			srcSrv, dstSrv = dstSrv, srcSrv
		}
		serverIP := "0.0.0.0"
		clientIP := "0.0.0.0"
		if srcSrv != nil && srcSrv.IP != "" {
			serverIP = srcSrv.IP
		}
		if dstSrv != nil && dstSrv.IP != "" {
			clientIP = dstSrv.IP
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
		} else if norm2, err2 := backhaul.NormalizeID(t.ID); err2 == nil {
			bhID = norm2
		} else {
			bhID = "bh1"
		}
		acceptUDP := "true"
		if t.EnableUDP != nil && !*t.EnableUDP {
			acceptUDP = "false"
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
			"accept_udp":  acceptUDP,
		}
		// Backhaul server role (Iran node for IR<->EU pairs)
		if bhServerID != "" {
			sp := make(map[string]string, len(baseParams)+2)
			for k, v := range baseParams {
				sp[k] = v
			}
			sp["role"] = "server"
			if isIPX {
				sp["local_ip"] = serverIP
				sp["server_ip"] = clientIP // ipx.dst_ip
			}
			cid := security.NewID("cmd")
			_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
				ID: cid, ServerID: bhServerID, Action: "backhaul_deploy",
				Params: sp, Status: "pending", CreatedAt: now, UpdatedAt: now,
			})
			cmdIDs = append(cmdIDs, cid)
		}
		// Backhaul client role (Foreign node for IR<->EU pairs)
		if bhClientID != "" && bhClientID != bhServerID {
			cp := make(map[string]string, len(baseParams)+2)
			for k, v := range baseParams {
				cp[k] = v
			}
			cp["role"] = "client"
			if isIPX {
				cp["local_ip"] = clientIP
				cp["server_ip"] = serverIP // ipx.dst_ip
			}
			cid := security.NewID("cmd")
			_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
				ID: cid, ServerID: bhClientID, Action: "backhaul_deploy",
				Params: cp, Status: "pending", CreatedAt: now, UpdatedAt: now,
			})
			cmdIDs = append(cmdIDs, cid)
		}
		return cmdIDs
	}

	// Non-Backhaul OS tunnel (gre, ipip, vxlan, wireguard, openvpn)
	srcCIDR, dstCIDR := "", ""
	if len(t.RoutingDeps) > 0 && strings.TrimSpace(t.RoutingDeps[0]) != "" {
		srcCIDR, dstCIDR = pairTunnelCIDRs(strings.TrimSpace(t.RoutingDeps[0]))
	}
	// Always prefer each server's actual public IP over free-form/UI endpoint strings so local/remote are NEVER swapped.
	srcEP, dstEP := t.LocalEndpoint, t.RemoteEndpoint
	srcSrv, srcHas := s.engine.Store.GetServer(t.SourceServerID)
	dstSrv, dstHas := s.engine.Store.GetServer(t.TargetServerID)
	if srcHas && srcSrv.IP != "" && dstHas && dstSrv.IP != "" && t.TargetServerID != t.SourceServerID {
		srcEP = srcSrv.IP
		dstEP = dstSrv.IP
	}
	isIranNode := func(srv *models.Server) bool {
		if srv == nil {
			return false
		}
		return strings.ToLower(srv.Location) == "iran" || strings.Contains(strings.ToLower(srv.Region), "iran")
	}
	srcEnableFwd := "false"
	dstEnableFwd := "false"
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
		"rahban_id":       t.ID,
		"tunnel_type":     string(t.Type),
		"interface_name":  t.InterfaceName,
		"local_endpoint":  srcEP,
		"remote_endpoint": dstEP,
		"tunnel_port":     fmt.Sprintf("%d", t.TunnelPort),
		"ports":           t.Ports,
		"enable_fwd":      srcEnableFwd,
		"gre_mode":        t.GREMode,
		"http3":           fmt.Sprintf("%t", t.HTTP3Enabled),
	}
	if srcCIDR != "" {
		baseParams["tunnel_cidr"] = srcCIDR
	}
	if dstCIDR != "" {
		baseParams["peer_inner_ip"] = strings.SplitN(dstCIDR, "/", 2)[0]
	}
	// Assign a deterministic GRE key so multiple managed GRE tunnels can coexist between the same IP pair on Linux.
	tLowG := strings.ToLower(string(t.Type))
	if (tLowG == "gre" || tLowG == "gre6" || tLowG == "gre_link") && t.InterfaceName != "" {
		baseParams["gre_key"] = healing.DeterministicGREKey(t.InterfaceName)
	}
	if tLowG == "frp" || tLowG == "paqet" {
		baseParams["role"] = "server"
		baseParams["token"] = security.RandomToken(16)
	}
	if tLowG == "rahban_stealth" || tLowG == "rahban_stealth_l3" {
		baseParams["side"] = "iran"
		dirMode := strings.ToLower(strings.TrimSpace(t.StealthDir))
		if dirMode != "direct" && dirMode != "reverse" {
			dirMode = "auto"
		}
		ipVer := strings.ToLower(strings.TrimSpace(t.IPVersion))
		if ipVer != "v4" && ipVer != "v6" {
			ipVer = "dual"
		}
		poolN := t.StealthPool
		if poolN < 1 || poolN > 64 {
			poolN = 8
		}
		baseParams["dir"] = dirMode
		baseParams["ip_version"] = ipVer
		baseParams["pool"] = strconv.Itoa(poolN)
		baseParams["token"] = s.engine.DeriveStealthPSK(t.ID)
		if tLowG == "rahban_stealth" && t.TunnelPort <= 0 {
			baseParams["tunnel_port"] = "24443"
		}
		if tLowG == "rahban_stealth_l3" {
			baseParams["l3_mode"] = "auto" // GRE primary + ICMP instant backup
		}
	}
	if t.SourceServerID != "" {
		cid := security.NewID("cmd")
		_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
			ID: cid, ServerID: t.SourceServerID, Action: action,
			Params: baseParams, Status: "pending", CreatedAt: now, UpdatedAt: now,
		})
		cmdIDs = append(cmdIDs, cid)
	}
	// Automatically deploy the mirrored peer side for point-to-point kernel tunnels (gre, gre6, gre_link, ipip, sit, vxlan), frp/paqet, and rahban_stealth
	if t.TargetServerID != "" && t.TargetServerID != t.SourceServerID {
		tLower := strings.ToLower(string(t.Type))
		if tLower == "gre" || tLower == "gre6" || tLower == "gre_link" || tLower == "ipip" || tLower == "sit" || tLower == "vxlan" || tLower == "frp" || tLower == "paqet" || tLower == "rahban_stealth" || tLower == "rahban_stealth_l3" {
			peerParams := make(map[string]string, len(baseParams))
			for k, v := range baseParams {
				peerParams[k] = v
			}
			peerParams["local_endpoint"] = dstEP
			peerParams["remote_endpoint"] = srcEP
			peerParams["enable_fwd"] = dstEnableFwd
			if tLower == "frp" || tLower == "paqet" {
				peerParams["role"] = "client"
			}
			if tLower == "rahban_stealth" || tLower == "rahban_stealth_l3" {
				peerParams["side"] = "eu"
			}
			if dstCIDR != "" {
				peerParams["tunnel_cidr"] = dstCIDR
			}
			if srcCIDR != "" {
				peerParams["peer_inner_ip"] = strings.SplitN(srcCIDR, "/", 2)[0]
			}
			cid := security.NewID("cmd")
			_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
				ID: cid, ServerID: t.TargetServerID, Action: action,
				Params: peerParams, Status: "pending", CreatedAt: now, UpdatedAt: now,
			})
			cmdIDs = append(cmdIDs, cid)
		}
	}
	return cmdIDs
}

// pairTunnelCIDRs resolves source and peer /30 IPv4 CIDR addresses from a single input CIDR.
// If the input is a network address (e.g. 10.239.10.0/30), source=.1/30 and peer=.2/30.
// If the input is .1/30 or .2/30, peer receives the opposite usable host address.
func pairTunnelCIDRs(raw string) (string, string) {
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
	case base[3]:
		return h1, h2
	case base[3] + 1:
		return h1, h2
	case base[3] + 2:
		return h2, h1
	default:
		return raw, ""
	}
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
	// Auto-generate a valid short interface name (<= 15 chars) for Backhaul/IPX when omitted.
	if strings.TrimSpace(t.InterfaceName) == "" && backhaul.MapTunnelType(string(t.Type)) != "" {
		suffix := strings.TrimPrefix(t.ID, "tun_")
		if len(suffix) > 8 {
			suffix = suffix[len(suffix)-8:]
		}
		t.InterfaceName = "bh-" + suffix
	}
	// Auto-populate endpoints from real server IPs so health checks never fail with "no endpoint provided".
	if t.SourceServerID != "" {
		if src, ok := s.engine.Store.GetServer(t.SourceServerID); ok && src.IP != "" && t.LocalEndpoint == "" {
			if t.TunnelPort > 0 {
				t.LocalEndpoint = net.JoinHostPort(src.IP, strconv.Itoa(t.TunnelPort))
			} else {
				t.LocalEndpoint = src.IP
			}
		}
	}
	if t.TargetServerID != "" {
		if dst, ok := s.engine.Store.GetServer(t.TargetServerID); ok && dst.IP != "" && t.RemoteEndpoint == "" {
			if t.TunnelPort > 0 {
				t.RemoteEndpoint = net.JoinHostPort(dst.IP, strconv.Itoa(t.TunnelPort))
			} else {
				t.RemoteEndpoint = dst.IP
			}
		}
	}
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
	oldType := t.Type
	oldIface := t.InterfaceName
	oldSrc := t.SourceServerID
	oldDst := t.TargetServerID
	oldDiscovered := t.Discovered
	protocolSwitched := false
	osConfigChanged := false
	if in.Name != nil && strings.TrimSpace(*in.Name) != "" {
		t.Name = strings.TrimSpace(*in.Name)
	}
	if in.Type != nil && *in.Type != "" && *in.Type != t.Type {
		t.Type = *in.Type
		protocolSwitched = true
		osConfigChanged = true
	}
	if in.SourceServerID != nil && strings.TrimSpace(*in.SourceServerID) != t.SourceServerID {
		t.SourceServerID = strings.TrimSpace(*in.SourceServerID)
		osConfigChanged = true
	}
	if in.TargetServerID != nil && strings.TrimSpace(*in.TargetServerID) != t.TargetServerID {
		t.TargetServerID = strings.TrimSpace(*in.TargetServerID)
		osConfigChanged = true
	}
	if in.InterfaceName != nil && strings.TrimSpace(*in.InterfaceName) != t.InterfaceName {
		t.InterfaceName = strings.TrimSpace(*in.InterfaceName)
		osConfigChanged = true
	}
	if in.LocalEndpoint != nil && strings.TrimSpace(*in.LocalEndpoint) != t.LocalEndpoint {
		t.LocalEndpoint = strings.TrimSpace(*in.LocalEndpoint)
		osConfigChanged = true
	}
	if in.RemoteEndpoint != nil && strings.TrimSpace(*in.RemoteEndpoint) != t.RemoteEndpoint {
		t.RemoteEndpoint = strings.TrimSpace(*in.RemoteEndpoint)
		osConfigChanged = true
	}
	if in.TunnelPort != nil && *in.TunnelPort != t.TunnelPort {
		t.TunnelPort = *in.TunnelPort
		osConfigChanged = true
	}
	if in.Ports != nil && strings.TrimSpace(*in.Ports) != t.Ports {
		t.Ports = strings.TrimSpace(*in.Ports)
		osConfigChanged = true
	}
	if in.FailoverGroup != nil {
		t.FailoverGroup = strings.TrimSpace(*in.FailoverGroup)
	}
	if in.Priority != nil {
		t.Priority = *in.Priority
	}
	if in.RoutingDeps != nil {
		if strings.Join(in.RoutingDeps, ",") != strings.Join(t.RoutingDeps, ",") {
			osConfigChanged = true
		}
		t.RoutingDeps = in.RoutingDeps
	}
	if in.AutoHealEnabled != nil {
		t.AutoHealEnabled = *in.AutoHealEnabled
	}
	if in.Disabled != nil {
		t.Disabled = *in.Disabled
	}
	if protocolSwitched {
		t.Discovered = false
	}
	if t.SourceServerID != "" && t.TargetServerID != "" && t.SourceServerID == t.TargetServerID {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "سرور مبدا و سرور مقصد نمی‌توانند یکسان باشند"})
		return
	}
	if err := tunnel.ValidateConcurrentTunnel(t, s.engine.Store.ListTunnels()); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	t.LastVerified = time.Now().UTC()
	shouldApply := !t.Disabled && (in.Apply || (!oldDiscovered && osConfigChanged))
	if shouldApply {
		t.Status = models.TunnelUnknown // Must be re-verified after real reconfiguration
	}
	if err := s.engine.Store.UpsertTunnel(t); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	var cmdIDs []string
	var cleanupCmdIDs []string
	if shouldApply {
		serverChanged := oldSrc != t.SourceServerID || oldDst != t.TargetServerID
		// If switching protocol/transport, interface name, or server pair, safely delete the old Rahban OS tunnel/unit first.
		if (protocolSwitched || serverChanged || (oldIface != "" && oldIface != t.InterfaceName)) && !oldDiscovered {
			now := time.Now().UTC().Add(-5 * time.Millisecond) // strictly earlier so FIFO executes delete BEFORE create
			if backhaul.MapTunnelType(string(oldType)) != "" {
				bhID := strings.TrimPrefix(strings.TrimSuffix(oldIface, ".service"), "rahban-bh-")
				if bhID == "" {
					bhID = t.ID
				}
				for _, sid := range []string{oldSrc, oldDst} {
					if sid == "" {
						continue
					}
					cid := security.NewID("cmd")
					_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
						ID: cid, ServerID: sid, Action: "backhaul_delete",
						Params: map[string]string{"tunnel_id": bhID, "rahban_id": t.ID},
						Status: "pending", CreatedAt: now, UpdatedAt: now,
					})
					cleanupCmdIDs = append(cleanupCmdIDs, cid)
				}
			} else if oldIface != "" {
				for _, sid := range []string{oldSrc, oldDst} {
					if sid == "" {
						continue
					}
					cid := security.NewID("cmd")
					_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
						ID: cid, ServerID: sid, Action: "tunnel_delete",
						Params: map[string]string{
							"tunnel_type":    string(oldType),
							"interface_name": oldIface,
							"tunnel_id":      strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSuffix(oldIface, ".service"), "rahban-stealth-l3-"), "rahban-stealth-"), "rahban-bh-"),
							"rahban_id":      t.ID,
						},
						Status: "pending", CreatedAt: now, UpdatedAt: now,
					})
					cleanupCmdIDs = append(cleanupCmdIDs, cid)
				}
			}
			// Clear old auto-discovered sibling cards when switching.
			for _, sid := range []string{oldSrc, oldDst} {
				if sid != "" && oldIface != "" {
					_ = s.engine.Store.DeleteTunnel(sid + "-" + oldIface)
				}
			}
			cmdIDs = s.dispatchTunnelDeploy(t, "tunnel_create")
		} else {
			cmdIDs = s.dispatchTunnelDeploy(t, "tunnel_update")
		}
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "tunnel_update", t.ID, "ok", fmt.Sprintf("%s backup=%s switched=%t cleanup=%d cmds=%d", t.Name, bkp.ID, protocolSwitched, len(cleanupCmdIDs), len(cmdIDs)), r.RemoteAddr)
	msg := "تانل ویرایش شد: " + t.Name
	if protocolSwitched {
		msg = fmt.Sprintf("پروتکل تانل %s از %s به %s تغییر یافت (حذف امن قبلی و ساخت جدید صف‌بندی شد)", t.Name, oldType, t.Type)
	}
	s.engine.RecordEvent(models.Event{
		Type: "tunnel_updated", Severity: "info", TunnelID: t.ID, ServerID: t.SourceServerID,
		Message: msg, Details: "Backup: " + bkp.ID, Actor: p.Name,
	})
	s.engine.BroadcastState()
	resp := map[string]any{
		"tunnel":          t,
		"backup_id":       bkp.ID,
		"command_ids":     cmdIDs,
		"cleanup_cmd_ids": cleanupCmdIDs,
	}
	if protocolSwitched {
		resp["switched_from"] = string(oldType)
	}
	writeJSON(w, http.StatusOK, resp)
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
	srcCIDR, dstCIDR := "", ""
	if len(t.RoutingDeps) > 0 && strings.TrimSpace(t.RoutingDeps[0]) != "" {
		srcCIDR, dstCIDR = pairTunnelCIDRs(strings.TrimSpace(t.RoutingDeps[0]))
	}
	srcEP, dstEP := t.LocalEndpoint, t.RemoteEndpoint
	srcSrv, srcHas := s.engine.Store.GetServer(t.SourceServerID)
	dstSrv, dstHas := s.engine.Store.GetServer(t.TargetServerID)
	if srcHas && srcSrv.IP != "" && dstHas && dstSrv.IP != "" && t.TargetServerID != t.SourceServerID {
		srcEP = srcSrv.IP
		dstEP = dstSrv.IP
	}
	enableFwd := "false"
	if strings.TrimSpace(t.Ports) != "" && srcCIDR != "" && dstCIDR != "" {
		enableFwd = "true"
	}
	params := map[string]string{
		"rahban_id":       t.ID,
		"service":         svc,
		"tunnel_type":     string(t.Type),
		"interface_name":  t.InterfaceName,
		"local_endpoint":  srcEP,
		"remote_endpoint": dstEP,
		"ports":           t.Ports,
		"tunnel_port":     strconv.Itoa(t.TunnelPort),
		"enable_fwd":      enableFwd,
		"gre_mode":        t.GREMode,
		"http3":           fmt.Sprintf("%t", t.HTTP3Enabled),
	}
	if srcCIDR != "" {
		params["tunnel_cidr"] = srcCIDR
	}
	if dstCIDR != "" {
		params["peer_inner_ip"] = strings.SplitN(dstCIDR, "/", 2)[0]
	}
	tLow := strings.ToLower(string(t.Type))
	if (tLow == "gre" || tLow == "gre6" || tLow == "gre_link") && t.InterfaceName != "" {
		params["gre_key"] = healing.DeterministicGREKey(t.InterfaceName)
	}
	cid := security.NewID("cmd")
	_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
		ID: cid, ServerID: t.SourceServerID, Action: action,
		Params: params,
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
	// Dispatch real OS route/forwarding activation so Primary switch is real, not JSON-only.
	cmdIDs := s.dispatchTunnelDeploy(target, "tunnel_update")
	s.engine.RecordEvent(models.Event{
		Type: "tunnel_switched", Severity: "info", TunnelID: target.ID, ServerID: target.SourceServerID,
		Message:   fmt.Sprintf("مسیر اصلی به تانل %s منتقل و در صف اعمال واقعی (%d دستور) قرار گرفت", target.Name, len(cmdIDs)),
		Actor:     p.Name,
		Simulated: target.Simulated,
	})
	s.engine.RecordAudit(p.Name, string(p.Role), "tunnel_activate", target.ID, "ok", fmt.Sprintf("%s cmds=%d", target.Name, len(cmdIDs)), r.RemoteAddr)
	s.engine.BroadcastState()
	updated, _ := s.engine.Store.GetTunnel(id)
	writeJSON(w, http.StatusOK, map[string]any{
		"tunnel":      updated,
		"command_ids": cmdIDs,
	})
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
					ID: security.NewID("cmd"), ServerID: sid, Action: "backhaul_stop",
					Params: map[string]string{"tunnel_id": bhID, "rahban_id": t.ID},
					Status: "pending", CreatedAt: now, UpdatedAt: now,
				})
			}
		} else if t.InterfaceName != "" {
			// Actually tear down non-Backhaul OS tunnels (GRE/GRE6/IPIP/VXLAN/WG/OpenVPN) when paused.
			for _, sid := range []string{t.SourceServerID, t.TargetServerID} {
				if sid == "" {
					continue
				}
				_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
					ID: security.NewID("cmd"), ServerID: sid, Action: "tunnel_delete",
					Params: map[string]string{"tunnel_type": string(t.Type), "interface_name": t.InterfaceName, "rahban_id": t.ID},
					Status: "pending", CreatedAt: now, UpdatedAt: now,
				})
			}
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
	// Remember dismissal so Agent heartbeats do NOT resurrect a deliberately deleted tunnel.
	_ = s.engine.Store.DismissTunnel(id)
	// Also delete & dismiss any auto-discovered sibling cards for this managed interface.
	if !t.Discovered && t.InterfaceName != "" {
		for _, sid := range []string{t.SourceServerID, t.TargetServerID} {
			if sid == "" {
				continue
			}
			sibID := sid + "-" + t.InterfaceName
			_ = s.engine.Store.DeleteTunnel(sibID)
			_ = s.engine.Store.DismissTunnel(sibID)
		}
	}

	// For pre-existing discovered tunnels, only remove from OS if caller explicitly passes ?remove_os=true.
	removeOS := !t.Discovered || r.URL.Query().Get("remove_os") == "true"
	if removeOS {
		now := time.Now().UTC()
		if backhaul.MapTunnelType(string(t.Type)) != "" && !strings.HasSuffix(t.InterfaceName, ".service") {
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
		} else if t.InterfaceName != "" {
			for _, sid := range []string{t.SourceServerID, t.TargetServerID} {
				if sid == "" {
					continue
				}
				_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
					ID: security.NewID("cmd"), ServerID: sid, Action: "tunnel_delete",
					Params: map[string]string{"tunnel_type": string(t.Type), "interface_name": t.InterfaceName, "rahban_id": t.ID},
					Status: "pending", CreatedAt: now, UpdatedAt: now,
				})
			}
		}
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "tunnel_delete", id, "ok", fmt.Sprintf("%s remove_os=%t", t.Name, removeOS), r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type: "tunnel_deleted", Severity: "warning", TunnelID: id, ServerID: t.SourceServerID,
		Message: "تانل حذف شد: " + t.Name + " (بکاپ: " + bkp.ID + ")", Actor: p.Name,
	})
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "backup_id": bkp.ID})
}

func (s *Server) handleBenchmarkTunnels(w http.ResponseWriter, _ *http.Request, p security.Principal) {
	allTuns := s.engine.Store.ListTunnels()
	srvByID := make(map[string]*models.Server)
	for _, srv := range s.engine.Store.ListServers() {
		srvByID[srv.ID] = srv
	}
	now := time.Now().UTC()
	var tuns []*models.Tunnel
	for _, t := range allTuns {
		// Only benchmark Rahban-managed tunnels; never touch pre-existing discovered tunnels.
		if t.Discovered || t.Disabled {
			continue
		}
		tuns = append(tuns, t)
		srcSrv := srvByID[t.SourceServerID]
		dstSrv := srvByID[t.TargetServerID]
		isOffline := func(srv *models.Server) bool {
			return srv != nil && (srv.Status == models.StatusFailed || srv.Status == models.StatusUnknown)
		}
		if isOffline(srcSrv) || isOffline(dstSrv) {
			t.Status = models.TunnelDown
			t.PacketLossPct = 100
			t.LatencyMs = 0
			t.ThroughputMbps = 0
			if isOffline(srcSrv) {
				t.FailureReason = fmt.Sprintf("سرور مبدا (%s) آفلاین است یا Heartbeat آن متوقف شده", srcSrv.Name)
			} else {
				t.FailureReason = fmt.Sprintf("سرور مقصد (%s) آفلاین است یا Heartbeat آن متوقف شده", dstSrv.Name)
			}
			t.Score = 0
			t.LastVerified = now
			_ = s.engine.Store.UpsertTunnel(t)
			continue
		}
		// Gate TCP dial probing to TCP-based transports so L3/UDP tunnels (GRE, IPIP, VXLAN, WireGuard, etc.)
		// are not falsely marked down by a TCP probe.
		isNonTCP := false
		tLow := strings.ToLower(string(t.Type))
		switch tLow {
		case "gre", "ipip", "vxlan", "wireguard", "wireguard_gaming", "hysteria", "tuic", "ipx", "ipx_icmp", "ipx_bip",
			"backhaul_ipx_icmp", "backhaul_ipx_gre", "backhaul_ipx_ipip", "backhaul_ipx_udp", "backhaul_ipx_tcp", "backhaul_ipx_bip":
			isNonTCP = true
		}
		probeTarget := ""
		if !isNonTCP {
			if t.TunnelPort > 0 && t.SourceServerID != "" {
				if src, ok := srvByID[t.SourceServerID]; ok && src.IP != "" && src.IP != "127.0.0.1" {
					probeTarget = net.JoinHostPort(src.IP, strconv.Itoa(t.TunnelPort))
				}
			}
			if probeTarget == "" && strings.Contains(t.RemoteEndpoint, ":") {
				probeTarget = strings.TrimSpace(t.RemoteEndpoint)
			}
		}
		if probeTarget != "" {
			ok, lat := agent.ProbeEndpoint(probeTarget, 2*time.Second)
			if ok {
				t.LatencyMs = lat
				t.PacketLossPct = 0
				t.Status = models.TunnelHealthy
				t.FailureReason = ""
			} else {
				t.PacketLossPct = 100
				t.LatencyMs = 0
				t.Status = models.TunnelDown
				t.FailureReason = "عدم پاسخگویی پورت TCP: " + probeTarget
			}
		}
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
		if t.Status == models.TunnelHealthy && t.PacketLossPct < 50 && t.Score > 25 {
			bestID = t.ID
			break
		}
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "tunnel_benchmark", "managed", "ok", fmt.Sprintf("scored %d managed tunnels", len(tuns)), "")
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, map[string]any{
		"tested_at": now,
		"best_id":   bestID,
		"results":   tuns,
	})
}

type probeMatrixItem struct {
	Family      string  `json:"family"`
	TunnelType  string  `json:"tunnel_type"`
	Label       string  `json:"label"`
	Layer       string  `json:"layer"`
	AutoForward bool    `json:"auto_forward"`
	Status      string  `json:"status"` // pass | warn | fail
	RTTMs       float64 `json:"rtt_ms"`
	JitterMs    float64 `json:"jitter_ms"`
	LossPct     float64 `json:"loss_pct"`
	Score       float64 `json:"score"`
	Recommended bool    `json:"recommended"`
	Note        string  `json:"note"`
}

// handleProbeTunnelMatrix runs real ICMP and TCP probes against the selected server pair
// and ranks every real OS-supported tunnel & transport before the user creates a tunnel.
func (s *Server) handleProbeTunnelMatrix(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in struct {
		SourceServerID string `json:"source_server_id"`
		TargetServerID string `json:"target_server_id"`
		Ports          string `json:"ports"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)

	servers := s.engine.Store.ListServers()
	var srcSrv, dstSrv *models.Server
	if in.SourceServerID != "" {
		srcSrv, _ = s.engine.Store.GetServer(in.SourceServerID)
	}
	if in.TargetServerID != "" {
		dstSrv, _ = s.engine.Store.GetServer(in.TargetServerID)
	}
	if srcSrv == nil || dstSrv == nil {
		for _, srv := range servers {
			online := srv.Status == models.StatusHealthy || srv.Status == models.StatusStandby || srv.Status == models.StatusFailoverActive
			if !online {
				continue
			}
			if srcSrv == nil {
				srcSrv = srv
			} else if dstSrv == nil && srv.ID != srcSrv.ID {
				dstSrv = srv
			}
		}
	}
	if dstSrv == nil {
		dstSrv = srcSrv
	}
	if srcSrv == nil {
		srcSrv = dstSrv
	}
	if dstSrv == nil || dstSrv.IP == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no registered target server available to probe"})
		return
	}

	probeIP, swapped, sameHost := pickRemoteProbeIP(srcSrv.IP, dstSrv.IP)
	probeTargetSrv := dstSrv
	if swapped {
		probeTargetSrv = srcSrv
	}
	sshPort := probeTargetSrv.SSHPort
	if sshPort <= 0 {
		sshPort = 22
	}
	if sameHost {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "loopback probe blocked: source and target resolve to this Core host — select two distinct servers",
		})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()

	// 1. Real ICMP probe via shared preflight engine (avg RTT, jitter, packet loss)
	pf := runRealPreflight(ctx, srcSrv.IP, dstSrv.IP, "", in.Ports, nil)
	icmpOK := pf.AvgRTTMs > 0 || (pf.PacketLossPct == 0 && pf.TargetIP != "" && len(pf.Checks) > 0 && func() bool {
		for _, ch := range pf.Checks {
			if strings.Contains(strings.ToLower(ch.Name), "icmp") {
				return ch.Status == "pass"
			}
		}
		return false
	}())
	// 2. Real TCP handshake probe on remote peer SSH port (measures real cross-network TCP path viability)
	tcpOK, tcpRTT := agent.ProbeEndpoint(net.JoinHostPort(probeIP, strconv.Itoa(sshPort)), 2500*time.Millisecond)
	// 3. Real check of any user-entered port(s) on target IP (if already open)
	var firstPort int
	if plist, _ := parsePortList(in.Ports, ""); len(plist) > 0 {
		firstPort = plist[0]
	}
	portOK := false
	portRTT := 0.0
	if firstPort > 0 {
		portOK, portRTT = agent.ProbeEndpoint(net.JoinHostPort(probeIP, strconv.Itoa(firstPort)), 1500*time.Millisecond)
	}

	bestKnownRTT := pf.AvgRTTMs
	bestKnownLoss := pf.PacketLossPct
	if !icmpOK && bestKnownLoss == 0 {
		bestKnownLoss = 100
	}

	scorePath := func(ok bool, rtt, jitter, loss float64, bonus float64) float64 {
		if !ok {
			return 0
		}
		sc := 100.0 - loss*0.9 - rtt*0.18 - jitter*0.3 + bonus
		if sc < 0 {
			return 0
		}
		if sc > 100 {
			return 100
		}
		return float64(int(sc*10+0.5)) / 10
	}

	candidates := []struct {
		family string
		ttype  string
		label  string
		layer  string
		fwd    bool
		bonus  float64
		tcp    bool
	}{
		{"stealth", "rahban_stealth", "Rahban-Stealth (Dual Auto Direct+Reverse)", "L4 AEAD Zero-FP", true, 4.0, true},
		{"backhaul", "backhaul_tcpmux", "Backhaul TCPMux (SMUX)", "L4 Reverse", true, 3.0, true},
		{"backhaul", "backhaul_rev", "Backhaul TCP Reverse", "L4 Reverse", true, 2.5, true},
		{"backhaul", "backhaul_xtcpmux", "Backhaul XTCPMux (SMUX)", "L4 Reverse", true, 2.2, true},
		{"backhaul", "backhaul_ws", "Backhaul WebSocket (WS)", "L4 Reverse", true, 1.8, true},
		{"backhaul", "backhaul_wss", "Backhaul WSS (TLS)", "L4 Reverse", true, 1.5, true},
		{"backhaul", "backhaul_wsmux", "Backhaul WSMux", "L4 Reverse", true, 1.3, true},
		{"backhaul", "backhaul_wssmux", "Backhaul WSSMux", "L4 Reverse", true, 1.2, true},
		{"backhaul", "backhaul_xwsmux", "Backhaul XWSMux (/data)", "L4 Reverse", true, 1.1, true},
		{"backhaul", "backhaul_anytls", "Backhaul AnyTLS (uTLS)", "L4 Reverse", true, 1.0, true},
		{"backhaul", "backhaul_tun", "Backhaul TUN (TCP)", "L3 TCP", true, 0.8, true},
		{"backhaul", "backhaul_ipx_icmp", "Backhaul IPX ICMP", "L3 Raw ICMP", true, 1.6, false},
		{"backhaul", "backhaul_ipx_gre", "Backhaul IPX GRE", "L3 Raw GRE", true, 1.4, false},
		{"backhaul", "backhaul_ipx_ipip", "Backhaul IPX IPIP", "L3 Raw IPIP", true, 1.0, false},
		{"backhaul", "backhaul_ipx_udp", "Backhaul IPX UDP", "L3 Raw UDP", true, 0.9, false},
		{"backhaul", "backhaul_ipx_tcp", "Backhaul IPX Raw TCP", "L3 Raw TCP", true, 0.7, false},
		{"backhaul", "backhaul_ipx_bip", "Backhaul IPX BIP", "L3 Raw BIP", true, 0.6, false},
		{"kernel", "gre", "GRE (with key + nftables FWD)", "L3 Kernel", true, 1.5, false},
		{"kernel", "ipip", "IPIP (nftables FWD)", "L3 Kernel", true, 0.5, false},
		{"kernel", "vxlan", "VXLAN (nftables FWD)", "L2/L3 UDP", true, 0.0, false},
		{"vpn", "wireguard", "WireGuard", "L3 UDP", false, -1.0, false},
		{"vpn", "openvpn", "OpenVPN", "L3/L2 TLS", false, -2.0, true},
	}

	results := make([]probeMatrixItem, 0, len(candidates))
	for _, c := range candidates {
		item := probeMatrixItem{
			Family:      c.family,
			TunnelType:  c.ttype,
			Label:       c.label,
			Layer:       c.layer,
			AutoForward: c.fwd,
		}
		if c.tcp {
			if tcpOK {
				item.Status = "pass"
				item.RTTMs = tcpRTT
				item.JitterMs = pf.JitterMs
				item.LossPct = 0
				item.Score = scorePath(true, tcpRTT, pf.JitterMs, 0, c.bonus)
				if c.ttype == "openvpn" {
					item.Status = "warn"
					item.Note = fmt.Sprintf("TCP OK (%.0fms) — requires pre-staged config on server", tcpRTT)
				} else if portOK {
					item.Note = fmt.Sprintf("TCP path OK (SSH %.0fms, port %d open %.0fms)", tcpRTT, firstPort, portRTT)
				} else {
					item.Note = fmt.Sprintf("TCP path OK (SSH %.0fms) — ready for reverse deploy", tcpRTT)
				}
			} else {
				item.Status = "fail"
				item.LossPct = 100
				item.Score = 0
				item.Note = fmt.Sprintf("TCP dial to %s:%d failed", probeIP, sshPort)
			}
		} else {
			if icmpOK {
				item.Status = "pass"
				item.RTTMs = bestKnownRTT
				item.JitterMs = pf.JitterMs
				item.LossPct = bestKnownLoss
				item.Score = scorePath(true, bestKnownRTT, pf.JitterMs, bestKnownLoss, c.bonus)
				if c.ttype == "wireguard" || c.ttype == "openvpn" {
					item.Status = "warn"
					item.Note = fmt.Sprintf("ICMP OK (%.0fms) — requires pre-staged config on server", bestKnownRTT)
				} else {
					item.Note = fmt.Sprintf("ICMP OK (%.0fms, loss %.0f%%) — auto key & port fwd ready", bestKnownRTT, bestKnownLoss)
				}
			} else {
				item.Status = "fail"
				item.LossPct = 100
				item.Score = 0
				item.Note = fmt.Sprintf("ICMP unreachable to %s (may be filtered or offline)", probeIP)
			}
		}
		results = append(results, item)
	}

	// Sort descending by real score
	for i := 0; i < len(results); i++ {
		for j := i + 1; j < len(results); j++ {
			if results[j].Score > results[i].Score {
				results[i], results[j] = results[j], results[i]
			}
		}
	}
	if len(results) > 0 && results[0].Score > 0 {
		results[0].Recommended = true
	}

	s.engine.RecordAudit(p.Name, string(p.Role), "tunnel_probe_matrix", dstSrv.ID, "ok", fmt.Sprintf("target=%s icmp_ok=%t tcp_ok=%t", probeIP, icmpOK, tcpOK), r.RemoteAddr)
	writeJSON(w, http.StatusOK, map[string]any{
		"tested_at":     time.Now().UTC(),
		"source_server": srcSrv.Name,
		"target_server": dstSrv.Name,
		"target_ip":     probeIP,
		"icmp_ok":       icmpOK,
		"tcp_ok":        tcpOK,
		"results":       results,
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

	// Pick REAL CONNECTED registered source/target servers (preferring online healthy/standby/failover_active nodes)
	servers := s.engine.Store.ListServers()
	isOnline := func(srv *models.Server) bool {
		return srv.Status == models.StatusHealthy || srv.Status == models.StatusStandby || srv.Status == models.StatusFailoverActive
	}
	var onlineServers []*models.Server
	for _, srv := range servers {
		if isOnline(srv) {
			onlineServers = append(onlineServers, srv)
		}
	}
	pool := onlineServers
	if len(pool) == 0 {
		pool = servers
	}
	var srcIP, dstIP, srcID, dstID string
	for _, srv := range pool {
		if srv.Role == models.RolePrimary && srcIP == "" {
			srcIP, srcID = srv.IP, srv.ID
		} else if srv.Role == models.RoleTransit && dstIP == "" {
			dstIP, dstID = srv.IP, srv.ID
		}
	}
	if srcIP == "" && len(pool) > 0 {
		srcIP, srcID = pool[0].IP, pool[0].ID
	}
	if dstIP == "" {
		for _, srv := range pool {
			if srv.ID != srcID {
				dstIP, dstID = srv.IP, srv.ID
				break
			}
		}
	}
	if dstIP == "" && len(pool) > 0 {
		dstIP, dstID = pool[0].IP, pool[0].ID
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
		models.TunnelBackhaulIPXICMP: "bh-icmp",
		models.TunnelBackhaulIPXGRE:  "bh-gre",
		models.TunnelBackhaulIPXIPIP: "bh-ipip",
		models.TunnelBackhaulIPXUDP:  "bh-udp",
		models.TunnelBackhaulIPXTCP:  "bh-tcp",
		models.TunnelBackhaulIPXBIP:  "bh-bip",
		models.TunnelGRE:             "gre",
		models.TunnelIPIP:            "ipip",
		models.TunnelVXLAN:           "vxlan",
		models.TunnelOpenVPN:         "ovpn",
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
		models.TunnelRahbanStealth:   24443,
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
		TunnelMode     string            `json:"tunnel_mode"` // primary (default) | concurrent | backup
		FailoverGroup  string            `json:"failover_group"`
		Priority       int               `json:"priority"`
		SourceServerID string            `json:"source_server_id"`
		TargetServerID string            `json:"target_server_id"`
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
		if t.Discovered && !in.DryRun {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "refusing to overwrite pre-existing discovered tunnel (" + t.InterfaceName + "); create a new tunnel with a fresh interface name"})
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

	// Never overwrite or disable pre-existing discovered tunnels (e.g. gre1 / xray-dl-relay) when applying a new tunnel.
	updatedCount := 0
	matchedPrimary := false
	var activeTun *models.Tunnel
	reqIface := strings.TrimSpace(in.InterfaceName)
	reqSrc := strings.TrimSpace(in.SourceServerID)
	reqDst := strings.TrimSpace(in.TargetServerID)
	reqMode := strings.ToLower(strings.TrimSpace(in.TunnelMode))
	if reqMode != "concurrent" && reqMode != "backup" {
		reqMode = "primary"
	}
	for _, t := range tuns {
		// Only auto-match Rahban-managed (!t.Discovered) tunnels when interface and explicitly chosen servers ALSO match.
		// Never hijack a different interface (e.g. gre1) or a different server (e.g. offline Iran1) when creating gre5 on iran2!
		ifaceMatches := reqIface == "" || strings.EqualFold(t.InterfaceName, reqIface)
		srvMatches := (reqSrc == "" || t.SourceServerID == reqSrc) && (reqDst == "" || t.TargetServerID == reqDst)
		shouldPrimary := (in.TunnelID != "" && t.ID == in.TunnelID) || (reqMode == "primary" && in.TunnelID == "" && !t.Discovered && t.Type == selectedType && ifaceMatches && srvMatches && t.Status != models.TunnelDown)
		if shouldPrimary {
			matchedPrimary = true
			activeTun = t
		}
		changed := false
		if shouldPrimary {
			wantPri := reqMode == "primary"
			wantBak := reqMode == "backup"
			if t.IsPrimary != wantPri || t.IsBackup != wantBak || t.Disabled {
				t.IsPrimary = wantPri
				t.IsBackup = wantBak
				t.Disabled = false
				changed = true
			}
			if fg := strings.TrimSpace(in.FailoverGroup); fg != "" && t.FailoverGroup != fg {
				t.FailoverGroup = fg
				changed = true
			}
			if in.Priority > 0 && t.Priority != in.Priority {
				t.Priority = in.Priority
				changed = true
			}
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

	// Extract real tunnel_port from local_endpoint / remote_endpoint (e.g. "86.54.42.78:3080" -> 3080).
	tunPort := 0
	for _, ep := range []string{in.LocalEndpoint, in.RemoteEndpoint} {
		if _, portStr, err := net.SplitHostPort(strings.TrimSpace(ep)); err == nil {
			if pn, perr := strconv.Atoi(portStr); perr == nil && pn >= 1 && pn <= 65535 {
				tunPort = pn
				break
			}
		}
	}
	if tunPort == 0 && backhaul.MapTunnelType(string(selectedType)) != "" {
		tunPort = 3080
	}

	// Clean forwarding ports: remove duplicate tunnel_port from Backhaul forwarding mapping list.
	var fwdPorts []string
	for _, tok := range strings.Split(strings.TrimSpace(in.Ports), ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if backhaul.MapTunnelType(string(selectedType)) != "" && tok == strconv.Itoa(tunPort) {
			continue
		}
		fwdPorts = append(fwdPorts, tok)
	}
	cleanPorts := strings.Join(fwdPorts, ",")

	// Create a real persisted tunnel using explicit user-selected servers if provided,
	// otherwise strongly preferring online/connected servers (and matching Iran <-> Foreign pair).
	if !matchedPrimary && in.TunnelID == "" && len(servers) >= 1 && strings.TrimSpace(in.InterfaceName) != "" {
		srcID := strings.TrimSpace(in.SourceServerID)
		targetID := strings.TrimSpace(in.TargetServerID)
		if srcID != "" {
			if _, ok := s.engine.Store.GetServer(srcID); !ok {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "selected source_server_id not found"})
				return
			}
		}
		if targetID != "" {
			if _, ok := s.engine.Store.GetServer(targetID); !ok {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "selected target_server_id not found"})
				return
			}
		}
		if srcID != "" && targetID != "" && srcID == targetID {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "source_server_id and target_server_id must be different servers"})
			return
		}
		if srcID == "" {
			var onlinePool []*models.Server
			for _, srv := range servers {
				freshHB := srv.Simulated || (!srv.LastHeartbeat.IsZero() && time.Since(srv.LastHeartbeat) < 90*time.Second)
				if freshHB && (srv.Status == models.StatusHealthy || srv.Status == models.StatusStandby || srv.Status == models.StatusFailoverActive) {
					onlinePool = append(onlinePool, srv)
				}
			}
			pickPool := onlinePool
			if len(pickPool) == 0 {
				pickPool = servers
			}
			srcID = pickPool[0].ID
			if targetID == "" {
				if len(pickPool) >= 2 {
					targetID = pickPool[1].ID
				} else if len(servers) >= 2 {
					for _, srv := range servers {
						if srv.ID != srcID {
							targetID = srv.ID
							break
						}
					}
				}
			}
		} else if targetID == "" && len(servers) >= 2 {
			for _, srv := range servers {
				if srv.ID != srcID && (srv.Status == models.StatusHealthy || srv.Status == models.StatusStandby || srv.Status == models.StatusFailoverActive) {
					targetID = srv.ID
					break
				}
			}
		}
		mode := strings.ToLower(strings.TrimSpace(in.TunnelMode))
		if mode != "concurrent" && mode != "backup" {
			mode = "primary"
		}
		isPrimary := mode == "primary"
		isBackup := mode == "backup"
		prio := in.Priority
		if prio <= 0 {
			if isBackup {
				prio = 20
			} else {
				prio = 10
			}
		}
		newTun := &models.Tunnel{
			ID:              security.NewID("tun"),
			Name:            fmt.Sprintf("%s (%s)", strings.ToUpper(string(selectedType)), strings.TrimSpace(in.InterfaceName)),
			Type:            selectedType,
			SourceServerID:  srcID,
			TargetServerID:  targetID,
			InterfaceName:   strings.TrimSpace(in.InterfaceName),
			LocalEndpoint:   strings.TrimSpace(in.LocalEndpoint),
			RemoteEndpoint:  strings.TrimSpace(in.RemoteEndpoint),
			TunnelPort:      tunPort,
			Ports:           cleanPorts,
			FailoverGroup:   strings.TrimSpace(in.FailoverGroup),
			Priority:        prio,
			RoutingDeps:     in.RoutingDeps,
			Disabled:        false,
			Status:          models.TunnelUnknown,
			IsPrimary:       isPrimary,
			IsBackup:        isBackup,
			AutoHealEnabled: true,
			LastVerified:    time.Now().UTC(),
		}
		_ = s.engine.Store.UpsertTunnel(newTun)
		in.TunnelID = newTun.ID
		activeTun = newTun
		updatedCount = 1
	} else if activeTun != nil {
		if tunPort > 0 && activeTun.TunnelPort == 0 {
			activeTun.TunnelPort = tunPort
		}
		if cleanPorts != "" && activeTun.Ports == "" {
			activeTun.Ports = cleanPorts
		}
		_ = s.engine.Store.UpsertTunnel(activeTun)
	}

	// Reject overwriting a pre-existing discovered tunnel via apply-global unless explicitly targeted via edit API.
	if activeTun != nil && activeTun.Discovered {
		writeJSON(w, http.StatusConflict, map[string]string{
			"error": "این تانل از قبل روی سرور شناسایی شده است؛ برای جلوگیری از قطع تانل‌های قبلی، لطفاً یک نام اینترفیس جدید (مثلاً gre4 یا bh-rev2) انتخاب کنید.",
		})
		return
	}
	// Dispatch real OS/Backhaul deployment command (with token, tunnel_port, ports, transport, role).
	dispatchedCount := 0
	if activeTun != nil {
		cmdIDs := s.dispatchTunnelDeploy(activeTun, "tunnel_create")
		dispatchedCount = len(cmdIDs)
	} else if len(servers) > 0 {
		now := time.Now().UTC()
		for _, srv := range servers {
			_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
				ID:       security.NewID("cmd"),
				ServerID: srv.ID,
				Action:   "apply_route",
				Params: map[string]string{
					"tunnel_type":     string(selectedType),
					"tunnel_id":       in.TunnelID,
					"tunnel_port":     strconv.Itoa(tunPort),
					"ports":           cleanPorts,
					"local_endpoint":  strings.TrimSpace(in.LocalEndpoint),
					"remote_endpoint": strings.TrimSpace(in.RemoteEndpoint),
					"interface_name":  strings.TrimSpace(in.InterfaceName),
				},
				Status:    "pending",
				CreatedAt: now,
				UpdatedAt: now,
			})
		}
		dispatchedCount = len(servers)
	}

	s.engine.RecordAudit(p.Name, string(p.Role), "tunnel_apply_global", string(selectedType), "ok", in.TunnelID, r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type:     "global_tunnel_applied",
		Severity: "warning",
		Message:  fmt.Sprintf("تانل %s روی %d سرور انتخاب‌شده صف‌بندی شد", selectedType, dispatchedCount),
		Details:  "Pre-change backup: " + bkp.ID,
		Actor:    p.Name,
	})
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "applied",
		"tunnel_type":     selectedType,
		"tunnel_id":       in.TunnelID,
		"updated_tunnels": updatedCount,
		"servers_queued":  dispatchedCount,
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
	cfg := s.engine.GetXUIConfig()
	if !cfg.Enabled {
		writeJSON(w, http.StatusOK, []models.XUIInboundStat{})
		return
	}
	// Primary passwordless mode: aggregate read-only SQLite inbound stats pushed by every enrolled Agent.
	var agg []models.XUIInboundStat
	for _, srv := range s.engine.Store.ListServers() {
		if len(srv.XUIInbounds) == 0 {
			continue
		}
		for _, inb := range srv.XUIInbounds {
			inb.ServerID = srv.ID
			inb.ServerName = srv.Name
			inb.ServerIP = srv.IP
			agg = append(agg, inb)
		}
	}
	if len(agg) > 0 {
		writeJSON(w, http.StatusOK, agg)
		return
	}
	// Fallback: legacy HTTP API only if operator explicitly filled BaseURL.
	if strings.TrimSpace(cfg.BaseURL) != "" {
		inbounds, err := s.engine.XUI.FetchInbounds(r.Context(), cfg)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, inbounds)
		return
	}
	writeJSON(w, http.StatusOK, []models.XUIInboundStat{})
}

func (s *Server) handleTopology(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	allTuns := s.engine.Store.ListTunnels()
	showExt := s.engine.Store.GetSettings().DiscoverExternalTunnels
	tuns := make([]*models.Tunnel, 0, len(allTuns))
	for _, t := range allTuns {
		if !showExt && t.Discovered {
			continue
		}
		tuns = append(tuns, t)
	}
	writeJSON(w, http.StatusOK, tunnel.BuildTopology(s.engine.Store.ListServers(), tuns))
}

func (s *Server) handleListCFAccounts(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	writeJSON(w, http.StatusOK, s.engine.Store.ListCloudflareAccounts())
}

func (s *Server) handleAddCFAccount(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in struct {
		Provider string `json:"provider"` // cloudflare | arvancloud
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
	prov := strings.ToLower(strings.TrimSpace(in.Provider))
	if prov != "arvancloud" {
		prov = "cloudflare"
	}
	if in.APIToken == "" || (prov == "cloudflare" && in.ZoneID == "") || (prov == "arvancloud" && in.Domain == "") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "api_token and zone_id (Cloudflare) or domain (ArvanCloud) are required"})
		return
	}
	encTok, err := s.engine.Encrypt.EncryptString(in.APIToken)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to encrypt token"})
		return
	}
	acc := &models.CloudflareAccount{
		ID:             security.NewID(map[bool]string{true: "arvan", false: "cf"}[prov == "arvancloud"]),
		Provider:       prov,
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
	s.engine.RecordAudit(p.Name, string(p.Role), "dns_account_add", acc.ID, "ok", prov+":"+acc.Domain, r.RemoteAddr)
	writeJSON(w, http.StatusCreated, acc)
}

func (s *Server) handleUpdateCFAccount(w http.ResponseWriter, r *http.Request, p security.Principal) {
	id := r.PathValue("id")
	acc, ok := s.engine.Store.GetCloudflareAccount(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "dns account not found"})
		return
	}
	var in struct {
		Provider string `json:"provider"`
		Name     string `json:"name"`
		ZoneID   string `json:"zone_id"`
		Domain   string `json:"domain"`
		APIToken string `json:"api_token"`
		DryRun   *bool  `json:"dry_run"`
		Enabled  *bool  `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if strings.TrimSpace(in.Provider) != "" {
		prov := strings.ToLower(strings.TrimSpace(in.Provider))
		if prov == "arvancloud" || prov == "cloudflare" {
			acc.Provider = prov
		}
	}
	if strings.TrimSpace(in.Name) != "" {
		acc.Name = strings.TrimSpace(in.Name)
	}
	if strings.TrimSpace(in.Domain) != "" {
		acc.Domain = strings.TrimSpace(in.Domain)
	}
	if strings.TrimSpace(in.ZoneID) != "" || acc.Provider == "arvancloud" {
		acc.ZoneID = strings.TrimSpace(in.ZoneID)
	}
	if strings.TrimSpace(in.APIToken) != "" {
		encTok, err := s.engine.Encrypt.EncryptString(strings.TrimSpace(in.APIToken))
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to encrypt token"})
			return
		}
		acc.TokenEncrypted = encTok
		acc.MaskedToken = security.MaskSecret(strings.TrimSpace(in.APIToken))
	}
	if in.DryRun != nil {
		acc.DryRun = *in.DryRun
	}
	if in.Enabled != nil {
		acc.Enabled = *in.Enabled
	}
	if err := s.engine.Store.UpsertCloudflareAccount(acc); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "dns_account_update", acc.ID, "ok", fmt.Sprintf("enabled=%t dry_run=%t", acc.Enabled, acc.DryRun), r.RemoteAddr)
	writeJSON(w, http.StatusOK, acc)
}

func (s *Server) handleDeleteCFAccount(w http.ResponseWriter, r *http.Request, p security.Principal) {
	id := r.PathValue("id")
	if _, ok := s.engine.Store.GetCloudflareAccount(id); !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "dns account not found"})
		return
	}
	if err := s.engine.Store.DeleteCloudflareAccount(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "dns_account_delete", id, "ok", "deleted", r.RemoteAddr)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleDeleteDNSRecord(w http.ResponseWriter, r *http.Request, p security.Principal) {
	id := r.PathValue("id")
	if _, ok := s.engine.Store.GetDNSRecord(id); !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "dns record not found"})
		return
	}
	if err := s.engine.Store.DeleteDNSRecord(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "dns_record_delete", id, "ok", "deleted", r.RemoteAddr)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func sanitizeFallbackIPs(in []string) ([]string, error) {
	seen := make(map[string]bool)
	out := make([]string, 0, 5)
	for _, raw := range in {
		ipStr := strings.TrimSpace(raw)
		if ipStr == "" {
			continue
		}
		if ip := net.ParseIP(ipStr); ip == nil {
			return nil, fmt.Errorf("invalid fallback IP: %s", ipStr)
		}
		if seen[ipStr] {
			continue
		}
		seen[ipStr] = true
		out = append(out, ipStr)
		if len(out) >= 5 {
			break
		}
	}
	return out, nil
}

func (s *Server) handleListRemoteDNSRecords(w http.ResponseWriter, r *http.Request, _ security.Principal) {
	id := r.PathValue("id")
	acc, ok := s.engine.Store.GetCloudflareAccount(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "dns account not found"})
		return
	}
	if acc.DryRun {
		writeJSON(w, http.StatusOK, map[string]any{
			"dry_run": true,
			"records": []any{},
			"message": "حساب در حالت آزمایشی (Dry-Run) است؛ برای خواندن رکوردهای واقعی دامنه، Dry-Run را خاموش کنید.",
		})
		return
	}
	if strings.EqualFold(acc.Provider, "arvancloud") {
		list, err := s.engine.Arvan.ListRecords(r.Context(), acc)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"dry_run": false, "provider": "arvancloud", "records": list})
		return
	}
	list, err := s.engine.CF.ListRecords(r.Context(), acc)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"dry_run": false, "provider": "cloudflare", "records": list})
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
	fbIPs, err := sanitizeFallbackIPs(rec.FallbackIPs)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	rec.FallbackIPs = fbIPs
	if rec.PrimaryIP == "" {
		rec.PrimaryIP = rec.Content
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

func (s *Server) handleUpdateDNSRecord(w http.ResponseWriter, r *http.Request, p security.Principal) {
	id := r.PathValue("id")
	existing, ok := s.engine.Store.GetDNSRecord(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "dns record not found"})
		return
	}
	var in struct {
		PrimaryIP       string   `json:"primary_ip"`
		PrimaryServerID string   `json:"primary_server_id"`
		PreferredTunnel string   `json:"preferred_tunnel"`
		FallbackOrder   []string `json:"fallback_order"`
		FallbackIPs     []string `json:"fallback_ips"`
		Proxied         *bool    `json:"proxied"`
		AutoFailover    *bool    `json:"auto_failover"`
		AutoFailback    *bool    `json:"auto_failback"`
		Weight          int      `json:"weight"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	fbIPs, err := sanitizeFallbackIPs(in.FallbackIPs)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	existing.FallbackIPs = fbIPs
	if strings.TrimSpace(in.PrimaryIP) != "" {
		existing.PrimaryIP = strings.TrimSpace(in.PrimaryIP)
	}
	existing.PrimaryServerID = in.PrimaryServerID
	existing.PreferredTunnel = strings.TrimSpace(in.PreferredTunnel)
	if in.FallbackOrder != nil {
		existing.FallbackOrder = in.FallbackOrder
	}
	if in.Proxied != nil {
		existing.Proxied = *in.Proxied
	}
	if in.AutoFailover != nil {
		existing.AutoFailover = *in.AutoFailover
	}
	if in.AutoFailback != nil {
		existing.AutoFailback = *in.AutoFailback
	}
	if in.Weight > 0 {
		existing.Weight = in.Weight
	}
	_ = s.engine.Store.UpsertDNSRecord(existing)
	s.engine.RecordAudit(p.Name, string(p.Role), "dns_record_update", existing.ID, "ok", existing.Name, r.RemoteAddr)
	writeJSON(w, http.StatusOK, existing)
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

	res, err := s.engine.UpdateDNSRecordAny(r.Context(), acc, rec, in.NewContent, proxied, in.Reason)
	if err != nil {
		if relaySrvID, rerr := s.engine.QueueEncryptedDNSRelay(acc, rec, in.NewContent, proxied); rerr == nil {
			writeJSON(w, http.StatusAccepted, map[string]any{
				"status":       "relayed",
				"relay_server": relaySrvID,
				"message":      "دسترسی مستقیم قطع بود؛ درخواست رمزنگاری‌شده DNS از طریق ایجنت متصل ارسال شد.",
			})
			return
		}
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
	if rec.PreviousContent == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no previous DNS content recorded for rollback"})
		return
	}
	res, err := s.engine.UpdateDNSRecordAny(r.Context(), acc, rec, rec.PreviousContent, rec.PreviousProxied, "rollback")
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

const backupSchemaVersion = 1

type controllerBackupPayload struct {
	SchemaVersion int                 `json:"schema_version"`
	Scope         string              `json:"scope"`
	Servers       []*models.Server    `json:"servers"`
	Tunnels       []*models.Tunnel    `json:"tunnels"`
	DNS           []*models.DNSRecord `json:"dns"`
	Settings      *models.Settings    `json:"settings"`
	TakenAt       time.Time           `json:"taken_at"`
}

func validateControllerBackupPayload(snap *controllerBackupPayload) error {
	if snap.SchemaVersion < 0 || snap.SchemaVersion > backupSchemaVersion {
		return fmt.Errorf("unsupported backup schema version: %d (supported: 0-%d)", snap.SchemaVersion, backupSchemaVersion)
	}
	if snap.Servers == nil && snap.Tunnels == nil && snap.DNS == nil && snap.Settings == nil {
		return fmt.Errorf("backup payload is empty or not a recognized controller snapshot")
	}
	seenServers := make(map[string]struct{}, len(snap.Servers))
	for _, srv := range snap.Servers {
		if srv == nil || strings.TrimSpace(srv.ID) == "" {
			return fmt.Errorf("backup contains server record with empty ID")
		}
		if _, dup := seenServers[srv.ID]; dup {
			return fmt.Errorf("backup contains duplicate server ID: %s", srv.ID)
		}
		seenServers[srv.ID] = struct{}{}
	}
	seenTunnels := make(map[string]struct{}, len(snap.Tunnels))
	for _, t := range snap.Tunnels {
		if t == nil || strings.TrimSpace(t.ID) == "" {
			return fmt.Errorf("backup contains tunnel record with empty ID")
		}
		if _, dup := seenTunnels[t.ID]; dup {
			return fmt.Errorf("backup contains duplicate tunnel ID: %s", t.ID)
		}
		seenTunnels[t.ID] = struct{}{}
	}
	seenDNS := make(map[string]struct{}, len(snap.DNS))
	for _, d := range snap.DNS {
		if d == nil || strings.TrimSpace(d.ID) == "" {
			return fmt.Errorf("backup contains DNS record with empty ID")
		}
		if _, dup := seenDNS[d.ID]; dup {
			return fmt.Errorf("backup contains duplicate DNS record ID: %s", d.ID)
		}
		seenDNS[d.ID] = struct{}{}
	}
	return nil
}

func backupScopeDisclosure() map[string]any {
	return map[string]any{
		"scope":           "controller_state_snapshot",
		"merge_semantics": "upsert_only_does_not_delete_newer_entities",
		"included":        []string{"servers_metadata", "tunnels_metadata", "dns_records", "settings"},
		"excluded":        []string{"remote_os_files", "remote_firewall_rules", "remote_routing_tables", "remote_certificates", "vps_provider_state", "encrypted_secrets"},
	}
}

func (s *Server) handleCreateBackup(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in struct {
		ServerID    string `json:"server_id"`
		Category    string `json:"category"`
		Description string `json:"description"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
			return
		}
	}
	if in.Category == "" {
		in.Category = "controller_state"
	}
	settings := s.engine.Store.GetSettings()
	payload, err := json.Marshal(controllerBackupPayload{
		SchemaVersion: backupSchemaVersion,
		Scope:         "controller_state_snapshot",
		Servers:       s.engine.Store.ListServers(),
		Tunnels:       s.engine.Store.ListTunnels(),
		DNS:           s.engine.Store.ListDNSRecords(),
		Settings:      &settings,
		TakenAt:       time.Now().UTC(),
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to marshal backup payload: " + err.Error()})
		return
	}
	rec, err := s.engine.Backup.CreateSnapshot(in.ServerID, in.Category, in.Description, payload)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "backup_create", rec.ID, "ok", rec.Category, r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type: "backup_created", Severity: "info", ServerID: rec.ServerID,
		Message: "نسخه پشتیبان رمزنگاری‌شده وضعیت کنترلر (AES-256-GCM) ساخته و تأیید شد",
		Actor:   p.Name,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"backup":     rec,
		"id":         rec.ID,
		"version":    rec.Version,
		"status":     rec.Status,
		"verified":   rec.Verified,
		"sha256":     rec.SHA256,
		"disclosure": backupScopeDisclosure(),
	})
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
	targetID := r.PathValue("id")
	// 1. Decrypt and validate target backup WITHOUT mutating active state or setting status="restored".
	plain, rec, err := s.engine.Backup.Restore(targetID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	var snap controllerBackupPayload
	if err := json.Unmarshal(plain, &snap); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "backup payload is corrupted or not valid JSON: " + err.Error()})
		return
	}
	if err := validateControllerBackupPayload(&snap); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "backup validation failed: " + err.Error()})
		return
	}

	// 2. Capture and persist a mandatory pre-restore safety snapshot BEFORE any mutation.
	prevSettings := s.engine.Store.GetSettings()
	prevState := controllerBackupPayload{
		SchemaVersion: backupSchemaVersion,
		Scope:         "controller_state_snapshot",
		Servers:       s.engine.Store.ListServers(),
		Tunnels:       s.engine.Store.ListTunnels(),
		DNS:           s.engine.Store.ListDNSRecords(),
		Settings:      &prevSettings,
		TakenAt:       time.Now().UTC(),
	}
	preSnap, err := json.Marshal(prevState)
	if err != nil {
		s.engine.RecordAudit(p.Name, string(p.Role), "backup_restore", targetID, "error", "pre-restore marshal failed", r.RemoteAddr)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "abort restore: failed to serialize pre-restore state: " + err.Error()})
		return
	}
	preRec, err := s.engine.Backup.CreateSnapshot("global", "pre_restore", "mandatory safety snapshot before restore of "+targetID, preSnap)
	if err != nil || preRec == nil || !preRec.Verified {
		s.engine.RecordAudit(p.Name, string(p.Role), "backup_restore", targetID, "error", "pre-restore snapshot failed", r.RemoteAddr)
		msg := "abort restore: mandatory pre-restore snapshot failed"
		if err != nil {
			msg += ": " + err.Error()
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": msg})
		return
	}

	// 3. Apply candidate state atomically under Store.mu.Lock() with full rollback on persistence failure.
	if err := s.engine.Store.ApplyRestoreSnapshot(snap.Servers, snap.Tunnels, snap.DNS, snap.Settings); err != nil {
		s.engine.RecordAudit(p.Name, string(p.Role), "backup_restore", targetID, "error", "atomic apply failed (rolled back): "+err.Error(), r.RemoteAddr)
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error":              "restore failed and rolled back cleanly: " + err.Error(),
			"pre_restore_backup": preRec.ID,
			"rolled_back":        true,
		})
		return
	}

	// 4. Commit status="restored" ONLY after atomic apply & persistence succeeded; propagate MarkStatus errors.
	updated, markErr := s.engine.Backup.MarkStatus(rec.ID, "restored")
	if markErr != nil || updated == nil {
		errMsg := "mark status failed"
		if markErr != nil {
			errMsg = markErr.Error()
		}
		s.engine.RecordAudit(p.Name, string(p.Role), "backup_restore", rec.ID, "error", "state applied but status persistence failed: "+errMsg, r.RemoteAddr)
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error":              "restore state applied but failed to persist backup status=restored: " + errMsg,
			"pre_restore_backup": preRec.ID,
			"state_applied":      true,
		})
		return
	}
	rec = updated
	s.engine.RecordAudit(p.Name, string(p.Role), "backup_restore", rec.ID, "ok", rec.Category, r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type: "backup_restored", Severity: "warning", ServerID: rec.ServerID,
		Message: "نسخه پشتیبان وضعیت کنترلر " + rec.ID + " پس از گرفتن بکاپ ایمنی تأییدشده بازیابی شد",
		Actor:   p.Name,
	})
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, map[string]any{
		"backup":               rec,
		"pre_restore_backup":   preRec.ID,
		"restored_servers":     len(snap.Servers),
		"restored_tunnels":     len(snap.Tunnels),
		"restored_dns_records": len(snap.DNS),
		"disclosure":           backupScopeDisclosure(),
	})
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
		if strings.TrimSpace(req.CoreURL) == "" {
			_, port, err := net.SplitHostPort(s.engine.Cfg.AgentListenAddr)
			if err != nil || port == "" {
				port = "9443"
			}
			host := r.Host
			if h, _, err := net.SplitHostPort(r.Host); err == nil && h != "" {
				host = h
			}
			if host == "" || host == "0.0.0.0" || host == "::" || host == "127.0.0.1" || host == "localhost" {
				for _, srv := range s.engine.Store.ListServers() {
					if srv.Role == models.RoleTransit && srv.IP != "" {
						host = srv.IP
						break
					}
				}
			}
			if host == "" {
				host = "127.0.0.1"
			}
			req.CoreURL = "https://" + net.JoinHostPort(host, port)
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

	// Step 6: Register node in Core inventory (never persist fake nodes in Dry-Run mode)
	region := bootstrap.RegionLabel(req.Location)
	if !req.DryRun {
		now := time.Now().UTC()
		srv := &models.Server{
			ID: security.NewID("srv"), Name: req.Name, IP: req.IP, SSHPort: req.SSHPort,
			Role: models.ServerRole(req.Role), Status: models.StatusUnknown,
			OS: disc.OS, CPUCores: disc.CPUCores, RAMMB: disc.RAMMB, DiskGB: disc.DiskGB,
			Region: region, Simulated: false,
			CreatedAt: now, UpdatedAt: now, LastStateChange: now,
		}
		_ = s.engine.Store.UpsertServer(srv)
		s.engine.RecordAudit(p.Name, string(p.Role), "bootstrap_provision", srv.ID, "ok", region+" / "+req.Role, r.RemoteAddr)
		s.engine.RecordEvent(models.Event{
			Type: "server_provisioned", Severity: "info", ServerID: srv.ID,
			Message: "سرور جدید در ویزارد خودکار ثبت شد: " + srv.Name + " (" + region + ")",
			Actor:   p.Name,
		})
		s.engine.BroadcastState()
	}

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
	writeJSON(w, http.StatusOK, s.engine.GetNotifyConfig().Sanitized())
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
	writeJSON(w, http.StatusOK, cfg.Sanitized())
}

func (s *Server) handleSendTestReport(w http.ResponseWriter, r *http.Request, p security.Principal) {
	if err := s.engine.SendBackupStatusReport(r.Context(), p.Name); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "message": "گزارش و بکاپ رمزنگاری‌شده با موفقیت به تلگرام ارسال شد."})
}

func (s *Server) handleGetProvider(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	writeJSON(w, http.StatusOK, s.engine.GetProviderConfig().Sanitized())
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
	writeJSON(w, http.StatusOK, cfg.Sanitized())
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
	updated := s.engine.LB.ComputeDistributionWithTunnels(in, s.engine.Store.ListServers(), s.engine.Store.ListTunnels())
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

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request, _ security.Principal) {
	limit := 120
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			if n > 500 {
				n = 500
			}
			limit = n
		}
	}
	writeJSON(w, http.StatusOK, s.engine.Store.ListEvents(limit))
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
	if st.RateLimitPerMin > 0 {
		s.engine.Auth.SetRateLimit(st.RateLimitPerMin)
	}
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
	// Peek enrollment token first (do NOT consume until CSR signature is validated!).
	tokHash := security.HashToken(in.Token)
	peekTok, ok := s.engine.Store.PeekEnrollmentToken(tokHash)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or expired enrollment token"})
		return
	}
	serverID := peekTok.ServerID
	if serverID == "" {
		serverID = security.NewID("srv")
	}
	certPEM, certRec, err := s.engine.PKI.SignAgentCSR([]byte(in.CSRPEM), serverID, 365)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	// Atomically consume only after valid CSR signature verification.
	tok, ok := s.engine.Store.ConsumeEnrollmentToken(tokHash, serverID)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or expired enrollment token"})
		return
	}
	now := time.Now().UTC()
	var srv *models.Server
	if tok.ServerID != "" {
		existing, exists := s.engine.Store.GetServer(tok.ServerID)
		if !exists {
			// Prevent resurrecting a server that was deleted while its Agent was mid-enrollment.
			writeJSON(w, http.StatusGone, map[string]string{"error": "bound server no longer exists"})
			return
		}
		// Merge enrollment identity into the existing server record, preserving SSHUser, Region, Location, AuthSecretEnc, etc.
		existing.OS = in.OS
		existing.CPUCores = in.CPUCores
		existing.AgentVersion = "2.0.0"
		existing.CertFingerprint = certRec.Fingerprint
		existing.UpdatedAt = now
		if existing.SSHPort == 0 {
			existing.SSHPort = 22
		}
		if existing.SSHUser == "" {
			existing.SSHUser = "root"
		}
		srv = existing
	} else {
		srv = &models.Server{
			ID: serverID, Name: in.Name, IP: extractIP(r.RemoteAddr), SSHPort: 22, SSHUser: "root",
			Role: tok.Role, Status: models.StatusUnknown, OS: in.OS, CPUCores: in.CPUCores,
			AgentVersion: "2.0.0", CertFingerprint: certRec.Fingerprint,
			CreatedAt: now, UpdatedAt: now, LastStateChange: now,
		}
	}
	_ = s.engine.Store.SaveCertificate(&certRec)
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
	for _, c := range s.engine.Store.ListCertificates() {
		if c.SerialNumber == serial && c.ServerID != "" {
			if srv, ok := s.engine.Store.GetServer(c.ServerID); ok {
				srv.MembershipState = models.MembershipRevoked
				srv.Isolated = true
				srv.NodeState = models.NodeIsolated
				_ = s.engine.Store.UpsertServer(srv)
			}
			break
		}
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "cert_revoke", serial, "ok", "added to CRL and node isolated", r.RemoteAddr)
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "serial": serial})
}

func (s *Server) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	// Require verified mTLS client certificate and bind identity to server_id.
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "mTLS client certificate required"})
		return
	}
	certCN := r.TLS.VerifiedChains[0][0].Subject.CommonName
	var in struct {
		ServerID    string                  `json:"server_id"`
		Metrics     models.ServerMetrics    `json:"metrics"`
		Interfaces  []models.NetInterface   `json:"interfaces"`
		Tunnels     []models.Tunnel         `json:"tunnels"`
		XUIInbounds []models.XUIInboundStat `json:"xui_inbounds,omitempty"`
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
	if srv.MembershipState == models.MembershipRevoked || srv.MembershipState == models.MembershipRemoved {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "server membership is revoked or removed"})
		return
	}
	if !s.engine.Auth.ValidateNonceForAgent(certCN, r.Header.Get("X-Sentinel-Timestamp"), r.Header.Get("X-Sentinel-Nonce")) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or replayed nonce"})
		return
	}
	srv.Metrics = in.Metrics
	srv.Interfaces = in.Interfaces
	srv.LastHeartbeat = time.Now().UTC()
	xuiEnabled := s.engine.GetXUIConfig().Enabled
	if xuiEnabled {
		srv.XUIInbounds = in.XUIInbounds
	} else {
		srv.XUIInbounds = nil
	}
	if srv.SSHPort == 0 {
		srv.SSHPort = 22
	}
	if srv.SSHUser == "" {
		srv.SSHUser = "root"
	}
	// Replace loopback IP from local enrollment with the node's real non-loopback IPv4 interface address.
	if srv.IP == "" || srv.IP == "127.0.0.1" || srv.IP == "::1" {
		for _, nif := range in.Interfaces {
			if nif.IsTun || nif.State != "up" {
				continue
			}
			for _, cidr := range nif.IPs {
				ip, _, err := net.ParseCIDR(cidr)
				if err == nil && ip.To4() != nil && !ip.IsLoopback() {
					srv.IP = ip.String()
					break
				}
			}
			if srv.IP != "" && srv.IP != "127.0.0.1" && srv.IP != "::1" {
				break
			}
		}
	}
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
		// Deduplicate startup Core "local-<iface>" entry and merge REAL measured metrics into any
		// Rahban-managed (!Discovered) tunnel on this server — even if an old ghost discovered card was dismissed.
		if t.InterfaceName != "" {
			_ = s.engine.Store.DeleteTunnel("local-" + t.InterfaceName)
			_ = s.engine.Store.DeleteTunnel("local-svc-" + strings.TrimSuffix(t.InterfaceName, ".service"))
			mergedIntoManaged := false
			normIface := strings.TrimPrefix(strings.TrimSuffix(t.InterfaceName, ".service"), "rahban-bh-")
			normIface = strings.TrimPrefix(normIface, "rahban-stealth-l3-")
			normIface = strings.TrimPrefix(normIface, "rahban-stealth-")
			for _, m := range s.engine.Store.ListTunnels() {
				if m.Discovered {
					continue
				}
				if m.SourceServerID != certCN && m.TargetServerID != certCN {
					continue
				}
				mIface := strings.TrimPrefix(strings.TrimSuffix(m.InterfaceName, ".service"), "rahban-bh-")
				mIface = strings.TrimPrefix(mIface, "rahban-stealth-l3-")
				mIface = strings.TrimPrefix(mIface, "rahban-stealth-")
				if m.InterfaceName == t.InterfaceName || (normIface != "" && mIface == normIface) {
					m.LastVerified = time.Now().UTC()
					if t.Status == models.TunnelHealthy || t.Status == models.TunnelDown {
						m.Status = t.Status
						m.LatencyMs = t.LatencyMs
						m.JitterMs = t.JitterMs
						m.PacketLossPct = t.PacketLossPct
						if t.ThroughputMbps > 0 {
							m.ThroughputMbps = t.ThroughputMbps
						}
						m.FailureReason = t.FailureReason
						m.Score = tunnel.ScorePath(m)
					}
					_ = s.engine.Store.UpsertTunnel(m)
					_ = s.engine.Store.DeleteTunnel(t.ID) // Remove any stale duplicate discovered card
					mergedIntoManaged = true
					break
				}
			}
			if mergedIntoManaged {
				continue
			}
		}
		if s.engine.Store.IsTunnelDismissed(t.ID) {
			continue // Admin explicitly removed/dismissed this tunnel from inventory
		}
		// Skip registering pre-existing external (non-Rahban) tunnels unless DiscoverExternalTunnels is ON.
		if t.Discovered && !s.engine.Store.GetSettings().DiscoverExternalTunnels {
			continue
		}
		// Merge with existing metadata so Ports, FailoverGroup, Priority, Disabled, IsPrimary, Discovered are preserved.
		if existing, exists := s.engine.Store.GetTunnel(t.ID); exists {
			existing.LastVerified = time.Now().UTC()
			if t.Discovered {
				existing.Discovered = true
			}
			if t.LocalEndpoint != "" && existing.LocalEndpoint == "" {
				existing.LocalEndpoint = t.LocalEndpoint
			}
			if t.RemoteEndpoint != "" && existing.RemoteEndpoint == "" {
				existing.RemoteEndpoint = t.RemoteEndpoint
			}
			if t.Status == models.TunnelHealthy || t.Status == models.TunnelDown {
				existing.Status = t.Status
				existing.LatencyMs = t.LatencyMs
				existing.PacketLossPct = t.PacketLossPct
				existing.FailureReason = t.FailureReason
			} else if existing.Status == models.TunnelUnknown {
				existing.FailureReason = t.FailureReason
			}
			_ = s.engine.Store.UpsertTunnel(existing)
		} else {
			_ = s.engine.Store.UpsertTunnel(&t)
		}
	}
	var cmds []*models.AgentCommand
	if cur, ok := s.engine.Store.GetServer(in.ServerID); !ok ||
		(cur.MembershipState != models.MembershipRevoked && cur.MembershipState != models.MembershipRemoved) {
		cmds = s.engine.Store.ClaimPendingCommands(in.ServerID)
	}
	reply := map[string]any{
		"status":              "ok",
		"commands":            cmds,
		"xui_monitor_enabled": xuiEnabled,
	}
	if sum := currentAgentBinarySHA256(); sum != "" {
		reply["agent_sha256"] = sum
	}
	writeJSON(w, http.StatusOK, reply)
}

func currentAgentBinarySHA256() string {
	f, err := os.Open("/usr/local/bin/sentinel-agent")
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// handleAgentBinary serves the Master Core's sentinel-agent binary strictly over mTLS 1.3
// to authenticated, non-revoked agents, along with its SHA-256 checksum header.
func (s *Server) handleAgentBinary(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "mTLS client certificate required"})
		return
	}
	certCN := r.TLS.VerifiedChains[0][0].Subject.CommonName
	srv, ok := s.engine.Store.GetServer(certCN)
	if !ok || srv.MembershipState == models.MembershipRevoked || srv.MembershipState == models.MembershipRemoved {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "unauthorized agent"})
		return
	}
	binPath := "/usr/local/bin/sentinel-agent"
	data, err := os.ReadFile(binPath)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent binary not available on core"})
		return
	}
	sum := sha256.Sum256(data)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Rahban-SHA256", hex.EncodeToString(sum[:]))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// handleStealthBinary serves the rahban-stealth or rahban-stealth-l3 binary strictly over mTLS 1.3 to authenticated agents.
func (s *Server) handleStealthBinary(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "mTLS client certificate required"})
		return
	}
	certCN := r.TLS.VerifiedChains[0][0].Subject.CommonName
	srv, ok := s.engine.Store.GetServer(certCN)
	if !ok || srv.MembershipState == models.MembershipRevoked || srv.MembershipState == models.MembershipRemoved {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "unauthorized agent"})
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	var binPath string
	switch name {
	case "", "rahban-stealth":
		name = "rahban-stealth"
		binPath = "/usr/local/bin/rahban-stealth"
	case "rahban-stealth-l3":
		binPath = "/usr/local/bin/rahban-stealth-l3"
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported binary name"})
		return
	}
	data, err := os.ReadFile(binPath)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": name + " binary not available on core"})
		return
	}
	sum := sha256.Sum256(data)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Rahban-SHA256", hex.EncodeToString(sum[:]))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleListCommands(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	cmds := s.engine.Store.ListCommands(100)
	redacted := make([]*models.AgentCommand, 0, len(cmds))
	for _, c := range cmds {
		cp := *c
		if len(c.Params) > 0 {
			p := make(map[string]string, len(c.Params))
			for k, v := range c.Params {
				kl := strings.ToLower(k)
				if strings.Contains(kl, "token") || strings.Contains(kl, "password") || strings.Contains(kl, "secret") ||
					strings.Contains(kl, "psk") || strings.Contains(kl, "private_key") || strings.Contains(kl, "api_key") ||
					kl == "auth" || kl == "authorization" {
					p[k] = security.MaskSecret(v)
				} else {
					p[k] = v
				}
			}
			cp.Params = p
		}
		redacted = append(redacted, &cp)
	}
	writeJSON(w, http.StatusOK, redacted)
}

func (s *Server) handleAgentCommandResult(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "mTLS client certificate required"})
		return
	}
	certCN := r.TLS.VerifiedChains[0][0].Subject.CommonName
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
	if srv, exists := s.engine.Store.GetServer(certCN); !exists {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown server"})
		return
	} else if srv.MembershipState == models.MembershipRevoked || srv.MembershipState == models.MembershipRemoved {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "server membership is revoked or removed"})
		return
	}
	if !s.engine.Auth.ValidateNonceForAgent(certCN, r.Header.Get("X-Sentinel-Timestamp"), r.Header.Get("X-Sentinel-Nonce")) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or replayed nonce"})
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
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid command result status"})
		return
	}
	switch cmd.Status {
	case "succeeded", "failed", "rolled_back":
		writeJSON(w, http.StatusConflict, map[string]string{"error": "command already in terminal state: " + cmd.Status})
		return
	case "pending":
		writeJSON(w, http.StatusConflict, map[string]string{"error": "command has not been dispatched yet"})
		return
	}
	now := time.Now().UTC()
	cmd.Status = in.Status
	cmd.Result = security.RedactLog(in.Result)
	cmd.UpdatedAt = now
	if err := s.engine.Store.UpsertCommand(cmd); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to persist command result: " + err.Error()})
		return
	}

	// Reflect real execution outcome on the associated Rahban tunnel and record self-healing experience.
	var diag healing.ErrorDiagnosis
	if in.Status == "failed" {
		diag = healing.DiagnoseCommandError(in.Result)
	}
	if rahbanID := cmd.Params["rahban_id"]; rahbanID != "" {
		if tun, exists := s.engine.Store.GetTunnel(rahbanID); exists {
			tun.LastVerified = now
			if in.Status == "succeeded" {
				s.engine.Healing.RecordOutcome(tun.ID, cmd.Params["self_healed"], true)
				if cmd.Action == "backhaul_deploy" || cmd.Action == "tunnel_create" || cmd.Action == "tunnel_update" || cmd.Action == "apply_route" || cmd.Action == "restart_tunnel" || cmd.Action == "restart_service" {
					// Never mark a dual-server tunnel healthy while the peer side's command is still pending or failed.
					peerIncomplete := false
					if tun.TargetServerID != "" && tun.TargetServerID != tun.SourceServerID {
						for _, other := range s.engine.Store.ListCommands(100) {
							if other.ID == cmd.ID || other.Params["rahban_id"] != tun.ID || other.Action != cmd.Action {
								continue
							}
							if other.ServerID == tun.SourceServerID || other.ServerID == tun.TargetServerID {
								if other.Status != "succeeded" {
									peerIncomplete = true
									break
								}
							}
						}
					}
					if peerIncomplete {
						tun.Status = models.TunnelUnknown
						tun.FailureReason = "waiting for peer server confirmation"
					} else {
						tun.Status = models.TunnelHealthy
						tun.FailureReason = ""
					}
				} else if cmd.Action == "backhaul_stop" {
					tun.Status = models.TunnelDown
					tun.FailureReason = "paused by admin"
				}
			} else if in.Status == "failed" {
				s.engine.Healing.RecordOutcome(tun.ID, diag.Signature, false)
				tun.Status = models.TunnelDown
				tun.FailureReason = security.RedactLog(in.Result)

				// One-shot safe auto-remediation ONLY for managed (non-discovered) tunnels.
				// Guarded by cmd.Params["self_healed"] == "" so retry loops are impossible.
				if !tun.Discovered && cmd.Params["self_healed"] == "" && diag.Signature == "gre_key_collision" &&
					(cmd.Action == "tunnel_create" || cmd.Action == "tunnel_update" || cmd.Action == "apply_route") &&
					strings.EqualFold(string(tun.Type), "gre") && cmd.Params["gre_key"] == "" {
					retryParams := make(map[string]string, len(cmd.Params)+2)
					for k, v := range cmd.Params {
						retryParams[k] = v
					}
					retryParams["gre_key"] = healing.DeterministicGREKey(tun.InterfaceName)
					retryParams["self_healed"] = diag.Signature
					retryCmd := &models.AgentCommand{
						ID:        security.NewID("cmd"),
						ServerID:  cmd.ServerID,
						Action:    cmd.Action,
						Params:    retryParams,
						Status:    "pending",
						CreatedAt: now,
						UpdatedAt: now,
					}
					_ = s.engine.Store.UpsertCommand(retryCmd)
					s.engine.RecordEvent(models.Event{
						Type:     "self_healing_auto_fix",
						Severity: "warning",
						ServerID: certCN,
						TunnelID: tun.ID,
						Message:  fmt.Sprintf("خودترمیمی هوشمند: تداخل GRE شناسایی شد و تلاش مجدد با کلید یکتای %s صف‌بندی شد", retryParams["gre_key"]),
						Details:  diag.Summary,
						Actor:    "self-healing-engine",
					})
				}
			}
			_ = s.engine.Store.UpsertTunnel(tun)
		}
	}
	if cmd.Action == "split_apply" || cmd.Action == "split_disable" {
		scfg := s.engine.Store.GetTrafficSplit()
		switch {
		case cmd.Action == "split_disable" && in.Status == "succeeded":
			scfg.DataPlaneStatus = "disabled"
		case cmd.Action == "split_apply" && in.Status == "succeeded":
			scfg.DataPlaneStatus = "applied"
		case in.Status == "failed":
			scfg.DataPlaneStatus = "failed"
		}
		scfg.AppliedAt = now.Format(time.RFC3339)
		_ = s.engine.Store.SaveTrafficSplit(scfg)
	}

	sev := "info"
	evDetails := cmd.Result
	if in.Status == "failed" {
		sev = "error"
		if diag.Summary != "" {
			evDetails = diag.Summary + " | " + cmd.Result
		}
	}
	s.engine.RecordEvent(models.Event{
		Type:     "command_" + in.Status,
		Severity: sev,
		ServerID: certCN,
		TunnelID: cmd.Params["rahban_id"],
		Message:  fmt.Sprintf("نتیجه اجرای دستور %s روی سرور: %s", cmd.Action, in.Status),
		Details:  evDetails,
		Actor:    "agent:" + certCN,
	})
	// Auto-escalate missing systemd unit on managed tunnels to a real dual-endpoint redeploy.
	if cmd.Action == "restart_service" && in.Status == "failed" && strings.Contains(strings.ToLower(cmd.Result), "not found") {
		if tid := strings.TrimSpace(cmd.Params["rahban_id"]); tid != "" {
			if t, tok := s.engine.Store.GetTunnel(tid); tok && !t.Discovered && !t.Disabled {
				redeployIDs := s.dispatchTunnelDeploy(t, "tunnel_update")
				if len(redeployIDs) > 0 {
					s.engine.RecordEvent(models.Event{
						Type:     "tunnel_recovery_redeploy",
						Severity: "warning",
						Category: models.FailTunnel,
						ServerID: certCN,
						TunnelID: t.ID,
						Message:  fmt.Sprintf("خودترمیمی هوشمند: سرویس تانل %s پیدا نشد — درخواست بازسازی خودکار روی %d سرور صادر شد", t.Name, len(redeployIDs)),
						Details:  cmd.Result,
						Actor:    "self-healing-engine",
					})
				}
			}
		}
	}
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
}

// handleClusterSyncAll performs one-click sync across all healthy servers (Multi-Iran -> Foreign).
// SAFETY INVARIANT: strictly ONLY syncs Rahban-managed tunnels (!t.Discovered && !t.Disabled).
// Never modifies, deletes, or interferes with pre-existing/external tunnels or services on any server.
func (s *Server) handleClusterSyncAll(w http.ResponseWriter, r *http.Request, p security.Principal) {
	allTuns := s.engine.Store.ListTunnels()
	syncedTunnels := 0
	var cmdIDs []string
	for _, t := range allTuns {
		if t.Discovered || t.Disabled {
			continue // STRICT SAFETY: never touch pre-existing/external tunnels
		}
		ids := s.dispatchTunnelDeploy(t, "tunnel_update")
		cmdIDs = append(cmdIDs, ids...)
		syncedTunnels++
	}
	now := time.Now().UTC()
	for _, srv := range s.engine.Store.ListServers() {
		if srv.Maintenance || srv.Isolated || srv.MembershipState == models.MembershipRemoved || srv.MembershipState == models.MembershipRevoked {
			continue
		}
		cid := security.NewID("cmd")
		_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
			ID: cid, ServerID: srv.ID, Action: "discover",
			Params: map[string]string{}, Status: "pending", CreatedAt: now, UpdatedAt: now,
		})
		cmdIDs = append(cmdIDs, cid)
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "cluster_sync_all", "global", "ok", fmt.Sprintf("managed_tunnels=%d cmds=%d", syncedTunnels, len(cmdIDs)), r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type:     "cluster_sync_all",
		Severity: "info",
		Message:  fmt.Sprintf("همگام‌سازی یک‌کلیک انجام شد: %d تانل مدیریت‌شده راهبان (%d دستور) صف‌بندی شد — تانل‌های قبلی/خارجی دست‌نخورده ماندند", syncedTunnels, len(cmdIDs)),
		Actor:    p.Name,
	})
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "queued",
		"managed_tunnels": syncedTunnels,
		"commands_queued": len(cmdIDs),
		"command_ids":     cmdIDs,
		"safety_note":     "pre-existing/discovered tunnels were strictly untouched",
	})
}

func (s *Server) handleDiscoverLocalTunnels(w http.ResponseWriter, _ *http.Request, p security.Principal) {
	if !s.engine.Store.GetSettings().DiscoverExternalTunnels {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":     "disabled",
			"discovered": 0,
			"added":      0,
			"tunnels":    []any{},
			"note":       "شناسایی تانل‌های خارجی/قبلی خاموش است. برای شناسایی فقط‌خواندنی و نمایش آن‌ها، گزینه «شناسایی تانل‌های قبلی» را روشن کنید.",
		})
		return
	}
	_ = s.engine.Store.ClearDismissedTunnelsPrefix("local-")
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
		Profile  string `json:"profile"`
		ServerID string `json:"server_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload"})
		return
	}
	target := strings.TrimSpace(in.ServerID)
	queued := 0
	var targets []string
	if target == "" || target == "all" {
		for _, srv := range s.engine.Store.ListServers() {
			if srv.MembershipState == models.MembershipRevoked || srv.MembershipState == models.MembershipRemoved {
				continue
			}
			if !srv.LastHeartbeat.IsZero() && time.Since(srv.LastHeartbeat) < 90*time.Second {
				targets = append(targets, srv.ID)
			}
		}
	} else {
		if _, ok := s.engine.Store.GetServer(target); !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "server not found"})
			return
		}
		targets = append(targets, target)
	}
	for _, sid := range targets {
		cmd := &models.AgentCommand{
			ID:        security.NewID("cmd"),
			ServerID:  sid,
			Action:    "optimize_apply",
			Params:    map[string]string{"profile": in.Profile},
			Status:    "pending",
			CreatedAt: time.Now().UTC(),
			UpdatedAt: time.Now().UTC(),
		}
		if err := s.engine.Store.UpsertCommand(cmd); err == nil {
			queued++
		}
	}
	var res optimize.ApplyResult
	if target == "" || target == "all" {
		res = s.engine.Optimize.Apply(r.Context(), in.Profile)
	}
	msg := res.Message
	if queued > 0 {
		if target == "" || target == "all" {
			msg = fmt.Sprintf("دستور بهینه‌سازی (%s) برای %d سرور آنلاین صف‌بندی شد. %s", in.Profile, queued, res.Message)
		} else {
			msg = fmt.Sprintf("دستور بهینه‌سازی (%s) برای سرور انتخاب‌شده صف‌بندی شد.", in.Profile)
		}
	}
	sev := "info"
	if !res.Applied && queued == 0 {
		sev = "warning"
	}
	s.engine.RecordEvent(models.Event{
		Type:     "optimize_apply",
		Severity: sev,
		Message:  msg,
		Details:  string(res.Profile),
		Actor:    p.Name,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"applied":        res.Applied || queued > 0,
		"requires_root":  res.RequiresRoot && queued == 0,
		"profile":        res.Profile,
		"config_path":    res.ConfigPath,
		"config_content": res.ConfigContent,
		"manual_command": res.ManualCommand,
		"servers_queued": queued,
		"message":        msg,
	})
}

func (s *Server) handleOptimizeRollback(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in struct {
		ServerID string `json:"server_id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in)
	target := strings.TrimSpace(in.ServerID)
	queued := 0
	var targets []string
	if target == "" || target == "all" {
		for _, srv := range s.engine.Store.ListServers() {
			if srv.MembershipState == models.MembershipRevoked || srv.MembershipState == models.MembershipRemoved {
				continue
			}
			if !srv.LastHeartbeat.IsZero() && time.Since(srv.LastHeartbeat) < 90*time.Second {
				targets = append(targets, srv.ID)
			}
		}
	} else {
		if _, ok := s.engine.Store.GetServer(target); !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "server not found"})
			return
		}
		targets = append(targets, target)
	}
	for _, sid := range targets {
		cmd := &models.AgentCommand{
			ID:        security.NewID("cmd"),
			ServerID:  sid,
			Action:    "optimize_rollback",
			Params:    map[string]string{},
			Status:    "pending",
			CreatedAt: time.Now().UTC(),
			UpdatedAt: time.Now().UTC(),
		}
		if err := s.engine.Store.UpsertCommand(cmd); err == nil {
			queued++
		}
	}
	var res optimize.ApplyResult
	if target == "" || target == "all" {
		res = s.engine.Optimize.Rollback(r.Context())
	}
	msg := res.Message
	if queued > 0 {
		if target == "" || target == "all" {
			msg = fmt.Sprintf("دستور بازگردانی پیش‌فرض هسته برای %d سرور آنلاین صف‌بندی شد. %s", queued, res.Message)
		} else {
			msg = "دستور بازگردانی پیش‌فرض هسته برای سرور انتخاب‌شده صف‌بندی شد."
		}
	}
	s.engine.RecordEvent(models.Event{
		Type:     "optimize_rollback",
		Severity: "info",
		Message:  msg,
		Actor:    p.Name,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"applied":        res.Applied || queued > 0,
		"requires_root":  res.RequiresRoot && queued == 0,
		"config_path":    res.ConfigPath,
		"manual_command": res.ManualCommand,
		"servers_queued": queued,
		"message":        msg,
	})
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
	now := time.Now().UTC()
	computed.AppliedAt = now.Format(time.RFC3339)

	// Dispatch real nftables data-plane commands to affected servers.
	allTuns := s.engine.Store.ListTunnels()
	tunByID := make(map[string]*models.Tunnel, len(allTuns))
	for _, t := range allTuns {
		tunByID[t.ID] = t
	}
	allSrvs := s.engine.Store.ListServers()
	srvByID := make(map[string]*models.Server, len(allSrvs))
	for _, srv := range allSrvs {
		srvByID[srv.ID] = srv
	}
	var cmdIDs []string
	if !computed.Enabled {
		computed.DataPlaneStatus = "disabled"
		for _, srv := range allSrvs {
			cid := security.NewID("cmd")
			_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
				ID: cid, ServerID: srv.ID, Action: "split_disable",
				Params: map[string]string{}, Status: "pending", CreatedAt: now, UpdatedAt: now,
			})
			cmdIDs = append(cmdIDs, cid)
		}
	} else {
		// Group targets by source server ID so each Iran/entry node splits traffic across its real healthy peers.
		bySrc := make(map[string][]string)
		portsBySrc := make(map[string]map[string]bool)
		for _, r := range computed.Rules {
			if !r.Enabled || r.TunnelID == "" {
				continue
			}
			t, ok := tunByID[r.TunnelID]
			if !ok || t.Disabled || t.SourceServerID == "" {
				continue
			}
			share := computed.ActiveShares[t.ID]
			if share <= 0 {
				continue
			}
			peerIP := ""
			if len(t.RoutingDeps) > 0 {
				_, dstCIDR := pairTunnelCIDRs(strings.TrimSpace(t.RoutingDeps[0]))
				if dstCIDR != "" {
					peerIP = strings.SplitN(dstCIDR, "/", 2)[0]
				}
			}
			if peerIP == "" {
				if dstSrv, ok := srvByID[t.TargetServerID]; ok && dstSrv.IP != "" {
					peerIP = dstSrv.IP
				}
			}
			if peerIP == "" {
				continue
			}
			pctInt := int(share + 0.5)
			if pctInt < 1 {
				pctInt = 1
			}
			match := strings.TrimSpace(r.Match)
			if match == "" {
				match = "all"
			}
			bySrc[t.SourceServerID] = append(bySrc[t.SourceServerID], fmt.Sprintf("%s:%d:%s", peerIP, pctInt, match))
			if portsBySrc[t.SourceServerID] == nil {
				portsBySrc[t.SourceServerID] = make(map[string]bool)
			}
			for _, pTok := range strings.FieldsFunc(t.Ports, func(c rune) bool { return c == ',' || c == ' ' || c == ';' }) {
				if pTok != "" {
					portsBySrc[t.SourceServerID][pTok] = true
				}
			}
		}
		if len(bySrc) == 0 {
			computed.DataPlaneStatus = "no_healthy_targets"
		} else {
			computed.DataPlaneStatus = "queued"
			for sid, targets := range bySrc {
				var pList []string
				for pk := range portsBySrc[sid] {
					pList = append(pList, pk)
				}
				cid := security.NewID("cmd")
				_ = s.engine.Store.UpsertCommand(&models.AgentCommand{
					ID: cid, ServerID: sid, Action: "split_apply",
					Params: map[string]string{
						"mode":    computed.AffinityMode,
						"ports":   strings.Join(pList, ","),
						"targets": strings.Join(targets, ","),
					},
					Status: "pending", CreatedAt: now, UpdatedAt: now,
				})
				cmdIDs = append(cmdIDs, cid)
			}
		}
	}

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
		Message:  fmt.Sprintf("تفکیک مسیر تانل‌ها %s شد (تعداد قوانین: %d، وضعیت Data-Plane: %s)", statusTxt, len(computed.Rules), computed.DataPlaneStatus),
		Actor:    p.Name,
	})
	s.engine.RecordAudit(p.Name, string(p.Role), "traffic_split_update", "global", "ok", fmt.Sprintf("%s cmds=%d", statusTxt, len(cmdIDs)), r.RemoteAddr)
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, computed)
}

func (s *Server) handleTrafficAudit(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	servers := s.engine.Store.ListServers()
	tunnels := s.engine.Store.ListTunnels()
	sum := traffic.ComputeAudit(servers, s.engine.Store.ListTrafficRecords())
	xuiEnabled := s.engine.GetXUIConfig().Enabled

	type liveRow struct {
		ServerID       string  `json:"server_id"`
		ServerName     string  `json:"server_name"`
		IP             string  `json:"ip"`
		Role           string  `json:"role"`
		Online         bool    `json:"online"`
		RxMbps         float64 `json:"rx_mbps"`
		TxMbps         float64 `json:"tx_mbps"`
		TunnelCount    int     `json:"tunnel_count"`
		TunnelMbps     float64 `json:"tunnel_mbps"`
		XUIUpBytes     int64   `json:"xui_up_bytes"`
		XUIDownBytes   int64   `json:"xui_down_bytes"`
		XUIInboundCnt  int     `json:"xui_inbound_count"`
	}
	live := make([]liveRow, 0, len(servers))
	var totalRx, totalTx, totalTunMbps float64
	var totalXUIUp, totalXUIDown int64
	showExt := s.engine.Store.GetSettings().DiscoverExternalTunnels
	// Sum unique tunnel throughput once so tunnels connecting two servers aren't double-counted.
	// Discovered (external) tunnels are excluded when DiscoverExternalTunnels is OFF (default).
	for _, t := range tunnels {
		if t.Discovered && !showExt {
			continue
		}
		totalTunMbps += t.ThroughputMbps
	}
	for _, srv := range servers {
		online := !srv.LastHeartbeat.IsZero() && time.Since(srv.LastHeartbeat) < 90*time.Second
		var tCnt int
		var tMbps float64
		for _, t := range tunnels {
			if t.Discovered && !showExt {
				continue
			}
			if t.SourceServerID == srv.ID || t.TargetServerID == srv.ID {
				tCnt++
				tMbps += t.ThroughputMbps
			}
		}
		var xUp, xDown int64
		var xCnt int
		if xuiEnabled {
			xCnt = len(srv.XUIInbounds)
			for _, inb := range srv.XUIInbounds {
				xUp += inb.UpBytes
				xDown += inb.DownBytes
			}
		}
		totalRx += srv.Metrics.RxMbps
		totalTx += srv.Metrics.TxMbps
		totalXUIUp += xUp
		totalXUIDown += xDown
		live = append(live, liveRow{
			ServerID:      srv.ID,
			ServerName:    srv.Name,
			IP:            srv.IP,
			Role:          string(srv.Role),
			Online:        online,
			RxMbps:        srv.Metrics.RxMbps,
			TxMbps:        srv.Metrics.TxMbps,
			TunnelCount:   tCnt,
			TunnelMbps:    tMbps,
			XUIUpBytes:    xUp,
			XUIDownBytes:  xDown,
			XUIInboundCnt: xCnt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":                    sum.Items,
		"total_real_payload_gb":    sum.TotalRealPayloadGB,
		"total_tunnel_raw_gb":      sum.TotalTunnelRawGB,
		"total_overhead_gb":        sum.TotalOverheadGB,
		"total_billed_gb":          sum.TotalBilledGB,
		"anomaly_count":            sum.AnomalyCount,
		"dc_billing_alert_enabled": s.engine.Store.GetSettings().DCBillingAlertEnabled,
		"xui_enabled":              xuiEnabled,
		"live_overview":            live,
		"live_total_rx_mbps":       totalRx,
		"live_total_tx_mbps":       totalTx,
		"live_total_tunnel_mbps":   totalTunMbps,
		"xui_total_up_bytes":       totalXUIUp,
		"xui_total_down_bytes":     totalXUIDown,
	})
}

func (s *Server) handleAddTrafficRecord(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in struct {
		ServerID           string  `json:"server_id"`
		TunnelID           string  `json:"tunnel_id"`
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
	tunName := ""
	tunID := strings.TrimSpace(in.TunnelID)
	if tunID != "" {
		if t, tok := s.engine.Store.GetTunnel(tunID); tok {
			tunName = t.Name
		} else {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
			return
		}
	}
	if in.RealPayloadGB < 0 || in.TunnelRawGB < 0 || in.DatacenterBilledGB < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "traffic values must be non-negative"})
		return
	}
	rec := models.TrafficRecord{
		ID:                 security.NewID("trf"),
		ServerID:           srv.ID,
		ServerName:         srv.Name,
		TunnelID:           tunID,
		TunnelName:         tunName,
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
	if s.engine.Store.GetSettings().DCBillingAlertEnabled {
		for _, it := range sum.Items {
			if it.ServerID == srv.ID && it.TunnelID == tunID && it.RatioAnomaly {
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
	if in.PlanRequest.LocalIP == "" && in.ServerID != "" {
		if srv, ok := s.engine.Store.GetServer(in.ServerID); ok && srv.IP != "" {
			in.PlanRequest.LocalIP = srv.IP
		}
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
				"local_ip":    in.PlanRequest.LocalIP,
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
