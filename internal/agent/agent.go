package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sentinel/internal/config"
	"sentinel/internal/models"
	"sentinel/internal/security"
	"sentinel/internal/tunnel"
)

// Agent is the lightweight node daemon that enrolls via mTLS, collects host metrics,
// discovers tunnels without modifying configs, and executes only allowlisted commands.
type Agent struct {
	cfg        config.AgentConfig
	httpClient *http.Client
	serverID   string
	xuiEnabled atomic.Bool
}

func New(cfg config.AgentConfig) (*Agent, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	a := &Agent{
		cfg: cfg,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
	_ = a.loadIdentity()
	activeStealthFetcher = a.fetchStealthBinary
	return a, nil
}

func (a *Agent) loadIdentity() error {
	idPath := filepath.Join(a.cfg.DataDir, "server.id")
	if b, err := os.ReadFile(idPath); err == nil {
		a.serverID = string(bytes.TrimSpace(b))
	}
	certPath := filepath.Join(a.cfg.DataDir, "agent.crt")
	keyPath := filepath.Join(a.cfg.DataDir, "agent.key")
	caPath := filepath.Join(a.cfg.DataDir, "ca.crt")
	if cert, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		pool := x509.NewCertPool()
		if caPEM, err := os.ReadFile(caPath); err == nil {
			pool.AppendCertsFromPEM(caPEM)
		}
		a.httpClient.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{cert},
				RootCAs:      pool,
			},
		}
	}
	return nil
}

// Enroll performs one-time secure CSR enrollment so the Agent private key never leaves the server.
func (a *Agent) Enroll(ctx context.Context) error {
	if a.cfg.EnrollmentToken == "" {
		return fmt.Errorf("SENTINEL_ENROLLMENT_TOKEN is required for initial enrollment")
	}
	keyPEM, csrPEM, err := security.GenerateECKeyAndCSR(a.cfg.ServerName)
	if err != nil {
		return err
	}
	payload := map[string]any{
		"token":     a.cfg.EnrollmentToken,
		"name":      a.cfg.ServerName,
		"role":      a.cfg.Role,
		"os":        runtime.GOOS + "/" + runtime.GOARCH,
		"cpu_cores": runtime.NumCPU(),
		"csr_pem":   string(csrPEM),
	}
	body, _ := json.Marshal(payload)

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: a.cfg.AllowInsecureDev,
			},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.CoreURL+"/api/v1/enrollment/register", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		return fmt.Errorf("enrollment failed with HTTP %d", resp.StatusCode)
	}
	var out struct {
		ServerID string `json:"server_id"`
		CertPEM  string `json:"cert_pem"`
		CAPEM    string `json:"ca_pem"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(a.cfg.DataDir, "agent.key"), keyPEM, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(a.cfg.DataDir, "agent.crt"), []byte(out.CertPEM), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(a.cfg.DataDir, "ca.crt"), []byte(out.CAPEM), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(a.cfg.DataDir, "server.id"), []byte(out.ServerID), 0o600); err != nil {
		return err
	}
	a.serverID = out.ServerID
	return a.loadIdentity()
}

// Run starts the lightweight adaptive heartbeat and read-only tunnel discovery loop.
func (a *Agent) Run(ctx context.Context) error {
	if a.serverID == "" {
		if err := a.Enroll(ctx); err != nil {
			return err
		}
	}
	interval := time.Duration(a.cfg.HeartbeatSec) * time.Second
	if interval < 2*time.Second {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	_ = a.sendHeartbeat(ctx)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			_ = a.sendHeartbeat(ctx)
		}
	}
}

func (a *Agent) sendHeartbeat(ctx context.Context) error {
	netIfs, tuns := tunnel.DiscoverLocalInterfaces(a.serverID)
	svcTuns := tunnel.DiscoverLocalServices(a.serverID)
	allTuns := append(tuns, svcTuns...)
	probeDiscoveredTunnels(ctx, allTuns)

	// Collect real host OS metrics (derive Core probe address so latency/reachability are real, never empty).
	probeAddr := ""
	if u, err := url.Parse(a.cfg.CoreURL); err == nil && u.Host != "" {
		probeAddr = u.Host
		if !strings.Contains(probeAddr, ":") {
			probeAddr += ":443"
		}
	}
	metrics := CollectHostMetrics(ctx, probeAddr, netIfs, svcTuns)
	payload := map[string]any{
		"server_id":  a.serverID,
		"interfaces": netIfs,
		"tunnels":    allTuns,
		"metrics":    metrics,
	}
	// Only read local 3X-UI SQLite stats when explicitly enabled by the Master Core (default OFF).
	if a.xuiEnabled.Load() {
		if inbs := readLocalXUIInbounds(ctx); len(inbs) > 0 {
			payload["xui_inbounds"] = inbs
		}
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.CoreURL+"/api/v1/agent/heartbeat", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Sentinel-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))
	req.Header.Set("X-Sentinel-Nonce", security.RandomToken(12))
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	var reply struct {
		Status            string                `json:"status"`
		Commands          []models.AgentCommand `json:"commands"`
		AgentSHA256       string                `json:"agent_sha256"`
		XUIMonitorEnabled bool                  `json:"xui_monitor_enabled"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&reply); err == nil {
		a.xuiEnabled.Store(reply.XUIMonitorEnabled)
		if len(reply.Commands) > 0 {
			for _, cmd := range reply.Commands {
				res := ExecuteCommandStructured(ctx, cmd)
				_ = a.reportCommandResult(ctx, cmd.ID, res)
			}
		}
		if len(reply.AgentSHA256) == 64 && runtime.GOOS == "linux" {
			go a.maybeSelfUpdate(ctx, strings.ToLower(strings.TrimSpace(reply.AgentSHA256)))
		}
	}
	return nil
}

// maybeSelfUpdate securely downloads a newer sentinel-agent binary from the Master Core over
// mTLS 1.3, verifies the exact SHA-256 hash before replacing /usr/local/bin/sentinel-agent
// atomically, and exits 0 so systemd (Restart=always) restarts on the updated version.
func (a *Agent) maybeSelfUpdate(ctx context.Context, wantSHA string) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	curBytes, err := os.ReadFile(exe)
	if err != nil {
		return
	}
	curSum := sha256.Sum256(curBytes)
	if hex.EncodeToString(curSum[:]) == wantSHA {
		return
	}
	uCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(uCtx, http.MethodGet, a.cfg.CoreURL+"/api/v1/agent/binary", nil)
	if err != nil {
		return
	}
	resp, err := a.httpClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil || len(data) < 1<<20 {
		return
	}
	gotSum := sha256.Sum256(data)
	if hex.EncodeToString(gotSum[:]) != wantSHA {
		return // Integrity check failed; refuse to overwrite binary
	}
	tmp := exe + ".rahban-update"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return
	}
	if err := os.Rename(tmp, exe); err != nil {
		_ = os.Remove(tmp)
		return
	}
	os.Exit(0) // systemd Restart=always cleanly boots the new verified binary
}

var (
	activeStealthFetcher func(ctx context.Context, name, dst string) error
	stealthFetchMu       sync.Mutex
)

// fetchStealthBinary downloads an allowlisted Rahban tunnel binary from the Master Core
// strictly over mTLS 1.3, verifies X-Rahban-SHA256, and atomically installs it (0755).
func (a *Agent) fetchStealthBinary(ctx context.Context, name, dst string) error {
	if name != "rahban-stealth" && name != "rahban-stealth-l3" {
		return fmt.Errorf("unsupported binary: %s", name)
	}
	stealthFetchMu.Lock()
	defer stealthFetchMu.Unlock()
	fCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	u := a.cfg.CoreURL + "/api/v1/stealth/binary?name=" + url.QueryEscape(name)
	req, err := http.NewRequestWithContext(fCtx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("core returned HTTP %d", resp.StatusCode)
	}
	wantSHA := strings.ToLower(strings.TrimSpace(resp.Header.Get("X-Rahban-SHA256")))
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil || len(data) < 256<<10 {
		return fmt.Errorf("incomplete download for %s", name)
	}
	gotSum := sha256.Sum256(data)
	if wantSHA == "" || hex.EncodeToString(gotSum[:]) != wantSHA {
		return fmt.Errorf("sha256 verification failed for %s", name)
	}
	tmp := dst + ".rahban-tmp"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

var pingTimeRe = regexp.MustCompile(`time=([0-9]+(?:\.[0-9]+)?)`)

type ifaceByteSample struct {
	total uint64
	at    time.Time
}

var (
	ifaceRateMu  sync.Mutex
	ifaceSamples = make(map[string]ifaceByteSample)
)

// readIfaceThroughputMbps calculates real bidirectional throughput for a Linux network interface
// from /sys/class/net/<iface>/statistics/{rx,tx}_bytes.
func readIfaceThroughputMbps(iface string) float64 {
	if runtime.GOOS != "linux" || !safeIfaceRe.MatchString(iface) {
		return 0
	}
	rxB, err1 := os.ReadFile("/sys/class/net/" + iface + "/statistics/rx_bytes")
	txB, err2 := os.ReadFile("/sys/class/net/" + iface + "/statistics/tx_bytes")
	if err1 != nil || err2 != nil {
		return 0
	}
	rx, _ := strconv.ParseUint(strings.TrimSpace(string(rxB)), 10, 64)
	tx, _ := strconv.ParseUint(strings.TrimSpace(string(txB)), 10, 64)
	total := rx + tx
	now := time.Now()
	ifaceRateMu.Lock()
	defer ifaceRateMu.Unlock()
	prev, ok := ifaceSamples[iface]
	ifaceSamples[iface] = ifaceByteSample{total: total, at: now}
	if !ok || total < prev.total {
		return 0
	}
	dt := now.Sub(prev.at).Seconds()
	if dt < 0.2 {
		return 0
	}
	mbps := (float64(total-prev.total) * 8.0) / (dt * 1_000_000.0)
	return round1(mbps)
}

// backhaulSessionOK inspects the newest journalctl lines for a Backhaul systemd unit
// (matches Hashem's backhaul_session_ok). Backhaul reconnects internally so systemd stays
// "active" even when the control channel is dead; journalctl is the real signal.
func backhaulSessionOK(ctx context.Context, unit string) (bool, string) {
	jCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(jCtx, "journalctl", "-u", unit, "-n", "80", "--no-pager").Output()
	if err != nil {
		return true, "" // journalctl unavailable; don't false-fail an active unit
	}
	lines := strings.Split(string(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		low := strings.ToLower(lines[i])
		if strings.Contains(low, "control channel established successfully") || strings.Contains(low, "control channel successfully established") {
			return true, ""
		}
		for _, failSig := range []string{
			"failed to receive control channel response",
			"invalid security token",
			"failed to read from control channel",
			"neither server nor client configuration",
			"unexpected response from channel",
			"control channel dialer: unexpected eof",
			"address already in use",
		} {
			if strings.Contains(low, failSig) {
				return false, "backhaul session error: " + failSig
			}
		}
	}
	return true, ""
}

// hasEstablishedSocket checks ss for an established TCP socket to peerIP (anti-false-down when ICMP is filtered).
func hasEstablishedSocket(ctx context.Context, peerIP string) bool {
	if peerIP == "" {
		return false
	}
	sCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(sCtx, "ss", "-Htn", "state", "established").Output()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), peerIP)
}

// probeDiscoveredTunnels performs real, lightweight read-only connectivity verification
// on discovered /30 tunnel peers (ICMP + ss established fallback), real per-interface
// throughput measurement, and journalctl session checks for Backhaul systemd services.
func probeDiscoveredTunnels(ctx context.Context, tuns []models.Tunnel) {
	if runtime.GOOS != "linux" {
		return
	}
	for i := range tuns {
		t := &tuns[i]
		if t.RemoteEndpoint != "" && !strings.HasSuffix(t.InterfaceName, ".service") {
			t.ThroughputMbps = readIfaceThroughputMbps(t.InterfaceName)
			pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			out, err := exec.CommandContext(pCtx, "ping", "-c", "1", "-W", "1", t.RemoteEndpoint).CombinedOutput()
			cancel()
			if err == nil {
				t.Status = models.TunnelHealthy
				t.PacketLossPct = 0
				t.FailureReason = ""
				if m := pingTimeRe.FindStringSubmatch(string(out)); len(m) == 2 {
					if v, perr := strconv.ParseFloat(m[1], 64); perr == nil {
						t.LatencyMs = v
					}
				}
			} else if hasEstablishedSocket(ctx, t.RemoteEndpoint) {
				// Anti-false-down: peer filters ICMP but active TCP session exists over tunnel.
				t.Status = models.TunnelHealthy
				t.PacketLossPct = 0
				t.FailureReason = ""
			} else {
				t.Status = models.TunnelDown
				t.PacketLossPct = 100
				t.FailureReason = "peer " + t.RemoteEndpoint + " did not reply to ping"
			}
			continue
		}
		if strings.HasSuffix(t.InterfaceName, ".service") && safeSvcRe.MatchString(t.InterfaceName) {
			sCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			out, err := exec.CommandContext(sCtx, "systemctl", "is-active", t.InterfaceName).Output()
			cancel()
			state := strings.TrimSpace(string(out))
			if err == nil && state == "active" {
				if strings.Contains(strings.ToLower(t.InterfaceName), "backhaul") || strings.HasPrefix(t.InterfaceName, "rahban-bh-") {
					if ok, reason := backhaulSessionOK(ctx, t.InterfaceName); !ok {
						t.Status = models.TunnelDown
						t.FailureReason = reason
						continue
					}
				}
				if strings.HasPrefix(t.InterfaceName, "rahban-stealth-l3-") {
					if ok, rtt, loss, reason := stealthL3SessionStats(ctx, t.InterfaceName); ok {
						t.Status = models.TunnelHealthy
						t.LatencyMs = rtt
						t.PacketLossPct = loss
						t.FailureReason = ""
					} else {
						t.Status = models.TunnelDown
						t.PacketLossPct = 100
						t.FailureReason = reason
					}
					continue
				}
				if strings.HasPrefix(t.InterfaceName, "rahban-stealth-") {
					if ok, rtt, jit, loss, reason := stealthSessionStats(ctx, t.InterfaceName); ok {
						t.Status = models.TunnelHealthy
						t.LatencyMs = rtt
						t.JitterMs = jit
						t.PacketLossPct = loss
						t.FailureReason = ""
					} else {
						t.Status = models.TunnelDown
						t.PacketLossPct = 100
						t.FailureReason = reason
					}
					continue
				}
				t.Status = models.TunnelHealthy
				t.FailureReason = ""
			} else {
				t.Status = models.TunnelDown
				t.FailureReason = "systemd state: " + state
			}
		}
	}
}

func stealthL3SessionStats(ctx context.Context, unit string) (ok bool, rtt, loss float64, reason string) {
	jCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(jCtx, "journalctl", "-u", unit, "-n", "12", "--no-pager", "-q").Output()
	if err != nil {
		return false, 0, 100, "journalctl unavailable"
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := lines[i]
		if !strings.Contains(line, "l3 status:") {
			continue
		}
		if !strings.Contains(line, "up=true") {
			return false, 0, 100, "no active GRE or ICMP carrier"
		}
		// Prefer gre4 RTT when up, otherwise first alive carrier RTT.
		seg := line
		if idx := strings.Index(line, "gre4[up=true"); idx >= 0 {
			seg = line[idx:]
		} else if idx := strings.Index(line, "up=true"); idx >= 0 {
			seg = line[idx:]
		}
		if idx := strings.Index(seg, "rtt="); idx >= 0 {
			rest := seg[idx+4:]
			end := 0
			for end < len(rest) && ((rest[end] >= '0' && rest[end] <= '9') || rest[end] == '.') {
				end++
			}
			v, _ := strconv.ParseFloat(rest[:end], 64)
			return true, v, 0, ""
		}
		return true, 0, 0, ""
	}
	return false, 0, 100, "waiting for GRE/ICMP carrier handshake"
}

func stealthSessionStats(ctx context.Context, unit string) (ok bool, rtt, jit, loss float64, reason string) {
	jCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(jCtx, "journalctl", "-u", unit, "-n", "12", "--no-pager", "-q").Output()
	if err != nil {
		return false, 0, 0, 100, "journalctl unavailable"
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := lines[i]
		if !strings.Contains(line, "arbiter status:") {
			continue
		}
		if strings.Contains(line, "active=none") {
			return false, 0, 0, 100, "no active direct or reverse path"
		}
		seg := line
		if strings.Contains(line, "active=reverse") {
			if idx := strings.Index(line, "reverse["); idx >= 0 {
				seg = line[idx:]
			}
		} else if idx := strings.Index(line, "direct["); idx >= 0 {
			seg = line[idx:]
		}
		parseFloatAfter := func(key string) float64 {
			idx := strings.Index(seg, key)
			if idx < 0 {
				return 0
			}
			rest := seg[idx+len(key):]
			end := 0
			for end < len(rest) && ((rest[end] >= '0' && rest[end] <= '9') || rest[end] == '.') {
				end++
			}
			v, _ := strconv.ParseFloat(rest[:end], 64)
			return v
		}
		return true, parseFloatAfter("rtt="), parseFloatAfter("jit="), parseFloatAfter("loss="), ""
	}
	return false, 0, 0, 100, "waiting for arbiter handshake"
}

func (a *Agent) reportCommandResult(ctx context.Context, commandID string, res CommandResult) error {
	msg := res.Output
	if !res.OK && res.ErrText != "" {
		if msg != "" {
			msg += " | " + res.ErrText
		} else {
			msg = res.ErrText
		}
	}
	payload := map[string]any{
		"server_id":  a.serverID,
		"command_id": commandID,
		"status":     res.Status,
		"result":     msg,
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.CoreURL+"/api/v1/agent/command-result", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Sentinel-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))
	req.Header.Set("X-Sentinel-Nonce", security.RandomToken(12))
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

// readLocalXUIInbounds scans ALL local 3X-UI / X-UI SQLite databases on the server in strict
// read-only mode (?mode=ro) without requiring panel credentials.
func readLocalXUIInbounds(ctx context.Context) []models.XUIInboundStat {
	if runtime.GOOS != "linux" {
		return nil
	}
	seen := map[string]bool{}
	var dbPaths []string
	addIfDB := func(p string) {
		p = filepath.Clean(p)
		if seen[p] {
			return
		}
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			seen[p] = true
			dbPaths = append(dbPaths, p)
		}
	}
	for _, p := range []string{"/etc/x-ui/x-ui.db", "/usr/local/x-ui/x-ui.db"} {
		addIfDB(p)
	}
	for _, pat := range []string{"/etc/*x-ui*/x-ui.db", "/usr/local/*x-ui*/x-ui.db", "/opt/*x-ui*/x-ui.db"} {
		if matches, err := filepath.Glob(pat); err == nil {
			for _, m := range matches {
				addIfDB(m)
			}
		}
	}
	if len(dbPaths) == 0 {
		return nil
	}
	const py = `import sqlite3, json, sys
con = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True, timeout=2)
cur = con.cursor()
cur.execute("SELECT id, remark, protocol, port, enable, up, down FROM inbounds ORDER BY id ASC")
out = []
for r in cur.fetchall():
    out.append({
        "panel_path": sys.argv[1],
        "id": int(r[0] or 0),
        "remark": str(r[1] or ""),
        "protocol": str(r[2] or ""),
        "port": int(r[3] or 0),
        "enable": bool(r[4]),
        "up_bytes": int(r[5] or 0),
        "down_bytes": int(r[6] or 0),
    })
con.close()
print(json.dumps(out))`
	var all []models.XUIInboundStat
	for _, dbPath := range dbPaths {
		qCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		out, err := exec.CommandContext(qCtx, "python3", "-c", py, dbPath).Output()
		cancel()
		if err != nil {
			continue
		}
		var stats []models.XUIInboundStat
		if err := json.Unmarshal(bytes.TrimSpace(out), &stats); err != nil {
			continue
		}
		all = append(all, stats...)
	}
	return all
}
