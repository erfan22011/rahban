package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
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

	// Collect real host OS metrics (never hardcoded true).
	metrics := CollectHostMetrics(ctx, "", netIfs, svcTuns)
	payload := map[string]any{
		"server_id":  a.serverID,
		"interfaces": netIfs,
		"tunnels":    allTuns,
		"metrics":    metrics,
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
		Status   string                `json:"status"`
		Commands []models.AgentCommand `json:"commands"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&reply); err == nil && len(reply.Commands) > 0 {
		for _, cmd := range reply.Commands {
			res := ExecuteCommandStructured(ctx, cmd)
			_ = a.reportCommandResult(ctx, cmd.ID, res)
		}
	}
	return nil
}

var pingTimeRe = regexp.MustCompile(`time=([0-9]+(?:\.[0-9]+)?)`)

// probeDiscoveredTunnels performs real, lightweight read-only connectivity verification
// on discovered /30 tunnel peers (via ICMP ping) and discovered systemd tunnel services
// (via systemctl is-active). Never fabricates healthy state when a probe fails or cannot run.
func probeDiscoveredTunnels(ctx context.Context, tuns []models.Tunnel) {
	if runtime.GOOS != "linux" {
		return
	}
	for i := range tuns {
		t := &tuns[i]
		if t.RemoteEndpoint != "" && !strings.HasSuffix(t.InterfaceName, ".service") {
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
				t.Status = models.TunnelHealthy
				t.FailureReason = ""
			} else {
				t.Status = models.TunnelDown
				t.FailureReason = "systemd state: " + state
			}
		}
	}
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
