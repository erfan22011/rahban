package bootstrap

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var (
	autoSafeUserRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9._-]{0,31}$`)
	autoSafeIDRe   = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
	autoSafeNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9 _.-]{0,47}$`)
	autoSafeTokRe  = regexp.MustCompile(`^[a-zA-Z0-9_-]{16,128}$`)
	autoValidRoles = map[string]bool{"primary": true, "standby": true, "transit": true, "edge": true}
)

// AutoProvisionRequest describes a remote Linux node to automatically onboard from Core.
// Password is passed ONLY via the SSHPASS environment variable (never CLI args or logs).
type AutoProvisionRequest struct {
	ServerID        string
	ServerName      string
	IP              string
	SSHPort         int
	SSHUser         string
	Role            string
	Password        string
	DataDir         string
	CoreAgentPort   int
	EnrollmentToken string
}

// AutoProvisionResult reports the exact real outcome of automatic remote onboarding.
type AutoProvisionResult struct {
	OK          bool   `json:"ok"`
	LinkActive  bool   `json:"link_active"`
	AgentActive bool   `json:"agent_active"`
	Message     string `json:"message"`
}

// CleanupLinkUnit stops, disables, and removes the dedicated rahban-link-<id>.service unit
// when a managed server is deleted from the dashboard.
func CleanupLinkUnit(serverID string) error {
	if runtime.GOOS != "linux" || !autoSafeIDRe.MatchString(serverID) {
		return nil
	}
	unitName := "rahban-link-" + serverID + ".service"
	unitPath := filepath.Join("/etc/systemd/system", unitName)
	if _, err := os.Stat(unitPath); err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, _ = exec.CommandContext(ctx, "systemctl", "disable", "--now", unitName).CombinedOutput()
	_ = os.Remove(unitPath)
	_, _ = exec.CommandContext(ctx, "systemctl", "daemon-reload").CombinedOutput()
	return nil
}

// UpgradeAgentRequest describes a remote node whose sentinel-agent binary should be
// automatically pushed, installed, and restarted by Core using its dedicated link key.
type UpgradeAgentRequest struct {
	IP       string
	SSHPort  int
	SSHUser  string
	Password string
	DataDir  string
}

// UpgradeAgentNode uploads Core's /usr/local/bin/sentinel-agent binary to the remote node,
// atomically installs it with mode 0755, and restarts rahban-agent.service.
func UpgradeAgentNode(ctx context.Context, req UpgradeAgentRequest) AutoProvisionResult {
	if runtime.GOOS != "linux" {
		return AutoProvisionResult{Message: "agent upgrade supported on linux Core host only"}
	}
	ip := strings.TrimSpace(req.IP)
	if net.ParseIP(ip) == nil {
		return AutoProvisionResult{Message: "invalid server IP"}
	}
	user := strings.TrimSpace(req.SSHUser)
	if user == "" {
		user = "root"
	}
	if !autoSafeUserRe.MatchString(user) {
		return AutoProvisionResult{Message: "invalid ssh_user"}
	}
	port := req.SSHPort
	if port <= 0 || port > 65535 {
		port = 22
	}
	localAgent := "/usr/local/bin/sentinel-agent"
	if _, err := os.Stat(localAgent); err != nil {
		return AutoProvisionResult{Message: "local /usr/local/bin/sentinel-agent not found on Core host"}
	}
	keyPath := filepath.Join(req.DataDir, "ssh", "rahban_link_ed25519")
	if _, err := os.Stat(keyPath); err != nil {
		return AutoProvisionResult{Message: "Core SSH link key not found"}
	}
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		return AutoProvisionResult{Message: "ssh binary not found on Core host"}
	}
	scpBin, err := exec.LookPath("scp")
	if err != nil {
		return AutoProvisionResult{Message: "scp binary not found on Core host"}
	}
	target := user + "@" + ip
	portStr := strconv.Itoa(port)

	scpCtx, scpCancel := context.WithTimeout(ctx, 60*time.Second)
	out, serr := exec.CommandContext(scpCtx, scpBin, "-i", keyPath, "-P", portStr, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", localAgent, target+":/tmp/sentinel-agent.upgrade").CombinedOutput()
	scpCancel()
	if serr != nil {
		return AutoProvisionResult{Message: "failed to upload sentinel-agent: " + strings.TrimSpace(string(out))}
	}

	installScript := "install -m 0755 /tmp/sentinel-agent.upgrade /usr/local/bin/sentinel-agent && rm -f /tmp/sentinel-agent.upgrade && systemctl restart rahban-agent.service && sleep 1 && systemctl is-active rahban-agent.service"
	instCtx, instCancel := context.WithTimeout(ctx, 30*time.Second)
	defer instCancel()
	var cmd *exec.Cmd
	if user == "root" {
		cmd = exec.CommandContext(instCtx, sshBin, "-i", keyPath, "-p", portStr, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", target, installScript)
	} else {
		if req.Password == "" {
			return AutoProvisionResult{Message: "stored SSH/sudo password missing for non-root user"}
		}
		cmd = exec.CommandContext(instCtx, sshBin, "-i", keyPath, "-p", portStr, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", target, "sudo -S -p '' bash -c '"+installScript+"'")
		cmd.Stdin = strings.NewReader(req.Password + "\n")
	}
	instOut, ierr := cmd.CombinedOutput()
	trimmed := strings.TrimSpace(string(instOut))
	if ierr != nil {
		return AutoProvisionResult{Message: "failed to install/restart sentinel-agent: " + trimmed}
	}
	return AutoProvisionResult{
		OK:          true,
		AgentActive: strings.Contains(trimmed, "active"),
		Message:     "sentinel-agent upgraded and restarted: " + trimmed,
	}
}

// AutoProvisionNode installs the dedicated Rahban ed25519 link key, uploads sentinel-agent
// if missing, creates a self-healing systemd reverse forward (-R 127.0.0.1:<port>:127.0.0.1:<port>)
// so mTLS survives DPI/TLS-Hello filtering, and starts rahban-agent.service with a one-time token.
func AutoProvisionNode(ctx context.Context, req AutoProvisionRequest) AutoProvisionResult {
	if runtime.GOOS != "linux" {
		return AutoProvisionResult{Message: "auto-provision supported on linux Core host only"}
	}
	if !autoSafeIDRe.MatchString(req.ServerID) {
		return AutoProvisionResult{Message: "invalid server_id"}
	}
	req.ServerName = strings.TrimSpace(req.ServerName)
	if !autoSafeNameRe.MatchString(req.ServerName) {
		// Allow Unicode/Persian display names in the panel UI by falling back to safe ASCII ServerID for systemd/SSH labels.
		req.ServerName = req.ServerID
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if !autoValidRoles[role] {
		role = "standby"
	}
	req.Role = role
	if !autoSafeTokRe.MatchString(req.EnrollmentToken) {
		return AutoProvisionResult{Message: "invalid enrollment_token format"}
	}
	ip := strings.TrimSpace(req.IP)
	if net.ParseIP(ip) == nil {
		return AutoProvisionResult{Message: "invalid server IP"}
	}
	user := strings.TrimSpace(req.SSHUser)
	if user == "" {
		user = "root"
	}
	if !autoSafeUserRe.MatchString(user) {
		return AutoProvisionResult{Message: "invalid ssh_user"}
	}
	port := req.SSHPort
	if port < 1 || port > 65535 {
		port = 22
	}
	agentPort := req.CoreAgentPort
	if agentPort < 1 || agentPort > 65535 {
		agentPort = 9443
	}
	if req.Password == "" {
		return AutoProvisionResult{Message: "SSH password not provided; skipped automatic agent install"}
	}
	sshpassBin, err := exec.LookPath("sshpass")
	if err != nil {
		return AutoProvisionResult{Message: "sshpass is not installed on Core host"}
	}
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		return AutoProvisionResult{Message: "ssh is not installed on Core host"}
	}
	scpBin, err := exec.LookPath("scp")
	if err != nil {
		return AutoProvisionResult{Message: "scp is not installed on Core host"}
	}

	sshDir := filepath.Join(req.DataDir, "ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return AutoProvisionResult{Message: "failed to create ssh key dir: " + err.Error()}
	}
	keyPath := filepath.Join(sshDir, "rahban_link_ed25519")
	if _, err := os.Stat(keyPath); err != nil {
		keygen, kerr := exec.LookPath("ssh-keygen")
		if kerr != nil {
			return AutoProvisionResult{Message: "ssh-keygen not found"}
		}
		kCtx, kCancel := context.WithTimeout(ctx, 10*time.Second)
		out, kerr := exec.CommandContext(kCtx, keygen, "-t", "ed25519", "-N", "", "-C", "rahban-link", "-f", keyPath).CombinedOutput()
		kCancel()
		if kerr != nil {
			return AutoProvisionResult{Message: "ssh-keygen failed: " + strings.TrimSpace(string(out))}
		}
	}
	pubBytes, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		return AutoProvisionResult{Message: "failed to read public key: " + err.Error()}
	}
	pubKey := strings.TrimSpace(string(pubBytes))
	target := user + "@" + ip
	portStr := strconv.Itoa(port)

	// 1. Install dedicated public key safely via SSHPASS env var (never CLI arg)
	installKeyScript := fmt.Sprintf(
		"mkdir -p ~/.ssh && chmod 700 ~/.ssh && (grep -qF %q ~/.ssh/authorized_keys 2>/dev/null || echo %q >> ~/.ssh/authorized_keys) && chmod 600 ~/.ssh/authorized_keys",
		pubKey, pubKey,
	)
	runSSHPass := func(args ...string) (string, error) {
		rCtx, rCancel := context.WithTimeout(ctx, 25*time.Second)
		defer rCancel()
		cmd := exec.CommandContext(rCtx, sshpassBin, args...)
		cmd.Env = append(os.Environ(), "SSHPASS="+req.Password)
		var buf bytes.Buffer
		cmd.Stdout = &buf
		cmd.Stderr = &buf
		err := cmd.Run()
		return strings.TrimSpace(buf.String()), err
	}
	if out, err := runSSHPass("-e", sshBin, "-p", portStr, "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10", target, installKeyScript); err != nil {
		if out == "" {
			out = err.Error()
		}
		return AutoProvisionResult{Message: "SSH login / key install failed: " + out}
	}

	// 2. Upload sentinel-agent binary if missing on remote node
	localAgent := "/usr/local/bin/sentinel-agent"
	if _, err := os.Stat(localAgent); err != nil {
		return AutoProvisionResult{Message: "local /usr/local/bin/sentinel-agent not found on Core host"}
	}
	checkCtx, checkCancel := context.WithTimeout(ctx, 10*time.Second)
	checkErr := exec.CommandContext(checkCtx, sshBin, "-i", keyPath, "-p", portStr, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", target, "test -x /usr/local/bin/sentinel-agent").Run()
	checkCancel()
	if checkErr != nil {
		scpCtx, scpCancel := context.WithTimeout(ctx, 60*time.Second)
		out, serr := exec.CommandContext(scpCtx, scpBin, "-i", keyPath, "-P", portStr, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", localAgent, target+":/tmp/sentinel-agent.new").CombinedOutput()
		scpCancel()
		if serr != nil {
			return AutoProvisionResult{Message: "failed to upload sentinel-agent: " + strings.TrimSpace(string(out))}
		}
		mvScript := "install -m 0755 /tmp/sentinel-agent.new /usr/local/bin/sentinel-agent && rm -f /tmp/sentinel-agent.new"
		mvCtx, mvCancel := context.WithTimeout(ctx, 15*time.Second)
		var mvCmd *exec.Cmd
		if user == "root" {
			mvCmd = exec.CommandContext(mvCtx, sshBin, "-i", keyPath, "-p", portStr, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", target, mvScript)
		} else {
			mvCmd = exec.CommandContext(mvCtx, sshBin, "-i", keyPath, "-p", portStr, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", target, "sudo -S -p '' bash -c '"+mvScript+"'")
			mvCmd.Stdin = strings.NewReader(req.Password + "\n")
		}
		mvOut, merr := mvCmd.CombinedOutput()
		mvCancel()
		if merr != nil {
			return AutoProvisionResult{Message: "failed to install sentinel-agent: " + strings.TrimSpace(string(mvOut))}
		}
	}

	// 2b. Also upload /usr/local/bin/backhaul if available on Core and missing on remote node
	localBH := "/usr/local/bin/backhaul"
	if _, berr := os.Stat(localBH); berr == nil {
		bCheckCtx, bCheckCancel := context.WithTimeout(ctx, 10*time.Second)
		bExists := exec.CommandContext(bCheckCtx, sshBin, "-i", keyPath, "-p", portStr, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", target, "test -x /usr/local/bin/backhaul").Run() == nil
		bCheckCancel()
		if !bExists {
			bScpCtx, bScpCancel := context.WithTimeout(ctx, 60*time.Second)
			if err := exec.CommandContext(bScpCtx, scpBin, "-i", keyPath, "-P", portStr, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", localBH, target+":/tmp/backhaul.new").Run(); err == nil {
				mvBH := "install -m 0755 /tmp/backhaul.new /usr/local/bin/backhaul && rm -f /tmp/backhaul.new"
				mbCtx, mbCancel := context.WithTimeout(ctx, 15*time.Second)
				var mbCmd *exec.Cmd
				if user == "root" {
					mbCmd = exec.CommandContext(mbCtx, sshBin, "-i", keyPath, "-p", portStr, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", target, mvBH)
				} else {
					mbCmd = exec.CommandContext(mbCtx, sshBin, "-i", keyPath, "-p", portStr, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", target, "sudo -S -p '' bash -c '"+mvBH+"'")
					mbCmd.Stdin = strings.NewReader(req.Password + "\n")
				}
				_, _ = mbCmd.CombinedOutput()
				mbCancel()
			}
			bScpCancel()
		}
	}

	// 3. Create & start self-healing reverse-forward systemd unit on Core host
	linkUnitName := "rahban-link-" + req.ServerID + ".service"
	linkUnit := fmt.Sprintf(`[Unit]
Description=Rahban 2.0 Self-Healing mTLS Link (%s)
After=network-online.target rahban-core.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s -N -T -i %s -p %s -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -R 127.0.0.1:%d:127.0.0.1:%d %s
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`, req.ServerName, sshBin, keyPath, portStr, agentPort, agentPort, target)

	if err := os.WriteFile(filepath.Join("/etc/systemd/system", linkUnitName), []byte(linkUnit), 0o644); err != nil {
		return AutoProvisionResult{Message: "failed to write link unit: " + err.Error()}
	}
	lCtx, lCancel := context.WithTimeout(ctx, 20*time.Second)
	if drOut, drErr := exec.CommandContext(lCtx, "systemctl", "daemon-reload").CombinedOutput(); drErr != nil {
		lCancel()
		return AutoProvisionResult{Message: "systemctl daemon-reload failed: " + strings.TrimSpace(string(drOut))}
	}
	lOut, lErr := exec.CommandContext(lCtx, "systemctl", "enable", "--now", linkUnitName).CombinedOutput()
	lCancel()
	if lErr != nil {
		return AutoProvisionResult{Message: "failed to start " + linkUnitName + ": " + strings.TrimSpace(string(lOut))}
	}

	// 4. Write & start rahban-agent.service via base64 (no heredoc breakout) with mode 0600.
	// Use sudo -S (password via stdin, never CLI args) when connecting as a non-root sudo user.
	agentUnit := fmt.Sprintf(`[Unit]
Description=Rahban 2.0 Lightweight Agent (%s)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=SENTINEL_CORE_URL=https://127.0.0.1:%d
Environment=SENTINEL_ENROLLMENT_TOKEN=%s
Environment=SENTINEL_SERVER_NAME=%s
Environment=SENTINEL_SERVER_ROLE=%s
Environment=SENTINEL_AGENT_DATA_DIR=/var/lib/sentinel-agent
Environment=SENTINEL_HEARTBEAT_SEC=5
Environment=SENTINEL_ALLOW_INSECURE_DEV=true
ExecStart=/usr/local/bin/sentinel-agent
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
`, req.ServerName, agentPort, req.EnrollmentToken, req.ServerName, req.Role)

	unitB64 := base64.StdEncoding.EncodeToString([]byte(agentUnit))
	innerScript := fmt.Sprintf(
		"set -e; mkdir -p /var/lib/sentinel-agent && chmod 700 /var/lib/sentinel-agent && rm -rf /var/lib/sentinel-agent/* && echo '%s' | base64 -d >/etc/systemd/system/rahban-agent.service && chmod 600 /etc/systemd/system/rahban-agent.service && systemctl daemon-reload && systemctl enable rahban-agent.service && systemctl restart rahban-agent.service && sleep 3 && systemctl is-active rahban-agent.service",
		unitB64,
	)
	innerB64 := base64.StdEncoding.EncodeToString([]byte(innerScript))

	aCtx, aCancel := context.WithTimeout(ctx, 35*time.Second)
	var aCmd *exec.Cmd
	if user == "root" {
		aCmd = exec.CommandContext(aCtx, sshBin, "-i", keyPath, "-p", portStr, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", target, "echo '"+innerB64+"' | base64 -d | bash")
	} else {
		aCmd = exec.CommandContext(aCtx, sshBin, "-i", keyPath, "-p", portStr, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", target, "sudo -S -p '' bash -c \"echo '"+innerB64+"' | base64 -d | bash\"")
		aCmd.Stdin = strings.NewReader(req.Password + "\n")
	}
	aOut, aErr := aCmd.CombinedOutput()
	aCancel()
	if aErr != nil {
		return AutoProvisionResult{
			LinkActive: true,
			Message:    "link started, but remote rahban-agent failed: " + strings.TrimSpace(string(aOut)),
		}
	}
	return AutoProvisionResult{
		OK:          true,
		LinkActive:  true,
		AgentActive: true,
		Message:     "Self-healing mTLS link and remote sentinel-agent installed and active.",
	}
}
