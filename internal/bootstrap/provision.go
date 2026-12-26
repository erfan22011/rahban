package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var safeNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

// ProvisionRequest captures minimal user input for onboarding an Iran or Foreign server.
// Sensitive fields (AuthSecret, KeyPath) are encrypted by Core and NEVER returned or logged.
type ProvisionRequest struct {
	Name       string `json:"name"`
	Location   string `json:"location"` // iran | foreign
	IP         string `json:"ip"`
	SSHPort    int    `json:"ssh_port"`
	Username   string `json:"username"`
	KeyPath    string `json:"key_path"`
	AuthSecret string `json:"auth_secret,omitempty"` // Encrypted immediately with AES-256-GCM; never logged
	Role       string `json:"role"`                  // primary | standby | transit | edge
	CoreURL    string `json:"core_url,omitempty"`
	DryRun     bool   `json:"dry_run"`
}

// ProvisionStep records the outcome of each automated onboarding stage.
type ProvisionStep struct {
	Step    string `json:"step"`
	Status  string `json:"status"` // ok | dry_run | skipped | failed
	Details string `json:"details"`
}

// ProvisionResult reports the full automated pipeline result transparently.
type ProvisionResult struct {
	Location        string          `json:"location"`
	IP              string          `json:"ip"`
	Region          string          `json:"region"`
	Role            string          `json:"role"`
	EnrollmentReady bool            `json:"enrollment_ready"`
	EncryptedSecret bool            `json:"encrypted_secret"`
	DryRun          bool            `json:"dry_run"`
	Steps           []ProvisionStep `json:"steps"`
	Discovery       DiscoveryResult `json:"discovery"`
}

// ValidateProvision checks all fields strictly to prevent command injection or invalid roles/locations.
func ValidateProvision(req *ProvisionRequest) error {
	req.Name = strings.TrimSpace(req.Name)
	req.IP = strings.TrimSpace(req.IP)
	req.Location = strings.ToLower(strings.TrimSpace(req.Location))
	req.Username = strings.TrimSpace(req.Username)
	req.Role = strings.ToLower(strings.TrimSpace(req.Role))
	if req.SSHPort <= 0 {
		req.SSHPort = 22
	}
	if req.Username == "" {
		req.Username = "root"
	}
	if !safeNameRe.MatchString(req.Name) {
		return errors.New("server name must contain only letters, digits, dots, hyphens, or underscores")
	}
	if req.CoreURL != "" {
		u, err := url.Parse(req.CoreURL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return errors.New("core_url must be a valid https:// URL")
		}
	}
	if req.Location != "iran" && req.Location != "foreign" {
		return errors.New("location must be 'iran' or 'foreign'")
	}
	if req.Role == "" {
		if req.Location == "iran" {
			req.Role = "primary"
		} else {
			req.Role = "transit"
		}
	}
	switch req.Role {
	case "primary", "standby", "transit", "edge":
	default:
		return errors.New("invalid role")
	}
	if net.ParseIP(req.IP) == nil {
		return errors.New("invalid IP address")
	}
	return Validate(Request{
		IP:       req.IP,
		SSHPort:  req.SSHPort,
		Username: req.Username,
		KeyPath:  req.KeyPath,
	})
}

// RegionLabel returns a clean human-readable label for the selected server location.
func RegionLabel(location string) string {
	if strings.ToLower(location) == "iran" {
		return "Iran (IR)"
	}
	return "Foreign (EU/INT)"
}

// InstallAgentRemote uploads the Linux sentinel-agent binary via scp and configures its systemd service
// when DryRun is false and localBinaryPath exists. Never overwrites existing tunnel configs.
func InstallAgentRemote(ctx context.Context, req ProvisionRequest, localBinaryPath, enrollmentToken string) error {
	if req.DryRun {
		return nil
	}
	if localBinaryPath == "" {
		return errors.New("linux sentinel-agent binary path not configured")
	}
	scpBin, err := exec.LookPath("scp")
	if err != nil {
		return errors.New("system scp binary not found")
	}
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		return errors.New("system ssh binary not found")
	}

	cleanBin := filepath.Clean(localBinaryPath)
	baseArgs := []string{
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "ConnectTimeout=10",
	}
	scpArgs := append(append([]string{}, baseArgs...), "-P", strconv.Itoa(req.SSHPort))
	if req.KeyPath != "" {
		scpArgs = append(scpArgs, "-i", req.KeyPath)
	}
	targetHost := req.IP
	if strings.Contains(targetHost, ":") {
		targetHost = "[" + targetHost + "]"
	}
	scpArgs = append(scpArgs, "--", cleanBin, req.Username+"@"+targetHost+":/tmp/sentinel-agent")

	runCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(runCtx, scpBin, scpArgs...).CombinedOutput(); err != nil {
		return fmt.Errorf("scp upload failed: %s", string(out))
	}

	// Install binary and register systemd unit safely using POSIX single-quote escaping (no command substitution).
	remoteCmd := fmt.Sprintf(
		"set -e; install -m 0755 /tmp/sentinel-agent /usr/local/bin/sentinel-agent; rm -f /tmp/sentinel-agent; "+
			"mkdir -p /etc/sentinel /var/lib/sentinel-agent; chmod 0700 /var/lib/sentinel-agent; "+
			"printf 'SENTINEL_CORE_URL=%%s\\nSENTINEL_ENROLLMENT_TOKEN=%%s\\nSENTINEL_SERVER_NAME=%%s\\nSENTINEL_SERVER_ROLE=%%s\\n' %s %s %s %s > /etc/sentinel/agent.env; "+
			"chmod 0600 /etc/sentinel/agent.env; "+
			"cat > /etc/systemd/system/sentinel-agent.service <<'EOF'\n[Unit]\nDescription=Sentinel Agent\nAfter=network-online.target\n[Service]\nType=simple\nEnvironmentFile=/etc/sentinel/agent.env\nExecStart=/usr/local/bin/sentinel-agent\nRestart=always\nRestartSec=5\nNoNewPrivileges=true\nMemoryMax=64M\nCPUQuota=15%%\n[Install]\nWantedBy=multi-user.target\nEOF\n"+
			"systemctl daemon-reload && systemctl enable --now sentinel-agent.service",
		shellQuote(req.CoreURL), shellQuote(enrollmentToken), shellQuote(req.Name), shellQuote(req.Role),
	)

	sshArgs := append(append([]string{}, baseArgs...), "-p", strconv.Itoa(req.SSHPort))
	if req.KeyPath != "" {
		sshArgs = append(sshArgs, "-i", req.KeyPath)
	}
	sshArgs = append(sshArgs, "--", req.Username+"@"+req.IP, remoteCmd)
	if out, err := exec.CommandContext(runCtx, sshBin, sshArgs...).CombinedOutput(); err != nil {
		return fmt.Errorf("remote agent install failed: %s", string(out))
	}
	return nil
}
