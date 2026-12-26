package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	safeUserRe = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]*$`)
	safePathRe = regexp.MustCompile(`^[a-zA-Z0-9._:/\\-]+$`)
)

// Request holds SSH connection details for automated read-only discovery and optional agent install.
// Passwords/private key contents are NEVER stored in the database or logs.
type Request struct {
	IP          string `json:"ip"`
	SSHPort     int    `json:"ssh_port"`
	Username    string `json:"username"`
	KeyPath     string `json:"key_path"`
	InstallCmd  string `json:"-"` // Server-side generated only, never accepted from client
	DryRun      bool   `json:"dry_run"`
}

// DiscoveryResult contains real system capabilities detected over SSH (or dry-run preview).
type DiscoveryResult struct {
	IP         string `json:"ip"`
	SSHPort    int    `json:"ssh_port"`
	OS         string `json:"os"`
	Kernel     string `json:"kernel"`
	CPUCores   int    `json:"cpu_cores"`
	RAMMB      int    `json:"ram_mb"`
	DiskGB     int    `json:"disk_gb"`
	Tunnels    string `json:"tunnels_detected"`
	DryRun     bool   `json:"dry_run"`
	Message    string `json:"message"`
}

// Validate checks host/port/username to strictly prevent argument or command injection.
func Validate(req Request) error {
	ip := strings.TrimSpace(req.IP)
	if net.ParseIP(ip) == nil {
		return errors.New("invalid IP address format")
	}
	if req.SSHPort <= 0 || req.SSHPort > 65535 {
		return errors.New("invalid SSH port")
	}
	if req.Username == "" || !safeUserRe.MatchString(req.Username) {
		return errors.New("invalid SSH username")
	}
	if req.KeyPath != "" && !safePathRe.MatchString(req.KeyPath) {
		return errors.New("invalid SSH key path")
	}
	return nil
}

// Discover runs a strictly read-only inspection script over SSH using the system OpenSSH binary.
// Never overwrites any existing server configuration.
func Discover(ctx context.Context, req Request) (DiscoveryResult, error) {
	if req.SSHPort <= 0 {
		req.SSHPort = 22
	}
	if req.Username == "" {
		req.Username = "root"
	}
	req.IP = strings.TrimSpace(req.IP)
	if err := Validate(req); err != nil {
		return DiscoveryResult{}, err
	}
	if req.DryRun {
		return DiscoveryResult{
			IP:      req.IP,
			SSHPort: req.SSHPort,
			OS:      "dry-run (no SSH executed)",
			DryRun:  true,
			Message: "حالت Dry-Run: اعتبارسنجی SSH موفق بود؛ هیچ اتصالی برقرار نشد.",
		}, nil
	}

	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		return DiscoveryResult{}, errors.New("system ssh binary not found")
	}

	// Strictly read-only remote command.
	remoteScript := "echo OS=$(grep -m1 '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '\"'); " +
		"echo KERNEL=$(uname -r); " +
		"echo CPU=$(nproc 2>/dev/null || echo 1); " +
		"echo RAM_MB=$(free -m 2>/dev/null | awk '/Mem:/ {print $2}'); " +
		"echo DISK_GB=$(df -BG / 2>/dev/null | awk 'NR==2 {gsub(\"G\",\"\",$2); print $2}'); " +
		"echo TUNS=$(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | grep -E '^(wg|gre|tun|tap|ipip|vxlan|ipx|mesh|stls)' | tr '\\n' ',')"

	args := []string{
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "ConnectTimeout=10",
		"-p", strconv.Itoa(req.SSHPort),
	}
	if req.KeyPath != "" {
		args = append(args, "-i", req.KeyPath)
	}
	args = append(args, "--", req.Username+"@"+req.IP, remoteScript)

	runCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(runCtx, sshBin, args...).CombinedOutput()
	if err != nil {
		return DiscoveryResult{}, fmt.Errorf("ssh discovery failed: %w", err)
	}

	res := DiscoveryResult{
		IP:      req.IP,
		SSHPort: req.SSHPort,
		Message: "کشف فقط-خواندنی سرور از طریق SSH با موفقیت انجام شد.",
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "OS="):
			res.OS = strings.TrimPrefix(line, "OS=")
		case strings.HasPrefix(line, "KERNEL="):
			res.Kernel = strings.TrimPrefix(line, "KERNEL=")
		case strings.HasPrefix(line, "CPU="):
			res.CPUCores, _ = strconv.Atoi(strings.TrimPrefix(line, "CPU="))
		case strings.HasPrefix(line, "RAM_MB="):
			res.RAMMB, _ = strconv.Atoi(strings.TrimPrefix(line, "RAM_MB="))
		case strings.HasPrefix(line, "DISK_GB="):
			res.DiskGB, _ = strconv.Atoi(strings.TrimPrefix(line, "DISK_GB="))
		case strings.HasPrefix(line, "TUNS="):
			res.Tunnels = strings.Trim(strings.TrimPrefix(line, "TUNS="), ",")
		}
	}
	return res, nil
}
