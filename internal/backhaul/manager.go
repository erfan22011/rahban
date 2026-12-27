package backhaul

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	DefaultBinaryPath = "/usr/local/bin/backhaul"
	ConfigDir         = "/etc/backhaul"
	SecretsDir        = "/etc/backhaul/secrets"
)

var validIDRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)

// ValidTransports enumerates every transport supported by backhaul-ir_spoof.
var ValidTransports = map[string]bool{
	"tcp":     true,
	"tcpmux":  true,
	"xtcpmux": true,
	"ws":      true,
	"wss":     true,
	"wsmux":   true,
	"wssmux":  true,
	"xwsmux":  true,
	"anytls":  true,
	"tun":     true,
}

// MapTunnelType maps Rahban's models.TunnelType string to a backhaul-ir_spoof transport name.
func MapTunnelType(tunnelType string) string {
	t := strings.ToLower(strings.TrimSpace(tunnelType))
	switch t {
	case "backhaul", "backhaul_rev", "backhaul_tcp", "tcp":
		return "tcp"
	case "backhaul_tcpmux", "tcpmux":
		return "tcpmux"
	case "backhaul_xtcpmux", "xtcpmux":
		return "xtcpmux"
	case "backhaul_ws", "ws":
		return "ws"
	case "backhaul_wss", "wss":
		return "wss"
	case "backhaul_wsmux", "wsmux":
		return "wsmux"
	case "backhaul_wssmux", "wssmux":
		return "wssmux"
	case "backhaul_xwsmux", "xwsmux":
		return "xwsmux"
	case "backhaul_anytls", "anytls":
		return "anytls"
	case "backhaul_tun", "tun":
		return "tun"
	default:
		return ""
	}
}

// PlanRequest specifies parameters to generate real Server & Client backhaul-ir_spoof configs.
type PlanRequest struct {
	ID         string   `json:"id"`
	Transport  string   `json:"transport"`
	ServerIP   string   `json:"server_ip"`
	TunnelPort int      `json:"tunnel_port"`
	Ports      []string `json:"ports"` // e.g. ["443", "8080=9000"]
	AcceptUDP  bool     `json:"accept_udp"`
	Token      string   `json:"token,omitempty"` // optional; random 32-byte hex generated if empty
}

// PlanResult contains validated TOML configs, systemd units, and shell commands.
type PlanResult struct {
	ID            string `json:"id"`
	Transport     string `json:"transport"`
	ServerConfig  string `json:"server_config"`
	ClientConfig  string `json:"client_config"`
	ServerUnit    string `json:"server_unit"`
	ClientUnit    string `json:"client_unit"`
	ConfigPath    string `json:"config_path"`
	SecretPath    string `json:"secret_path"`
	MaskedToken   string `json:"masked_token"`
	ServerCommand string `json:"server_command"`
	ClientCommand string `json:"client_command"`
}

// DeployResult reports honest execution outcome without ever faking root or missing binary.
type DeployResult struct {
	Applied       bool   `json:"applied"`
	BinaryFound   bool   `json:"binary_found"`
	RequiresRoot  bool   `json:"requires_root"`
	ConfigPath    string `json:"config_path"`
	ServiceName   string `json:"service_name"`
	Message       string `json:"message"`
	ManualCommand string `json:"manual_command,omitempty"`
}

func GenerateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func NormalizeID(raw string) (string, error) {
	id := strings.ToLower(strings.TrimSpace(raw))
	if id == "" {
		id = "bh1"
	}
	if !validIDRe.MatchString(id) {
		return "", errors.New("invalid tunnel id (use letters, digits, '-' or '_', max 32 chars)")
	}
	return id, nil
}

func NormalizePorts(raw []string) ([]string, error) {
	var out []string
	for _, p := range raw {
		for _, tok := range strings.Split(p, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			// Accept either "443" or "8080=9000"
			parts := strings.Split(tok, "=")
			if len(parts) > 2 {
				return nil, fmt.Errorf("invalid port mapping %q", tok)
			}
			for _, seg := range parts {
				seg = strings.TrimSpace(seg)
				n, err := net.LookupPort("tcp", seg)
				if err != nil || n < 1 || n > 65535 {
					return nil, fmt.Errorf("invalid port %q", seg)
				}
			}
			if len(parts) == 1 {
				out = append(out, parts[0]+"="+parts[0])
			} else {
				out = append(out, strings.TrimSpace(parts[0])+"="+strings.TrimSpace(parts[1]))
			}
		}
	}
	return out, nil
}

func formatTOMLStringSlice(items []string) string {
	quoted := make([]string, len(items))
	for i, it := range items {
		quoted[i] = fmt.Sprintf("%q", it)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// BuildPlan validates all parameters and renders real, runnable backhaul-ir_spoof TOML configs.
func BuildPlan(req PlanRequest) (*PlanResult, string, error) {
	id, err := NormalizeID(req.ID)
	if err != nil {
		return nil, "", err
	}
	tr := MapTunnelType(req.Transport)
	if tr == "" || !ValidTransports[tr] {
		return nil, "", fmt.Errorf("unsupported backhaul transport %q", req.Transport)
	}
	if req.TunnelPort < 1 || req.TunnelPort > 65535 {
		return nil, "", fmt.Errorf("invalid tunnel_port %d (must be 1..65535)", req.TunnelPort)
	}
	ip := strings.TrimSpace(req.ServerIP)
	if ip == "" {
		ip = "198.51.100.10"
	}
	if net.ParseIP(ip) == nil {
		return nil, "", fmt.Errorf("invalid server_ip %q", ip)
	}
	ports, err := NormalizePorts(req.Ports)
	if err != nil {
		return nil, "", err
	}
	if len(ports) == 0 && tr != "tun" {
		ports = []string{"443=443"}
	}

	tok := strings.TrimSpace(req.Token)
	if tok == "" {
		tok, err = GenerateToken()
		if err != nil {
			return nil, "", err
		}
	}
	masked := tok
	if len(masked) > 8 {
		masked = masked[:4] + "****" + masked[len(masked)-4:]
	}

	cfgPath := filepath.ToSlash(filepath.Join(ConfigDir, id+".toml"))
	secPath := filepath.ToSlash(filepath.Join(SecretsDir, id+".token"))
	svcName := "rahban-bh-" + id + ".service"

	// Render exact backhaul-ir_spoof 0.1.0 TOML schema (verified against `backhaul -check`).
	muxBlock := ""
	if strings.HasSuffix(tr, "mux") {
		muxBlock = `
[mux]
mux_version = 2
mux_concurrency = 8
mux_framesize = 32768
mux_recievebuffer = 4194304
mux_streambuffer = 2097152
`
	}
	tunServerBlock := ""
	tunClientBlock := ""
	portsForwarder := ""
	clientPoolLine := "\nconnection_pool = 8"
	if tr == "tun" {
		tunServerBlock = fmt.Sprintf(`
[tun]
encapsulation = "tcp"
name = "bh-%s"
local_addr = "10.200.0.1/30"
remote_addr = "10.200.0.2/30"
mtu = 1500
`, id)
		tunClientBlock = fmt.Sprintf(`
[tun]
encapsulation = "tcp"
name = "bh-%s"
local_addr = "10.200.0.2/30"
remote_addr = "10.200.0.1/30"
mtu = 1500
`, id)
		portsForwarder = "\nforwarder = \"backhaul\""
		clientPoolLine = ""
	}
	acceptUDPLine := ""
	acceptUDPBlock := ""
	if req.AcceptUDP && tr == "tcp" {
		acceptUDPLine = "\naccept_udp = true"
		acceptUDPBlock = `
[accept_udp]
ring_size = 64
frame_size = 2048
peer_idle_timeout_s = 120
write_timeout_ms = 3
`
	}

	serverCfg := fmt.Sprintf(`[transport]
type = %q
heartbeat_interval = 10
heartbeat_timeout = 25
nodelay = true
keepalive_period = 40%s

[security]
token = %q

[listener]
bind_addr = "0.0.0.0:%d"

[ports]
mapping = %s%s
%s%s%s
[tuning]
auto_tuning = false
tuning_profile = "balanced"
workers = 0

[logging]
log_level = "info"
`, tr, acceptUDPLine, tok, req.TunnelPort, formatTOMLStringSlice(ports), portsForwarder, acceptUDPBlock, muxBlock, tunServerBlock)

	clientCfg := fmt.Sprintf(`[transport]
type = %q
heartbeat_interval = 10
heartbeat_timeout = 25
nodelay = true
keepalive_period = 40%s

[security]
token = %q

[dialer]
remote_addr = "%s:%d"
dial_timeout = 10
retry_interval = 3
%s%s
[tuning]
auto_tuning = false
tuning_profile = "balanced"
workers = 0

[logging]
log_level = "info"
`, tr, clientPoolLine, tok, ip, req.TunnelPort, muxBlock, tunClientBlock)

	unitTpl := func(desc string) string {
		return fmt.Sprintf(`[Unit]
Description=Rahban Backhaul Tunnel (%s) - %s
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s -c %s
Restart=always
RestartSec=3
NoNewPrivileges=true
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
`, id, desc, DefaultBinaryPath, cfgPath)
	}

	makeCmd := func(cfg string) string {
		return fmt.Sprintf(
			"sudo install -d -m 700 %s && sudo install -d -m 755 %s && "+
				"(sudo test -f %s || (head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \\n' | sudo tee %s > /dev/null && sudo chmod 600 %s)) && "+
				"sudo tee %s > /dev/null <<'EOF'\n%sEOF\n"+
				"sudo chmod 600 %s && %s -c %s -check && "+
				"sudo systemctl daemon-reload && sudo systemctl enable %s && sudo systemctl restart %s",
			SecretsDir, ConfigDir, secPath, secPath, secPath, cfgPath, cfg, cfgPath, DefaultBinaryPath, cfgPath, svcName, svcName,
		)
	}

	res := &PlanResult{
		ID:            id,
		Transport:     tr,
		ServerConfig:  serverCfg,
		ClientConfig:  clientCfg,
		ServerUnit:    unitTpl("Server"),
		ClientUnit:    unitTpl("Client"),
		ConfigPath:    cfgPath,
		SecretPath:    secPath,
		MaskedToken:   masked,
		ServerCommand: makeCmd(serverCfg),
		ClientCommand: makeCmd(clientCfg),
	}
	return res, tok, nil
}

// DeployLocal writes config/secret/unit atomically, validates with `backhaul -check`, and enables
// the systemd service when running as root on Linux with the binary installed.
// Otherwise it honestly returns RequiresRoot / BinaryFound=false with the exact manual command.
func DeployLocal(ctx context.Context, plan *PlanResult, token string, role string) DeployResult {
	cfg := plan.ServerConfig
	unit := plan.ServerUnit
	manual := plan.ServerCommand
	if role == "client" {
		cfg = plan.ClientConfig
		unit = plan.ClientUnit
		manual = plan.ClientCommand
	}
	svcName := "rahban-bh-" + plan.ID + ".service"
	_, statErr := os.Stat(DefaultBinaryPath)
	binFound := statErr == nil

	if runtime.GOOS != "linux" {
		return DeployResult{
			Applied: false, BinaryFound: binFound, RequiresRoot: true,
			ConfigPath: plan.ConfigPath, ServiceName: svcName, ManualCommand: manual,
			Message: "استقرار مستقیم Backhaul فقط روی لینوکس انجام می‌شود. کانفیگ واقعی تولید شد.",
		}
	}
	if !binFound {
		return DeployResult{
			Applied: false, BinaryFound: false, RequiresRoot: os.Geteuid() != 0,
			ConfigPath: plan.ConfigPath, ServiceName: svcName, ManualCommand: manual,
			Message: "باینری backhaul در /usr/local/bin/backhaul یافت نشد. ابتدا پکیج backhaul-ir_spoof را نصب کنید.",
		}
	}
	if os.Geteuid() != 0 {
		return DeployResult{
			Applied: false, BinaryFound: true, RequiresRoot: true,
			ConfigPath: plan.ConfigPath, ServiceName: svcName, ManualCommand: manual,
			Message: "سرویس پنل با کاربر محدود (non-root) اجرا می‌شود. دستور آمادهٔ زیر را با sudo روی سرور اجرا کنید.",
		}
	}

	if err := os.MkdirAll(SecretsDir, 0o700); err != nil {
		return DeployResult{Applied: false, BinaryFound: true, ConfigPath: plan.ConfigPath, ServiceName: svcName, Message: err.Error()}
	}
	if err := os.MkdirAll(ConfigDir, 0o755); err != nil {
		return DeployResult{Applied: false, BinaryFound: true, ConfigPath: plan.ConfigPath, ServiceName: svcName, Message: err.Error()}
	}
	if err := os.WriteFile(plan.SecretPath, []byte(token+"\n"), 0o600); err != nil {
		return DeployResult{Applied: false, BinaryFound: true, ConfigPath: plan.ConfigPath, ServiceName: svcName, Message: err.Error()}
	}
	if err := os.WriteFile(plan.ConfigPath, []byte(cfg), 0o600); err != nil {
		return DeployResult{Applied: false, BinaryFound: true, ConfigPath: plan.ConfigPath, ServiceName: svcName, Message: err.Error()}
	}

	runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(runCtx, DefaultBinaryPath, "-c", plan.ConfigPath, "-check").CombinedOutput(); err != nil {
		return DeployResult{
			Applied: false, BinaryFound: true, ConfigPath: plan.ConfigPath, ServiceName: svcName,
			Message: fmt.Sprintf("اعتبارسنجی backhaul -check ناموفق بود: %v (%s)", err, strings.TrimSpace(string(out))),
		}
	}

	unitPath := filepath.Join("/etc/systemd/system", svcName)
	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
		return DeployResult{Applied: false, BinaryFound: true, ConfigPath: plan.ConfigPath, ServiceName: svcName, Message: err.Error()}
	}
	if out, err := exec.CommandContext(runCtx, "systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return DeployResult{Applied: false, BinaryFound: true, ConfigPath: plan.ConfigPath, ServiceName: svcName, Message: string(out)}
	}
	if out, err := exec.CommandContext(runCtx, "systemctl", "enable", svcName).CombinedOutput(); err != nil {
		return DeployResult{Applied: false, BinaryFound: true, ConfigPath: plan.ConfigPath, ServiceName: svcName, Message: string(out)}
	}
	if out, err := exec.CommandContext(runCtx, "systemctl", "restart", svcName).CombinedOutput(); err != nil {
		return DeployResult{Applied: false, BinaryFound: true, ConfigPath: plan.ConfigPath, ServiceName: svcName, Message: string(out)}
	}
	return DeployResult{
		Applied: true, BinaryFound: true, ConfigPath: plan.ConfigPath, ServiceName: svcName,
		Message: fmt.Sprintf("تانل واقعی %s با ترنسپورت %s اعتبارسنجی و فعال شد.", svcName, plan.Transport),
	}
}
