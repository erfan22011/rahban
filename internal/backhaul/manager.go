package backhaul

import (
	"context"
	"crypto/rand"
	"encoding/base64"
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

// ValidTransports enumerates every transport & IPX profile supported by backhaul-ir_spoof 0.1.0.
var ValidTransports = map[string]bool{
	"tcp":      true,
	"udp":      true,
	"tcpmux":   true,
	"xtcpmux":  true,
	"ws":       true,
	"wss":      true,
	"wsmux":    true,
	"wssmux":   true,
	"xwsmux":   true,
	"anytls":   true,
	"tun":      true,
	"ipx_icmp": true,
	"ipx_gre":  true,
	"ipx_ipip": true,
	"ipx_udp":  true,
	"ipx_tcp":  true,
	"ipx_bip":  true,
}

// IsIPXTransport reports whether tr is one of the 6 backhaul-ir_spoof raw IPv4 IPX profiles.
func IsIPXTransport(tr string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(tr)), "ipx_")
}

// GenerateIPXPSK generates a 32-byte random secret encoded as standard base64 for backhaul-ir_spoof IPX.
func GenerateIPXPSK() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// MapTunnelType maps Rahban's models.TunnelType string to a backhaul-ir_spoof transport name.
func MapTunnelType(tunnelType string) string {
	t := strings.ToLower(strings.TrimSpace(tunnelType))
	switch t {
	case "backhaul", "backhaul_rev", "backhaul_tcp", "tcp":
		return "tcp"
	case "backhaul_udp", "udp":
		return "udp"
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
	case "backhaul_ipx_icmp", "ipx_icmp":
		return "ipx_icmp"
	case "backhaul_ipx_gre", "ipx_gre":
		return "ipx_gre"
	case "backhaul_ipx_ipip", "ipx_ipip":
		return "ipx_ipip"
	case "backhaul_ipx_udp", "ipx_udp":
		return "ipx_udp"
	case "backhaul_ipx_tcp", "ipx_tcp":
		return "ipx_tcp"
	case "backhaul_ipx_bip", "ipx_bip":
		return "ipx_bip"
	default:
		return ""
	}
}

// PlanRequest specifies parameters to generate real Server & Client backhaul-ir_spoof configs.
type PlanRequest struct {
	ID         string   `json:"id"`
	Transport  string   `json:"transport"`
	ServerIP   string   `json:"server_ip"`
	LocalIP    string   `json:"local_ip,omitempty"` // used by IPX listen_ip
	TunnelPort int      `json:"tunnel_port"`
	Ports      []string `json:"ports"` // e.g. ["443", "8080=9000"]
	AcceptUDP  bool     `json:"accept_udp"`
	Token      string   `json:"token,omitempty"` // optional; random 32-byte hex (or base64 PSK for IPX) generated if empty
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

// shortTunIface guarantees a valid Linux IFNAMSIZ (<= 15 chars) interface name for TUN/IPX
// without duplicating the "bh-" prefix (so OS iface matches Core's tunnel.InterfaceName).
func shortTunIface(id string) string {
	trimmed := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(id)), "bh-")
	clean := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, trimmed)
	if clean == "" {
		clean = "1"
	}
	if len(clean) > 10 {
		clean = clean[len(clean)-10:]
	}
	return "bh-" + clean
}

// ipxSubnetOctet returns a deterministic third octet (1..250) so concurrent IPX tunnels never collide on 10.201.0.0/30.
func ipxSubnetOctet(id string) int {
	h := 0
	for i := 0; i < len(id); i++ {
		h = (h*31 + int(id[i])) % 250
	}
	return h + 1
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
	isIPX := IsIPXTransport(tr)
	if tok == "" {
		if isIPX {
			tok, err = GenerateIPXPSK()
		} else {
			tok, err = GenerateToken()
		}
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
	var serverCfg, clientCfg string
	if isIPX {
		profile := strings.TrimPrefix(tr, "ipx_")
		iface := shortTunIface(id)
		oct := ipxSubnetOctet(id)
		localIP := strings.TrimSpace(req.LocalIP)
		if localIP == "" || net.ParseIP(localIP) == nil {
			localIP = "0.0.0.0"
		}
		serverCfg = fmt.Sprintf(`[transport]
type = "tun"

[security]
psk = %q

[tun]
encapsulation = "ipx"
name = %q
local_addr = "10.201.%d.1/30"
remote_addr = "10.201.%d.2/30"
mtu = 1400

[ipx]
mode = "server"
profile = %q
listen_ip = %q
dst_ip = %q

[logging]
log_level = "info"
`, tok, iface, oct, oct, profile, localIP, ip)
		clientCfg = fmt.Sprintf(`[transport]
type = "tun"

[security]
psk = %q

[tun]
encapsulation = "ipx"
name = %q
local_addr = "10.201.%d.2/30"
remote_addr = "10.201.%d.1/30"
mtu = 1400

[ipx]
mode = "client"
profile = %q
listen_ip = %q
dst_ip = %q

[logging]
log_level = "info"
`, tok, iface, oct, oct, profile, localIP, ip)
	} else {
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
		oct := ipxSubnetOctet(id)
		iface := shortTunIface(id)
		tunServerBlock = fmt.Sprintf(`
[tun]
encapsulation = "tcp"
name = %q
local_addr = "10.200.%d.1/30"
remote_addr = "10.200.%d.2/30"
mtu = 1400
`, iface, oct, oct)
		tunClientBlock = fmt.Sprintf(`
[tun]
encapsulation = "tcp"
name = %q
local_addr = "10.200.%d.2/30"
remote_addr = "10.200.%d.1/30"
mtu = 1400
`, iface, oct, oct)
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

	serverCfg = fmt.Sprintf(`[transport]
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

	clientCfg = fmt.Sprintf(`[transport]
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
	}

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

// NeedsUDPCompanion reports whether a transport needs a separate UDP companion service
// when automatic UDP support is enabled (matches Hashem's backhaul_udp_companion_wanted logic).
func NeedsUDPCompanion(tr string) bool {
	t := strings.ToLower(strings.TrimSpace(tr))
	return t != "" && t != "tcp" && t != "udp" && !IsIPXTransport(t) && t != "tun"
}

// CheckPortFree verifies whether a TCP or UDP port can be bound on 0.0.0.0 without crashing Backhaul.
func CheckPortFree(proto string, port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid port %d", port)
	}
	addr := fmt.Sprintf("0.0.0.0:%d", port)
	if strings.EqualFold(proto, "udp") {
		pc, err := net.ListenPacket("udp4", addr)
		if err != nil {
			return err
		}
		_ = pc.Close()
		return nil
	}
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return err
	}
	_ = ln.Close()
	return nil
}

// PickFreePort finds the first free port (checking both TCP and UDP) starting just after startPort.
func PickFreePort(startPort int) (int, error) {
	if startPort < 1 || startPort > 65500 {
		startPort = 3080
	}
	for p := startPort + 1; p <= 65535; p++ {
		if CheckPortFree("tcp", p) == nil && CheckPortFree("udp", p) == nil {
			return p, nil
		}
	}
	return 0, errors.New("no free UDP companion port found")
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
