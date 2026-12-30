package frp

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
	"strconv"
	"strings"
	"time"
)

const (
	FRPSBinaryPath = "/usr/local/bin/frps"
	FRPCBinaryPath = "/usr/local/bin/frpc"
	ConfigDir      = "/etc/rahban/frp"
)

var safeIDRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)

type PlanRequest struct {
	ID         string
	ServerIP   string
	TunnelPort int
	Ports      []string // e.g. ["443", "8080=9000"]
	EnableUDP  bool
	Token      string
}

type PlanResult struct {
	ID           string
	ServerConfig string
	ClientConfig string
	ServerUnit   string
	ClientUnit   string
	ServerPath   string
	ClientPath   string
	ServerSvc    string
	ClientSvc    string
	Token        string
}

type DeployResult struct {
	Applied     bool
	BinaryFound bool
	ServiceName string
	Message     string
}

func GenerateToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func NormalizeID(raw string) (string, error) {
	id := strings.ToLower(strings.TrimSpace(raw))
	id = strings.TrimPrefix(strings.TrimSuffix(id, ".service"), "rahban-frps-")
	id = strings.TrimPrefix(id, "rahban-frpc-")
	if id == "" {
		id = "frp1"
	}
	if !safeIDRe.MatchString(id) {
		return "", errors.New("invalid frp tunnel id")
	}
	return id, nil
}

func BuildPlan(req PlanRequest) (*PlanResult, error) {
	id, err := NormalizeID(req.ID)
	if err != nil {
		return nil, err
	}
	if req.TunnelPort < 1 || req.TunnelPort > 65535 {
		return nil, fmt.Errorf("invalid frp tunnel_port: %d", req.TunnelPort)
	}
	if req.ServerIP != "" && net.ParseIP(req.ServerIP) == nil {
		return nil, fmt.Errorf("invalid frp server_ip: %s", req.ServerIP)
	}
	tok := strings.TrimSpace(req.Token)
	if tok == "" {
		tok, err = GenerateToken()
		if err != nil {
			return nil, err
		}
	}

	serverCfg := fmt.Sprintf(`bindAddr = "0.0.0.0"
bindPort = %d
auth.method = "token"
auth.token = %q
transport.tls.force = true
log.level = "info"
`, req.TunnelPort, tok)

	var clientB strings.Builder
	clientB.WriteString(fmt.Sprintf(`serverAddr = %q
serverPort = %d
auth.method = "token"
auth.token = %q
transport.tls.enable = true
transport.tcpMux = true
log.level = "info"
`, req.ServerIP, req.TunnelPort, tok))

	seen := make(map[string]bool)
	for _, raw := range req.Ports {
		for _, tokP := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
			tokP = strings.TrimSpace(tokP)
			if tokP == "" {
				continue
			}
			localP, remoteP := tokP, tokP
			if strings.Contains(tokP, "=") {
				parts := strings.SplitN(tokP, "=", 2)
				remoteP, localP = strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
			}
			lp, lerr := strconv.Atoi(localP)
			rp, rerr := strconv.Atoi(remoteP)
			if lerr != nil || rerr != nil || lp < 1 || lp > 65535 || rp < 1 || rp > 65535 {
				continue
			}
			key := fmt.Sprintf("%d-%d", rp, lp)
			if seen[key] {
				continue
			}
			seen[key] = true
			clientB.WriteString(fmt.Sprintf(`
[[proxies]]
name = "rahban-tcp-%s-%d"
type = "tcp"
localIP = "127.0.0.1"
localPort = %d
remotePort = %d
`, id, rp, lp, rp))
			if req.EnableUDP {
				clientB.WriteString(fmt.Sprintf(`
[[proxies]]
name = "rahban-udp-%s-%d"
type = "udp"
localIP = "127.0.0.1"
localPort = %d
remotePort = %d
`, id, rp, lp, rp))
			}
		}
	}

	serverSvc := "rahban-frps-" + id + ".service"
	clientSvc := "rahban-frpc-" + id + ".service"
	serverPath := filepath.ToSlash(filepath.Join(ConfigDir, id+"-frps.toml"))
	clientPath := filepath.ToSlash(filepath.Join(ConfigDir, id+"-frpc.toml"))

	unitTpl := func(desc, bin, cfg string) string {
		return fmt.Sprintf(`[Unit]
Description=Rahban Managed FRP (%s) - %s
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
`, id, desc, bin, cfg)
	}

	return &PlanResult{
		ID:           id,
		ServerConfig: serverCfg,
		ClientConfig: clientB.String(),
		ServerUnit:   unitTpl("Server", FRPSBinaryPath, serverPath),
		ClientUnit:   unitTpl("Client", FRPCBinaryPath, clientPath),
		ServerPath:   serverPath,
		ClientPath:   clientPath,
		ServerSvc:    serverSvc,
		ClientSvc:    clientSvc,
		Token:        tok,
	}, nil
}

// DeployLocal writes config and systemd unit strictly under rahban-frps/frpc-* prefixes.
// Never touches any pre-existing external frps/frpc service on the server.
func DeployLocal(ctx context.Context, plan *PlanResult, role string) DeployResult {
	isClient := strings.EqualFold(role, "client")
	bin := FRPSBinaryPath
	cfg := plan.ServerConfig
	cfgPath := plan.ServerPath
	unit := plan.ServerUnit
	svc := plan.ServerSvc
	if isClient {
		bin = FRPCBinaryPath
		cfg = plan.ClientConfig
		cfgPath = plan.ClientPath
		unit = plan.ClientUnit
		svc = plan.ClientSvc
	}
	if runtime.GOOS != "linux" {
		return DeployResult{ServiceName: svc, Message: "FRP deploy supported on linux only"}
	}
	if _, err := os.Stat(bin); err != nil {
		return DeployResult{BinaryFound: false, ServiceName: svc, Message: "binary not found at " + bin}
	}
	if os.Geteuid() != 0 {
		return DeployResult{BinaryFound: true, ServiceName: svc, Message: "root privileges required to deploy " + svc}
	}
	if err := os.MkdirAll(ConfigDir, 0o700); err != nil {
		return DeployResult{BinaryFound: true, ServiceName: svc, Message: err.Error()}
	}
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		return DeployResult{BinaryFound: true, ServiceName: svc, Message: err.Error()}
	}
	unitPath := filepath.Join("/etc/systemd/system", svc)
	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
		return DeployResult{BinaryFound: true, ServiceName: svc, Message: err.Error()}
	}
	rCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(rCtx, "systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return DeployResult{BinaryFound: true, ServiceName: svc, Message: strings.TrimSpace(string(out))}
	}
	if out, err := exec.CommandContext(rCtx, "systemctl", "enable", "--now", svc).CombinedOutput(); err != nil {
		return DeployResult{BinaryFound: true, ServiceName: svc, Message: strings.TrimSpace(string(out))}
	}
	if out, err := exec.CommandContext(rCtx, "systemctl", "restart", svc).CombinedOutput(); err != nil {
		return DeployResult{BinaryFound: true, ServiceName: svc, Message: strings.TrimSpace(string(out))}
	}
	return DeployResult{Applied: true, BinaryFound: true, ServiceName: svc, Message: "FRP service " + svc + " deployed and active"}
}
