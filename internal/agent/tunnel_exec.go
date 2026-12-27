package agent

import (
	"context"
	"encoding/json"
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

	"sentinel/internal/backhaul"
	"sentinel/internal/tunnel"
)

var (
	safeIfaceRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,14}$`)
	safeIDRe    = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
	safeTokenRe = regexp.MustCompile(`^[a-fA-F0-9]{16,128}$`)
)

const pausedConflictsPath = "/var/lib/sentinel-agent/paused_conflicts.json"

// CommandResult captures the structured execution outcome reported back to Core.
type CommandResult struct {
	OK      bool   `json:"ok"`
	Status  string `json:"status"` // succeeded | failed | rolled_back | unknown
	Output  string `json:"output"`
	ErrText string `json:"error,omitempty"`
}

func execBackhaulDeploy(ctx context.Context, p map[string]string) CommandResult {
	idRaw := p["tunnel_id"]
	if idRaw == "" {
		idRaw = p["id"]
	}
	id, err := backhaul.NormalizeID(idRaw)
	if err != nil {
		return CommandResult{Status: "failed", ErrText: err.Error()}
	}
	transport := p["transport"]
	if transport == "" {
		transport = p["tunnel_type"]
	}
	tr := backhaul.MapTunnelType(transport)
	if tr == "" {
		return CommandResult{Status: "failed", ErrText: "unsupported backhaul transport: " + transport}
	}
	role := strings.ToLower(strings.TrimSpace(p["role"]))
	if role != "client" {
		role = "server"
	}
	portNum, err := strconv.Atoi(strings.TrimSpace(p["tunnel_port"]))
	if err != nil || portNum < 1 || portNum > 65535 {
		return CommandResult{Status: "failed", ErrText: "invalid tunnel_port: " + p["tunnel_port"]}
	}
	serverIP := strings.TrimSpace(p["server_ip"])
	if role == "client" && net.ParseIP(serverIP) == nil {
		return CommandResult{Status: "failed", ErrText: "invalid server_ip for backhaul client: " + serverIP}
	}
	if serverIP == "" {
		serverIP = "0.0.0.0"
	}
	var ports []string
	if raw := strings.TrimSpace(p["ports"]); raw != "" {
		ports = strings.Split(raw, ",")
	}
	acceptUDP := p["accept_udp"] == "true" || p["accept_udp"] == "1"
	tok := strings.TrimSpace(p["token"])
	if tok != "" && !safeTokenRe.MatchString(tok) {
		return CommandResult{Status: "failed", ErrText: "invalid token format (expected hex)"}
	}

	plan, finalTok, err := backhaul.BuildPlan(backhaul.PlanRequest{
		ID:         id,
		Transport:  tr,
		ServerIP:   serverIP,
		TunnelPort: portNum,
		Ports:      ports,
		AcceptUDP:  acceptUDP,
		Token:      tok,
	})
	if err != nil {
		return CommandResult{Status: "failed", ErrText: err.Error()}
	}
	res := backhaul.DeployLocal(ctx, plan, finalTok, role)
	if !res.Applied {
		return CommandResult{OK: false, Status: "failed", Output: res.Message, ErrText: res.Message}
	}
	// Verify systemd unit is actually active after deploy
	rCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	activeOut, err := exec.CommandContext(rCtx, "systemctl", "is-active", res.ServiceName).Output()
	if err != nil || strings.TrimSpace(string(activeOut)) != "active" {
		return CommandResult{OK: false, Status: "failed", Output: strings.TrimSpace(string(activeOut)), ErrText: res.ServiceName + " is not active after start"}
	}
	return CommandResult{
		OK:     true,
		Status: "succeeded",
		Output: fmt.Sprintf("backhaul %s (%s) active as %s", res.ServiceName, tr, role),
	}
}

func execBackhaulAction(ctx context.Context, action string, p map[string]string) CommandResult {
	if runtime.GOOS != "linux" {
		return CommandResult{Status: "failed", ErrText: "backhaul management supported on linux only"}
	}
	id, err := backhaul.NormalizeID(p["tunnel_id"])
	if err != nil {
		return CommandResult{Status: "failed", ErrText: err.Error()}
	}
	svc := "rahban-bh-" + id + ".service"
	rCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	switch action {
	case "backhaul_stop":
		out, err := exec.CommandContext(rCtx, "systemctl", "disable", "--now", svc).CombinedOutput()
		if err != nil {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
		return CommandResult{OK: true, Status: "succeeded", Output: "stopped " + svc}
	case "backhaul_delete":
		_, _ = exec.CommandContext(rCtx, "systemctl", "disable", "--now", svc).CombinedOutput()
		_ = os.Remove(filepath.Join("/etc/systemd/system", svc))
		_ = os.Remove(filepath.Join(backhaul.ConfigDir, id+".toml"))
		_ = os.Remove(filepath.Join(backhaul.SecretsDir, id+".token"))
		_, _ = exec.CommandContext(rCtx, "systemctl", "daemon-reload").CombinedOutput()
		return CommandResult{OK: true, Status: "succeeded", Output: "deleted " + svc + " and config"}
	default:
		return CommandResult{Status: "failed", ErrText: "unknown backhaul action: " + action}
	}
}

func execOSTunnelCreateOrUpdate(ctx context.Context, p map[string]string) CommandResult {
	if runtime.GOOS != "linux" {
		return CommandResult{Status: "failed", ErrText: "OS tunnel management supported on linux only"}
	}
	if os.Geteuid() != 0 {
		return CommandResult{Status: "failed", ErrText: "root privileges required to configure OS tunnel interfaces"}
	}
	tType := strings.ToLower(strings.TrimSpace(p["tunnel_type"]))
	if backhaul.MapTunnelType(tType) != "" {
		return execBackhaulDeploy(ctx, p)
	}
	iface := strings.TrimSpace(p["interface_name"])
	if !safeIfaceRe.MatchString(iface) {
		return CommandResult{Status: "failed", ErrText: "invalid interface_name: " + iface}
	}
	localIP := extractHostIP(p["local_endpoint"])
	remoteIP := extractHostIP(p["remote_endpoint"])
	mtu := strings.TrimSpace(p["mtu"])
	if mtu == "" {
		mtu = "1420"
	}
	if n, err := strconv.Atoi(mtu); err != nil || n < 576 || n > 9000 {
		return CommandResult{Status: "failed", ErrText: "invalid mtu: " + mtu}
	}
	tunCIDR := strings.TrimSpace(p["tunnel_cidr"])

	rCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	switch tType {
	case "gre", "ipip":
		if net.ParseIP(localIP) == nil || net.ParseIP(remoteIP) == nil {
			return CommandResult{Status: "failed", ErrText: fmt.Sprintf("%s requires valid local_ip (%q) and remote_ip (%q)", tType, localIP, remoteIP)}
		}
		// Safely replace only this specific interface if updating
		_, _ = exec.CommandContext(rCtx, "ip", "tunnel", "del", iface).CombinedOutput()
		if out, err := exec.CommandContext(rCtx, "ip", "tunnel", "add", iface, "mode", tType, "local", localIP, "remote", remoteIP, "ttl", "255").CombinedOutput(); err != nil {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
		if tunCIDR != "" {
			if _, _, err := net.ParseCIDR(tunCIDR); err != nil {
				return CommandResult{Status: "failed", ErrText: "invalid tunnel_cidr: " + tunCIDR}
			}
			if out, err := exec.CommandContext(rCtx, "ip", "addr", "add", tunCIDR, "dev", iface).CombinedOutput(); err != nil {
				return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
			}
		}
		if out, err := exec.CommandContext(rCtx, "ip", "link", "set", "dev", iface, "mtu", mtu, "up").CombinedOutput(); err != nil {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
		return CommandResult{OK: true, Status: "succeeded", Output: fmt.Sprintf("%s interface %s up (%s -> %s)", tType, iface, localIP, remoteIP)}

	case "vxlan":
		if net.ParseIP(localIP) == nil || net.ParseIP(remoteIP) == nil {
			return CommandResult{Status: "failed", ErrText: "vxlan requires valid local_ip and remote_ip"}
		}
		vni := strings.TrimSpace(p["vni"])
		if vni == "" {
			vni = "100"
		}
		if n, err := strconv.Atoi(vni); err != nil || n < 1 || n > 16777215 {
			return CommandResult{Status: "failed", ErrText: "invalid vni: " + vni}
		}
		dstPort := strings.TrimSpace(p["tunnel_port"])
		if dstPort == "" {
			dstPort = "4789"
		}
		if n, err := strconv.Atoi(dstPort); err != nil || n < 1 || n > 65535 {
			return CommandResult{Status: "failed", ErrText: "invalid vxlan dstport: " + dstPort}
		}
		_, _ = exec.CommandContext(rCtx, "ip", "link", "del", iface).CombinedOutput()
		args := []string{"link", "add", iface, "type", "vxlan", "id", vni, "local", localIP, "remote", remoteIP, "dstport", dstPort}
		if out, err := exec.CommandContext(rCtx, "ip", args...).CombinedOutput(); err != nil {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
		if tunCIDR != "" {
			if _, _, err := net.ParseCIDR(tunCIDR); err != nil {
				return CommandResult{Status: "failed", ErrText: "invalid tunnel_cidr: " + tunCIDR}
			}
			_, _ = exec.CommandContext(rCtx, "ip", "addr", "add", tunCIDR, "dev", iface).CombinedOutput()
		}
		if out, err := exec.CommandContext(rCtx, "ip", "link", "set", "dev", iface, "mtu", mtu, "up").CombinedOutput(); err != nil {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
		return CommandResult{OK: true, Status: "succeeded", Output: fmt.Sprintf("vxlan interface %s up (vni=%s, port=%s)", iface, vni, dstPort)}

	case "wireguard", "wireguard_gaming":
		if _, err := exec.LookPath("wg"); err != nil {
			return CommandResult{Status: "failed", ErrText: "wireguard-tools (wg) is not installed on this server"}
		}
		if _, err := exec.LookPath("wg-quick"); err != nil {
			return CommandResult{Status: "failed", ErrText: "wg-quick is not installed on this server"}
		}
		cfgPath := filepath.Join("/etc/wireguard", iface+".conf")
		if _, err := os.Stat(cfgPath); err != nil {
			return CommandResult{Status: "failed", ErrText: "wireguard config not staged at " + cfgPath}
		}
		_, _ = exec.CommandContext(rCtx, "wg-quick", "down", iface).CombinedOutput()
		out, err := exec.CommandContext(rCtx, "wg-quick", "up", iface).CombinedOutput()
		if err != nil {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
		return CommandResult{OK: true, Status: "succeeded", Output: "wireguard interface " + iface + " brought up"}

	case "openvpn":
		if _, err := exec.LookPath("openvpn"); err != nil {
			return CommandResult{Status: "failed", ErrText: "openvpn binary is not installed on this server"}
		}
		svc := "openvpn@" + iface
		if !safeSvcRe.MatchString(svc) {
			return CommandResult{Status: "failed", ErrText: "invalid openvpn service name"}
		}
		out, err := exec.CommandContext(rCtx, "systemctl", "restart", "--", svc).CombinedOutput()
		if err != nil {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
		return CommandResult{OK: true, Status: "succeeded", Output: "restarted " + svc}

	default:
		return CommandResult{Status: "failed", ErrText: fmt.Sprintf("tunnel_type %q does not have an automated OS builder yet", tType)}
	}
}

func execOSTunnelDelete(ctx context.Context, p map[string]string) CommandResult {
	if runtime.GOOS != "linux" {
		return CommandResult{Status: "failed", ErrText: "OS tunnel deletion supported on linux only"}
	}
	tType := strings.ToLower(strings.TrimSpace(p["tunnel_type"]))
	if backhaul.MapTunnelType(tType) != "" {
		return execBackhaulAction(ctx, "backhaul_delete", p)
	}
	iface := strings.TrimSpace(p["interface_name"])
	if !safeIfaceRe.MatchString(iface) {
		return CommandResult{Status: "failed", ErrText: "invalid interface_name: " + iface}
	}
	rCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	switch tType {
	case "gre", "ipip":
		out, err := exec.CommandContext(rCtx, "ip", "tunnel", "del", iface).CombinedOutput()
		if err != nil {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
	case "vxlan":
		out, err := exec.CommandContext(rCtx, "ip", "link", "del", iface).CombinedOutput()
		if err != nil {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
	case "wireguard", "wireguard_gaming":
		out, err := exec.CommandContext(rCtx, "wg-quick", "down", iface).CombinedOutput()
		if err != nil {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
	default:
		return CommandResult{Status: "failed", ErrText: "unsupported delete type: " + tType}
	}
	return CommandResult{OK: true, Status: "succeeded", Output: "deleted interface " + iface}
}

func execDiscover() CommandResult {
	ifaces, ifTuns := tunnel.DiscoverLocalInterfaces("local")
	svcTuns := tunnel.DiscoverLocalServices("local")
	all := append(ifTuns, svcTuns...)
	payload, _ := json.Marshal(map[string]any{
		"interfaces": ifaces,
		"tunnels":    all,
	})
	return CommandResult{OK: true, Status: "succeeded", Output: string(payload)}
}

func execBackupCollect(ctx context.Context) CommandResult {
	if runtime.GOOS != "linux" {
		return CommandResult{Status: "failed", ErrText: "OS backup collection supported on linux only"}
	}
	data := map[string]any{
		"collected_at": time.Now().UTC(),
		"files":        map[string]string{},
	}
	files := data["files"].(map[string]string)
	for _, glob := range []string{"/etc/backhaul/*.toml", "/etc/systemd/system/rahban-bh-*.service"} {
		matches, _ := filepath.Glob(glob)
		for _, m := range matches {
			if b, err := os.ReadFile(m); err == nil {
				files[m] = string(b)
			}
		}
	}
	rCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(rCtx, "ip", "-brief", "addr").Output(); err == nil {
		data["ip_addr"] = string(out)
	}
	if out, err := exec.CommandContext(rCtx, "ip", "route", "show").Output(); err == nil {
		data["ip_route"] = string(out)
	}
	if nft, err := exec.LookPath("nft"); err == nil {
		if out, err := exec.CommandContext(rCtx, nft, "list", "ruleset").Output(); err == nil {
			data["nft_ruleset"] = string(out)
		}
	}
	raw, _ := json.Marshal(data)
	return CommandResult{OK: true, Status: "succeeded", Output: string(raw)}
}

func execRestoreConflicts(ctx context.Context) CommandResult {
	if runtime.GOOS != "linux" {
		return CommandResult{Status: "failed", ErrText: "restore_conflicts supported on linux only"}
	}
	b, err := os.ReadFile(pausedConflictsPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return CommandResult{OK: true, Status: "succeeded", Output: "no paused conflict services to restore"}
		}
		return CommandResult{Status: "failed", ErrText: err.Error()}
	}
	var svcs []string
	if err := json.Unmarshal(b, &svcs); err != nil {
		return CommandResult{Status: "failed", ErrText: err.Error()}
	}
	var failed []string
	for _, svc := range svcs {
		if !safeSvcRe.MatchString(svc) {
			continue
		}
		rCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		if _, err := exec.CommandContext(rCtx, "systemctl", "start", "--", svc).CombinedOutput(); err != nil {
			failed = append(failed, svc)
		}
		cancel()
	}
	if len(failed) > 0 {
		return CommandResult{Status: "failed", ErrText: "failed to restore services: " + strings.Join(failed, ", ")}
	}
	_ = os.Remove(pausedConflictsPath)
	return CommandResult{OK: true, Status: "succeeded", Output: fmt.Sprintf("restored %d paused services", len(svcs))}
}

func execLBDataPlane(ctx context.Context, action string, p map[string]string) CommandResult {
	if runtime.GOOS != "linux" {
		return CommandResult{Status: "failed", ErrText: "nftables load balancing supported on linux only"}
	}
	if os.Geteuid() != 0 {
		return CommandResult{Status: "failed", ErrText: "root privileges required for nftables load balancing"}
	}
	nft, err := exec.LookPath("nft")
	if err != nil {
		return CommandResult{Status: "failed", ErrText: "nft binary not found"}
	}
	rCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if action == "lb_disable" {
		_, _ = exec.CommandContext(rCtx, nft, "delete", "table", "inet", "rahban_lb").CombinedOutput()
		return CommandResult{OK: true, Status: "succeeded", Output: "removed nftables table inet rahban_lb"}
	}
	// lb_apply expects targets="ip1:weight1,ip2:weight2" and port="443"
	portNum, err := strconv.Atoi(strings.TrimSpace(p["port"]))
	if err != nil || portNum < 1 || portNum > 65535 {
		return CommandResult{Status: "failed", ErrText: "invalid lb port"}
	}
	rawTargets := strings.Split(strings.TrimSpace(p["targets"]), ",")
	var rules []string
	cursor := 0
	for _, item := range rawTargets {
		parts := strings.Split(strings.TrimSpace(item), ":")
		if len(parts) != 2 || net.ParseIP(parts[0]) == nil {
			continue
		}
		pct, err := strconv.Atoi(parts[1])
		if err != nil || pct <= 0 {
			continue
		}
		end := cursor + pct - 1
		if end > 99 {
			end = 99
		}
		rules = append(rules, fmt.Sprintf("%d-%d : dnat ip to %s:%d", cursor, end, parts[0], portNum))
		cursor = end + 1
		if cursor >= 100 {
			break
		}
	}
	if len(rules) == 0 {
		return CommandResult{Status: "failed", ErrText: "no valid lb targets provided"}
	}
	// Use symhash on ip saddr . ip daddr for stable flow affinity (never per-packet random).
	ruleset := fmt.Sprintf(`table inet rahban_lb {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    tcp dport %d symhash mod 100 vmap { %s }
  }
}
`, portNum, strings.Join(rules, ", "))
	_, _ = exec.CommandContext(rCtx, nft, "delete", "table", "inet", "rahban_lb").CombinedOutput()
	cmd := exec.CommandContext(rCtx, nft, "-f", "-")
	cmd.Stdin = strings.NewReader(ruleset)
	if out, err := cmd.CombinedOutput(); err != nil {
		return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
	}
	return CommandResult{OK: true, Status: "succeeded", Output: fmt.Sprintf("applied nftables flow-affinity LB on tcp/%d with %d backends", portNum, len(rules))}
}

func extractHostIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Handle "89.47.198.52 (10.238.48.1)" or "89.47.198.52:3080"
	if idx := strings.IndexByte(s, ' '); idx > 0 {
		s = s[:idx]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return s
}
