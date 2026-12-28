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
	isIPX := backhaul.IsIPXTransport(tr)
	if !isIPX && tok != "" && !safeTokenRe.MatchString(tok) {
		return CommandResult{Status: "failed", ErrText: "invalid token format (expected hex)"}
	}
	if isIPX && len(tok) > 256 {
		return CommandResult{Status: "failed", ErrText: "invalid IPX psk length"}
	}
	localIP := extractHostIP(p["local_ip"])
	if localIP == "" {
		localIP = extractHostIP(p["local_endpoint"])
	}

	plan, finalTok, err := backhaul.BuildPlan(backhaul.PlanRequest{
		ID:         id,
		Transport:  tr,
		ServerIP:   serverIP,
		LocalIP:    localIP,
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
	rawID := strings.TrimSpace(p["tunnel_id"])
	if rawID == "" {
		rawID = strings.TrimSpace(p["id"])
	}
	if rawID == "" {
		rawID = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(p["interface_name"]), ".service"), "rahban-bh-")
	}
	if rawID == "" {
		return CommandResult{Status: "failed", ErrText: "missing tunnel_id for " + action}
	}
	id, err := backhaul.NormalizeID(rawID)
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
		var errs []string
		if out, err := exec.CommandContext(rCtx, "systemctl", "disable", "--now", svc).CombinedOutput(); err != nil &&
			!strings.Contains(string(out), "not loaded") && !strings.Contains(string(out), "does not exist") {
			errs = append(errs, "disable: "+strings.TrimSpace(string(out)))
		}
		for _, fp := range []string{
			filepath.Join("/etc/systemd/system", svc),
			filepath.Join(backhaul.ConfigDir, id+".toml"),
			filepath.Join(backhaul.SecretsDir, id+".token"),
		} {
			if err := os.Remove(fp); err != nil && !os.IsNotExist(err) {
				errs = append(errs, fp+": "+err.Error())
			}
		}
		if out, err := exec.CommandContext(rCtx, "systemctl", "daemon-reload").CombinedOutput(); err != nil {
			errs = append(errs, "daemon-reload: "+strings.TrimSpace(string(out)))
		}
		if len(errs) > 0 {
			return CommandResult{Status: "failed", ErrText: strings.Join(errs, "; ")}
		}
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
		if tunCIDR != "" {
			if _, _, err := net.ParseCIDR(tunCIDR); err != nil {
				return CommandResult{Status: "failed", ErrText: "invalid tunnel_cidr: " + tunCIDR}
			}
		}
		// Safely replace only this specific interface if updating
		_, _ = exec.CommandContext(rCtx, "ip", "tunnel", "del", iface).CombinedOutput()
		addArgs := []string{"tunnel", "add", iface, "mode", tType, "local", localIP, "remote", remoteIP, "ttl", "255"}
		if tType == "gre" {
			if gk := strings.TrimSpace(p["gre_key"]); gk != "" {
				n, err := strconv.ParseUint(gk, 10, 32)
				if err != nil || n == 0 {
					return CommandResult{Status: "failed", ErrText: "invalid gre_key: " + gk}
				}
				addArgs = append(addArgs, "key", strconv.FormatUint(n, 10))
			}
		}
		if out, err := exec.CommandContext(rCtx, "ip", addArgs...).CombinedOutput(); err != nil {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
		if tunCIDR != "" {
			if out, err := exec.CommandContext(rCtx, "ip", "addr", "add", tunCIDR, "dev", iface).CombinedOutput(); err != nil {
				return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
			}
		}
		if out, err := exec.CommandContext(rCtx, "ip", "link", "set", "dev", iface, "mtu", mtu, "up").CombinedOutput(); err != nil {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
		fwdMsg := ""
		if p["enable_fwd"] == "true" && strings.TrimSpace(p["ports"]) != "" && strings.TrimSpace(p["peer_inner_ip"]) != "" {
			if msg, ferr := applyL3PortForwarding(rCtx, iface, p["peer_inner_ip"], p["ports"]); ferr != nil {
				return CommandResult{Status: "failed", ErrText: fmt.Sprintf("%s interface %s up, but port forwarding failed: %s", tType, iface, ferr.Error())}
			} else if msg != "" {
				fwdMsg = " | " + msg
			}
		} else {
			removeL3PortForwarding(rCtx, iface)
		}
		return CommandResult{OK: true, Status: "succeeded", Output: fmt.Sprintf("%s interface %s up (%s -> %s)%s", tType, iface, localIP, remoteIP, fwdMsg)}

	case "vxlan":
		if net.ParseIP(localIP) == nil || net.ParseIP(remoteIP) == nil {
			return CommandResult{Status: "failed", ErrText: "vxlan requires valid local_ip and remote_ip"}
		}
		if tunCIDR != "" {
			if _, _, err := net.ParseCIDR(tunCIDR); err != nil {
				return CommandResult{Status: "failed", ErrText: "invalid tunnel_cidr: " + tunCIDR}
			}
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
			if out, err := exec.CommandContext(rCtx, "ip", "addr", "add", tunCIDR, "dev", iface).CombinedOutput(); err != nil {
				return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
			}
		}
		if out, err := exec.CommandContext(rCtx, "ip", "link", "set", "dev", iface, "mtu", mtu, "up").CombinedOutput(); err != nil {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
		fwdMsg := ""
		if p["enable_fwd"] == "true" && strings.TrimSpace(p["ports"]) != "" && strings.TrimSpace(p["peer_inner_ip"]) != "" {
			if msg, ferr := applyL3PortForwarding(rCtx, iface, p["peer_inner_ip"], p["ports"]); ferr != nil {
				return CommandResult{Status: "failed", ErrText: fmt.Sprintf("vxlan interface %s up, but port forwarding failed: %s", iface, ferr.Error())}
			} else if msg != "" {
				fwdMsg = " | " + msg
			}
		} else {
			removeL3PortForwarding(rCtx, iface)
		}
		return CommandResult{OK: true, Status: "succeeded", Output: fmt.Sprintf("vxlan interface %s up (vni=%s, port=%s)%s", iface, vni, dstPort, fwdMsg)}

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
	if os.Geteuid() != 0 {
		return CommandResult{Status: "failed", ErrText: "root privileges required to delete OS tunnel interfaces"}
	}
	tType := strings.ToLower(strings.TrimSpace(p["tunnel_type"]))
	iface := strings.TrimSpace(p["interface_name"])
	if strings.HasSuffix(iface, ".service") {
		if !safeSvcRe.MatchString(iface) {
			return CommandResult{Status: "failed", ErrText: "invalid service name: " + iface}
		}
		rCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		out, err := exec.CommandContext(rCtx, "systemctl", "disable", "--now", "--", iface).CombinedOutput()
		if err != nil && !strings.Contains(string(out), "not loaded") && !strings.Contains(string(out), "does not exist") {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
		return CommandResult{OK: true, Status: "succeeded", Output: "disabled service " + iface}
	}
	if backhaul.MapTunnelType(tType) != "" {
		return execBackhaulAction(ctx, "backhaul_delete", p)
	}
	if !safeIfaceRe.MatchString(iface) {
		return CommandResult{Status: "failed", ErrText: "invalid interface_name: " + iface}
	}
	rCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	switch tType {
	case "gre", "ipip":
		removeL3PortForwarding(rCtx, iface)
		out, err := exec.CommandContext(rCtx, "ip", "tunnel", "del", iface).CombinedOutput()
		if err != nil && !strings.Contains(string(out), "No such device") && !strings.Contains(string(out), "Cannot find device") {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
	case "vxlan":
		removeL3PortForwarding(rCtx, iface)
		out, err := exec.CommandContext(rCtx, "ip", "link", "del", iface).CombinedOutput()
		if err != nil && !strings.Contains(string(out), "Cannot find device") && !strings.Contains(string(out), "No such device") {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
	case "wireguard", "wireguard_gaming":
		out, err := exec.CommandContext(rCtx, "wg-quick", "down", iface).CombinedOutput()
		if err != nil && !strings.Contains(string(out), "is not a WireGuard interface") {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
	case "openvpn":
		svc := "openvpn@" + iface
		if !safeSvcRe.MatchString(svc) {
			return CommandResult{Status: "failed", ErrText: "invalid openvpn service name"}
		}
		out, err := exec.CommandContext(rCtx, "systemctl", "disable", "--now", "--", svc).CombinedOutput()
		if err != nil && !strings.Contains(string(out), "not loaded") && !strings.Contains(string(out), "does not exist") {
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
	// Handle "89.47.198.52 (10.238.48.1)" or "89.47.198.52:3080" or "10.237.43.1/30"
	if idx := strings.IndexByte(s, ' '); idx > 0 {
		s = s[:idx]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	if idx := strings.IndexByte(s, '/'); idx > 0 {
		s = s[:idx]
	}
	return s
}

// applyL3PortForwarding creates an isolated nftables table (ip rahban_fwd_<iface>)
// to DNAT/MASQUERADE specified TCP/UDP ports to the peer's inner tunnel IP without
// modifying any existing iptables/nftables/haproxy rules.
func applyL3PortForwarding(ctx context.Context, iface, peerInnerRaw, portsRaw string) (string, error) {
	if !safeIfaceRe.MatchString(iface) {
		return "", fmt.Errorf("invalid interface name for forwarding: %s", iface)
	}
	peerIP := extractHostIP(peerInnerRaw)
	parsed := net.ParseIP(peerIP)
	if parsed == nil || parsed.To4() == nil {
		return "", fmt.Errorf("invalid IPv4 peer_inner_ip: %s", peerInnerRaw)
	}
	peerIP = parsed.To4().String()
	var portList []string
	seen := make(map[int]bool)
	for _, tok := range strings.FieldsFunc(portsRaw, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "=") {
			tok = strings.TrimSpace(strings.SplitN(tok, "=", 2)[0])
		}
		n, err := strconv.Atoi(tok)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("invalid forward port: %s", tok)
		}
		if !seen[n] {
			seen[n] = true
			portList = append(portList, strconv.Itoa(n))
		}
	}
	if len(portList) == 0 {
		return "", nil
	}
	nftBin, err := exec.LookPath("nft")
	if err != nil {
		return "", fmt.Errorf("nft binary not found (install nftables for automatic L3 port forwarding)")
	}
	_, _ = exec.CommandContext(ctx, "sysctl", "-w", "net.ipv4.ip_forward=1").CombinedOutput()
	tableName := "rahban_fwd_" + strings.ReplaceAll(strings.ReplaceAll(iface, "-", "_"), ".", "_")
	portSet := strings.Join(portList, ", ")
	script := fmt.Sprintf(`add table ip %s
delete table ip %s
add table ip %s
add chain ip %s prerouting { type nat hook prerouting priority dstnat; policy accept; }
add chain ip %s postrouting { type nat hook postrouting priority srcnat; policy accept; }
add rule ip %s prerouting fib daddr type local tcp dport { %s } dnat to %s
add rule ip %s prerouting fib daddr type local udp dport { %s } dnat to %s
add rule ip %s postrouting ip daddr %s oifname "%s" masquerade
`, tableName, tableName, tableName, tableName, tableName, tableName, portSet, peerIP, tableName, portSet, peerIP, tableName, peerIP, iface)
	cmd := exec.CommandContext(ctx, nftBin, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("nft apply failed: %s (%v)", strings.TrimSpace(string(out)), err)
	}
	return fmt.Sprintf("forwarded ports [%s] -> %s via %s", strings.Join(portList, ","), peerIP, tableName), nil
}

// execSplitDataPlane configures an isolated nftables table (inet rahban_split) to perform real
// flow-affinity or subnet-based traffic splitting across healthy tunnel paths without modifying
// any pre-existing iptables/nftables/haproxy rules.
func execSplitDataPlane(ctx context.Context, action string, p map[string]string) CommandResult {
	if runtime.GOOS != "linux" {
		return CommandResult{Status: "failed", ErrText: "nftables traffic split supported on linux only"}
	}
	if os.Geteuid() != 0 {
		return CommandResult{Status: "failed", ErrText: "root privileges required for nftables traffic split"}
	}
	nft, err := exec.LookPath("nft")
	if err != nil {
		return CommandResult{Status: "failed", ErrText: "nft binary not found"}
	}
	rCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if action == "split_disable" {
		_, _ = exec.CommandContext(rCtx, nft, "delete", "table", "inet", "rahban_split").CombinedOutput()
		return CommandResult{OK: true, Status: "succeeded", Output: "removed nftables table inet rahban_split"}
	}

	mode := strings.ToLower(strings.TrimSpace(p["mode"]))
	if mode == "" {
		mode = "flow_hash"
	}
	var portList []string
	seenPort := make(map[int]bool)
	portsRaw := strings.TrimSpace(p["ports"])
	if portsRaw == "" {
		portsRaw = "443,8443"
	}
	for _, tok := range strings.FieldsFunc(portsRaw, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		n, err := strconv.Atoi(tok)
		if err != nil || n < 1 || n > 65535 {
			continue
		}
		if !seenPort[n] {
			seenPort[n] = true
			portList = append(portList, strconv.Itoa(n))
		}
	}
	if len(portList) == 0 {
		return CommandResult{Status: "failed", ErrText: "no valid ports for split_apply"}
	}
	portSet := strings.Join(portList, ", ")

	// targets format: "ip1:pct1:match1,ip2:pct2:match2" (match optional; CIDR used in subnet mode)
	rawTargets := strings.Split(strings.TrimSpace(p["targets"]), ",")
	var vmapRules []string
	var subnetRules []string
	cursor := 0
	for _, item := range rawTargets {
		parts := strings.Split(strings.TrimSpace(item), ":")
		if len(parts) < 2 {
			continue
		}
		ip := net.ParseIP(strings.TrimSpace(parts[0]))
		if ip == nil || ip.To4() == nil {
			continue
		}
		pct, err := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err != nil || pct <= 0 {
			continue
		}
		match := ""
		if len(parts) >= 3 {
			match = strings.TrimSpace(parts[2])
		}
		if mode == "subnet" && match != "" && !strings.EqualFold(match, "all") {
			if _, ipNet, err := net.ParseCIDR(match); err == nil && ipNet.IP.To4() != nil {
				subnetRules = append(subnetRules,
					fmt.Sprintf("    fib daddr type local ip saddr %s tcp dport { %s } dnat ip to %s", ipNet.String(), portSet, ip.To4().String()),
					fmt.Sprintf("    fib daddr type local ip saddr %s udp dport { %s } dnat ip to %s", ipNet.String(), portSet, ip.To4().String()),
				)
				continue
			}
		}
		end := cursor + pct - 1
		if end > 99 {
			end = 99
		}
		vmapRules = append(vmapRules, fmt.Sprintf("%d-%d : %s", cursor, end, ip.To4().String()))
		cursor = end + 1
		if cursor >= 100 {
			break
		}
	}
	if len(vmapRules) == 0 && len(subnetRules) == 0 {
		return CommandResult{Status: "failed", ErrText: "no valid split targets provided"}
	}
	var chainBody strings.Builder
	for _, sr := range subnetRules {
		chainBody.WriteString(sr)
		chainBody.WriteByte('\n')
	}
	if len(vmapRules) > 0 {
		// symhash uses source/destination IP so an established flow stays sticky to one tunnel.
		vm := strings.Join(vmapRules, ", ")
		chainBody.WriteString(fmt.Sprintf("    fib daddr type local tcp dport { %s } meta mark set 0x5248 dnat ip to symhash mod 100 map { %s }\n", portSet, vm))
		chainBody.WriteString(fmt.Sprintf("    fib daddr type local udp dport { %s } meta mark set 0x5248 dnat ip to symhash mod 100 map { %s }\n", portSet, vm))
	}
	ruleset := fmt.Sprintf(`add table inet rahban_split
delete table inet rahban_split
table inet rahban_split {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
%s  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    meta mark 0x5248 ct status dnat masquerade
  }
}
`, chainBody.String())
	_, _ = exec.CommandContext(rCtx, "sysctl", "-w", "net.ipv4.ip_forward=1").CombinedOutput()
	cmd := exec.CommandContext(rCtx, nft, "-f", "-")
	cmd.Stdin = strings.NewReader(ruleset)
	if out, err := cmd.CombinedOutput(); err != nil {
		return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
	}
	if out, err := exec.CommandContext(rCtx, nft, "list", "table", "inet", "rahban_split").CombinedOutput(); err != nil {
		return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: "verification failed: " + err.Error()}
	}
	return CommandResult{
		OK:     true,
		Status: "succeeded",
		Output: fmt.Sprintf("applied nftables %s split on ports [%s] (%d flow buckets, %d subnet rules)", mode, portSet, len(vmapRules), len(subnetRules)/2),
	}
}

func removeL3PortForwarding(ctx context.Context, iface string) {
	if !safeIfaceRe.MatchString(iface) {
		return
	}
	nftBin, err := exec.LookPath("nft")
	if err != nil {
		return
	}
	tableName := "rahban_fwd_" + strings.ReplaceAll(strings.ReplaceAll(iface, "-", "_"), ".", "_")
	_, _ = exec.CommandContext(ctx, nftBin, "delete", "table", "ip", tableName).CombinedOutput()
}
