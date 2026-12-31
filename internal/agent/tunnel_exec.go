package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"sentinel/internal/backhaul"
	"sentinel/internal/frp"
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
	// Auto-UDP defaults to ON unless explicitly disabled with "false"/"0".
	acceptUDP := p["accept_udp"] != "false" && p["accept_udp"] != "0"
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

	// Prevent Backhaul crash-loop when another process already occupies the control port.
	if role == "server" && !isIPX && runtime.GOOS == "linux" {
		svcUnit := "rahban-bh-" + id + ".service"
		alreadyActive := exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", svcUnit).Run() == nil
		if !alreadyActive {
			proto := "tcp"
			if tr == "udp" {
				proto = "udp"
			}
			if perr := backhaul.CheckPortFree(proto, portNum); perr != nil {
				return CommandResult{
					Status:  "failed",
					ErrText: fmt.Sprintf("address already in use: %s/%d (%s) — aborted safely before starting %s", proto, portNum, perr.Error(), svcUnit),
				}
			}
		}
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
	// Automatic UDP companion service for non-TCP Backhaul transports when UDP is enabled.
	udpNote := ""
	if acceptUDP && backhaul.NeedsUDPCompanion(tr) && len(ports) > 0 {
		udpPort := 0
		if raw := strings.TrimSpace(p["udp_port"]); raw != "" {
			if n, perr := strconv.Atoi(raw); perr == nil && n >= 1 && n <= 65535 {
				udpPort = n
			}
		}
		if udpPort == 0 {
			if pFree, perr := backhaul.PickFreePort(portNum); perr == nil {
				udpPort = pFree
			}
		}
		if udpPort > 0 {
			udpID := "udp-" + id
			if len(udpID) > 32 {
				udpID = udpID[:32]
			}
			uPlan, uTok, uerr := backhaul.BuildPlan(backhaul.PlanRequest{
				ID:         udpID,
				Transport:  "udp",
				ServerIP:   serverIP,
				LocalIP:    localIP,
				TunnelPort: udpPort,
				Ports:      ports,
				AcceptUDP:  false,
				Token:      finalTok,
			})
			if uerr == nil {
				uRes := backhaul.DeployLocal(ctx, uPlan, uTok, role)
				if uRes.Applied {
					udpNote = fmt.Sprintf(" + UDP companion %s (:%d)", uRes.ServiceName, udpPort)
				} else {
					udpNote = fmt.Sprintf(" (UDP companion skipped: %s)", uRes.Message)
				}
			}
		}
	}
	return CommandResult{
		OK:     true,
		Status: "succeeded",
		Output: fmt.Sprintf("backhaul %s (%s) active as %s%s", res.ServiceName, tr, role, udpNote),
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
	udpID := "udp-" + id
	if len(udpID) > 32 {
		udpID = udpID[:32]
	}
	udpSvc := "rahban-bh-" + udpID + ".service"
	rCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	switch action {
	case "backhaul_stop":
		out, err := exec.CommandContext(rCtx, "systemctl", "disable", "--now", svc).CombinedOutput()
		_, _ = exec.CommandContext(rCtx, "systemctl", "disable", "--now", udpSvc).CombinedOutput()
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
		_, _ = exec.CommandContext(rCtx, "systemctl", "disable", "--now", udpSvc).CombinedOutput()
		for _, fp := range []string{
			filepath.Join("/etc/systemd/system", svc),
			filepath.Join("/etc/systemd/system", udpSvc),
			filepath.Join(backhaul.ConfigDir, id+".toml"),
			filepath.Join(backhaul.ConfigDir, udpID+".toml"),
			filepath.Join(backhaul.SecretsDir, id+".token"),
			filepath.Join(backhaul.SecretsDir, udpID+".token"),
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
		mtu = "1380"
	}
	if n, err := strconv.Atoi(mtu); err != nil || n < 576 || n > 9000 {
		return CommandResult{Status: "failed", ErrText: "invalid mtu: " + mtu}
	}
	tunCIDR := strings.TrimSpace(p["tunnel_cidr"])

	rCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	switch tType {
	case "gre", "ipip", "gre6", "gre_link", "sit":
		if net.ParseIP(localIP) == nil || net.ParseIP(remoteIP) == nil {
			return CommandResult{Status: "failed", ErrText: fmt.Sprintf("%s requires valid local_ip (%q) and remote_ip (%q)", tType, localIP, remoteIP)}
		}
		if tunCIDR != "" {
			if _, _, err := net.ParseCIDR(tunCIDR); err != nil {
				return CommandResult{Status: "failed", ErrText: "invalid tunnel_cidr: " + tunCIDR}
			}
		}
		isV6 := net.ParseIP(remoteIP).To4() == nil || tType == "gre6"
		linkMode := tType
		if tType == "gre_link" {
			if isV6 {
				linkMode = "ip6gre"
			} else {
				linkMode = "gre"
			}
		} else if tType == "gre6" {
			linkMode = "ip6gre"
		}
		// Smart NAT / local IP handling (matches Hashem setup_gre_iface):
		// only bind `local <ip>` if that IP actually exists on a local NIC or is returned by `ip route get`.
		effectiveLocal := resolveLocalBindIP(rCtx, localIP, remoteIP)
		greKeyArg := ""
		if linkMode == "gre" || linkMode == "ip6gre" {
			if gk := strings.TrimSpace(p["gre_key"]); gk != "" {
				n, err := strconv.ParseUint(gk, 10, 32)
				if err != nil || n == 0 {
					return CommandResult{Status: "failed", ErrText: "invalid gre_key: " + gk}
				}
				greKeyArg = " key " + strconv.FormatUint(n, 10)
			}
		}
		peerInner := extractHostIP(p["peer_inner_ip"])
		portsRaw := strings.TrimSpace(p["ports"])
		if p["http3"] == "true" {
			if portsRaw == "" {
				portsRaw = "443"
			} else if !strings.Contains(portsRaw, "443") {
				portsRaw += ",443"
			}
		}
		greMode := strings.ToLower(strings.TrimSpace(p["gre_mode"]))
		if greMode == "" {
			if p["enable_fwd"] == "true" && portsRaw != "" && peerInner != "" {
				greMode = "kernel_fwd"
			} else {
				greMode = "raw_gre"
			}
		}

		// Persist the tunnel as a real systemd oneshot unit so it survives server reboots!
		mssVal := 1340
		if mInt, merr := strconv.Atoi(mtu); merr == nil && mInt > 80 {
			mssVal = mInt - 40
		}
		unitName := "rahban-tun-" + iface + ".service"
		var startCmd strings.Builder
		startCmd.WriteString(fmt.Sprintf("modprobe %s 2>/dev/null || true; ", map[bool]string{true: "ip6_gre", false: "ip_gre"}[isV6]))
		startCmd.WriteString(fmt.Sprintf("ip link del %s 2>/dev/null || ip tunnel del %s 2>/dev/null || true; ", iface, iface))
		localArg := ""
		if effectiveLocal != "" {
			localArg = "local " + effectiveLocal + " "
		}
		if isV6 {
			startCmd.WriteString(fmt.Sprintf("(ip -6 link add %s type %s %sremote %s hoplimit 255%s || ip -6 link add %s type %s remote %s hoplimit 255%s); ",
				iface, linkMode, localArg, remoteIP, greKeyArg, iface, linkMode, remoteIP, greKeyArg))
		} else {
			startCmd.WriteString(fmt.Sprintf("(ip link add %s type %s %sremote %s ttl 255%s || ip tunnel add %s mode %s %sremote %s ttl 255%s || ip tunnel add %s mode %s remote %s ttl 255%s); ",
				iface, linkMode, localArg, remoteIP, greKeyArg, iface, linkMode, localArg, remoteIP, greKeyArg, iface, linkMode, remoteIP, greKeyArg))
		}
		startCmd.WriteString(fmt.Sprintf("ip link set dev %s mtu %s up", iface, mtu))
		if tunCIDR != "" {
			startCmd.WriteString(fmt.Sprintf(" && (ip addr replace %s dev %s || ip addr add %s dev %s)", tunCIDR, iface, tunCIDR, iface))
		}
		if peerInner != "" {
			if net.ParseIP(peerInner).To4() == nil {
				startCmd.WriteString(fmt.Sprintf(" && (ip -6 route replace %s/128 dev %s || true)", peerInner, iface))
			} else {
				startCmd.WriteString(fmt.Sprintf(" && (ip route replace %s/32 dev %s || true)", peerInner, iface))
			}
		}
		unitContent := fmt.Sprintf(`[Unit]
Description=Rahban Persistent L3 Tunnel (%s / %s / %s)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c '%s'
ExecStop=/bin/sh -c 'ip link del %s 2>/dev/null || ip tunnel del %s 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
`, iface, linkMode, greMode, startCmd.String(), iface, iface)

		if err := os.WriteFile(filepath.Join("/etc/systemd/system", unitName), []byte(unitContent), 0o644); err != nil {
			return CommandResult{Status: "failed", ErrText: "failed to write systemd unit " + unitName + ": " + err.Error()}
		}
		if out, err := exec.CommandContext(rCtx, "systemctl", "daemon-reload").CombinedOutput(); err != nil {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
		_, _ = exec.CommandContext(rCtx, "systemctl", "enable", unitName).CombinedOutput()
		if out, err := exec.CommandContext(rCtx, "systemctl", "restart", unitName).CombinedOutput(); err != nil {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
		// Apply TCP MSS clamping via isolated nftables table so TLS/HTTPS never hangs on reduced MTU.
		applyMSSClamp(rCtx, iface, mssVal)

		fwdMsg := ""
		if greMode == "kernel_fwd" && portsRaw != "" && peerInner != "" {
			if msg, ferr := applyL3PortForwarding(rCtx, iface, peerInner, portsRaw); ferr != nil {
				return CommandResult{Status: "failed", ErrText: fmt.Sprintf("%s interface %s up, but port forwarding failed: %s", linkMode, iface, ferr.Error())}
			} else if msg != "" {
				fwdMsg = " | " + msg
			}
		} else {
			removeL3PortForwarding(rCtx, iface)
		}
		natNote := ""
		if effectiveLocal != localIP {
			natNote = " [NAT bind=" + effectiveLocal + "]"
		}
		return CommandResult{
			OK:     true,
			Status: "succeeded",
			Output: fmt.Sprintf("%s (%s) persistent via %s (%s -> %s, mtu=%s, mss=%d)%s%s", linkMode, greMode, unitName, effectiveLocal, remoteIP, mtu, mssVal, natNote, fwdMsg),
		}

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
			removeL3PortForwarding(rCtx, iface)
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

	case "frp":
		if err := ensureBinaryInstalled(ctx, "frp"); err != nil {
			return CommandResult{Status: "failed", ErrText: "frp auto-install failed: " + err.Error()}
		}
		idRaw := p["tunnel_id"]
		if idRaw == "" {
			idRaw = iface
		}
		portNum, err := strconv.Atoi(strings.TrimSpace(p["tunnel_port"]))
		if err != nil || portNum < 1 || portNum > 65535 {
			portNum = 7000
		}
		var ports []string
		if raw := strings.TrimSpace(p["ports"]); raw != "" {
			ports = strings.Split(raw, ",")
		}
		plan, err := frp.BuildPlan(frp.PlanRequest{
			ID:         idRaw,
			ServerIP:   extractHostIP(p["remote_endpoint"]),
			TunnelPort: portNum,
			Ports:      ports,
			EnableUDP:  p["accept_udp"] != "false",
			Token:      strings.TrimSpace(p["token"]),
		})
		if err != nil {
			return CommandResult{Status: "failed", ErrText: err.Error()}
		}
		role := strings.ToLower(strings.TrimSpace(p["role"]))
		if role != "client" {
			role = "server"
		}
		res := frp.DeployLocal(rCtx, plan, role)
		if !res.Applied {
			return CommandResult{Status: "failed", ErrText: res.Message}
		}
		return CommandResult{OK: true, Status: "succeeded", Output: res.Message}

	case "ssh":
		idRaw := strings.TrimSpace(p["tunnel_id"])
		if idRaw == "" {
			idRaw = iface
		}
		if !safeIDRe.MatchString(idRaw) {
			return CommandResult{Status: "failed", ErrText: "invalid ssh tunnel id"}
		}
		keyPath := strings.TrimSpace(p["key_path"])
		if keyPath == "" {
			keyPath = "/var/lib/sentinel-agent/ssh/rahban_link_ed25519"
		}
		if _, err := os.Stat(keyPath); err != nil {
			return CommandResult{Status: "failed", ErrText: "SSH link key not found at " + keyPath + " (stage key first)"}
		}
		sshBin, err := exec.LookPath("ssh")
		if err != nil {
			return CommandResult{Status: "failed", ErrText: "ssh binary not found"}
		}
		if remoteIP == "" {
			return CommandResult{Status: "failed", ErrText: "ssh tunnel requires remote_endpoint IP"}
		}
		user := strings.TrimSpace(p["ssh_user"])
		if user == "" {
			user = "root"
		}
		portStr := strings.TrimSpace(p["ssh_port"])
		if portStr == "" {
			portStr = "22"
		}
		fwdArgs := ""
		for _, tok := range strings.FieldsFunc(p["ports"], func(r rune) bool { return r == ',' || r == ' ' }) {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			lp, rp := tok, tok
			if strings.Contains(tok, "=") {
				parts := strings.SplitN(tok, "=", 2)
				lp, rp = strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
			}
			n1, e1 := strconv.Atoi(lp)
			n2, e2 := strconv.Atoi(rp)
			if e1 == nil && e2 == nil && n1 > 0 && n1 <= 65535 && n2 > 0 && n2 <= 65535 {
				fwdArgs += fmt.Sprintf(" -L 0.0.0.0:%d:127.0.0.1:%d", n1, n2)
			}
		}
		if fwdArgs == "" {
			return CommandResult{Status: "failed", ErrText: "ssh tunnel requires at least one valid port in ports"}
		}
		unitName := "rahban-ssh-" + idRaw + ".service"
		unit := fmt.Sprintf(`[Unit]
Description=Rahban Managed SSH Forward (%s)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s -N -T -i %s -p %s -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3%s %s@%s
Restart=always
RestartSec=4

[Install]
WantedBy=multi-user.target
`, idRaw, sshBin, keyPath, portStr, fwdArgs, user, remoteIP)
		if err := os.WriteFile(filepath.Join("/etc/systemd/system", unitName), []byte(unit), 0o644); err != nil {
			return CommandResult{Status: "failed", ErrText: err.Error()}
		}
		_, _ = exec.CommandContext(rCtx, "systemctl", "daemon-reload").CombinedOutput()
		_, _ = exec.CommandContext(rCtx, "systemctl", "enable", "--", unitName).CombinedOutput()
		if out, err := exec.CommandContext(rCtx, "systemctl", "restart", "--", unitName).CombinedOutput(); err != nil {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
		return CommandResult{OK: true, Status: "succeeded", Output: "ssh forward active via " + unitName}

	case "rahban_stealth_l3":
		bin := "/usr/local/bin/rahban-stealth-l3"
		idRaw := strings.TrimSpace(p["tunnel_id"])
		if idRaw == "" {
			idRaw = iface
		}
		if !safeIDRe.MatchString(idRaw) {
			return CommandResult{Status: "failed", ErrText: "invalid rahban_stealth_l3 tunnel id"}
		}
		if _, err := os.Stat(bin); err != nil {
			if activeStealthFetcher != nil {
				if ferr := activeStealthFetcher(ctx, "rahban-stealth-l3", bin); ferr != nil {
					return CommandResult{Status: "failed", ErrText: "binary_missing: auto-download rahban-stealth-l3 failed: " + ferr.Error()}
				}
			}
			if _, err2 := os.Stat(bin); err2 != nil {
				return CommandResult{Status: "failed", ErrText: "binary_missing: rahban-stealth-l3 not installed at " + bin}
			}
		}
		side := strings.ToLower(strings.TrimSpace(p["side"]))
		if side != "eu" {
			side = "iran"
		}
		dirMode := strings.ToLower(strings.TrimSpace(p["dir"]))
		if dirMode != "direct" && dirMode != "auto" {
			dirMode = "reverse"
		}
		l3Mode := strings.ToLower(strings.TrimSpace(p["l3_mode"]))
		if l3Mode != "gre" && l3Mode != "icmp" && l3Mode != "both" {
			l3Mode = "auto" // GRE primary + ICMP instant zero-drop backup
		}
		if tunCIDR == "" {
			if side == "eu" {
				tunCIDR = "10.240.99.2/30"
			} else {
				tunCIDR = "10.240.99.1/30"
			}
		}
		psk := strings.TrimSpace(p["token"])
		if psk == "" {
			return CommandResult{Status: "failed", ErrText: "security: missing random PSK token for rahban_stealth_l3"}
		}
		tunIface := iface
		if !safeIfaceRe.MatchString(tunIface) {
			tunIface = "rhsl3_" + idRaw
			if len(tunIface) > 15 {
				tunIface = tunIface[:15]
			}
		}
		pskDir := "/etc/rahban/stealth"
		if err := os.MkdirAll(pskDir, 0o700); err != nil {
			return CommandResult{Status: "failed", ErrText: err.Error()}
		}
		_ = os.Chmod(pskDir, 0o700)
		pskPath := filepath.Join(pskDir, "l3-"+idRaw+".psk")
		if err := os.WriteFile(pskPath, []byte(psk+"\n"), 0o600); err != nil {
			return CommandResult{Status: "failed", ErrText: err.Error()}
		}
		_ = os.Chmod(pskPath, 0o600)
		args := fmt.Sprintf("-side %s -dir %s -mode %s -tun %s -cidr %s -mtu 1360 -peer4 %s -psk-file %s",
			side, dirMode, l3Mode, tunIface, tunCIDR, remoteIP, pskPath)
		unitName := fmt.Sprintf("rahban-stealth-l3-%s.service", idRaw)
		unit := fmt.Sprintf(`[Unit]
Description=Rahban-Stealth-L3 GRE+ICMP Encrypted TUN (%s)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s %s
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
`, idRaw, bin, args)
		if err := os.WriteFile(filepath.Join("/etc/systemd/system", unitName), []byte(unit), 0o644); err != nil {
			return CommandResult{Status: "failed", ErrText: err.Error()}
		}
		_, _ = exec.CommandContext(rCtx, "systemctl", "daemon-reload").CombinedOutput()
		_, _ = exec.CommandContext(rCtx, "systemctl", "enable", "--", unitName).CombinedOutput()
		if out, err := exec.CommandContext(rCtx, "systemctl", "restart", "--", unitName).CombinedOutput(); err != nil {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
		// Apply/refresh L3 TCP+UDP port forwarding (cleanup old rules first so removed ports disappear cleanly).
		fwdMsg := ""
		removeL3PortForwarding(rCtx, tunIface)
		if p["enable_fwd"] == "true" && strings.TrimSpace(p["ports"]) != "" && strings.TrimSpace(p["peer_inner_ip"]) != "" {
			if msg, ferr := applyL3PortForwarding(rCtx, tunIface, p["peer_inner_ip"], p["ports"]); ferr != nil {
				fwdMsg = " | fwd_warn=" + ferr.Error()
			} else if msg != "" {
				fwdMsg = " | " + msg
			}
		}
		return CommandResult{OK: true, Status: "succeeded", Output: fmt.Sprintf("rahban-stealth-l3 active via %s (tun=%s cidr=%s mode=%s)%s", unitName, tunIface, tunCIDR, l3Mode, fwdMsg)}

	case "rahban_stealth":
		bin := "/usr/local/bin/rahban-stealth"
		idRaw := strings.TrimSpace(p["tunnel_id"])
		if idRaw == "" {
			idRaw = iface
		}
		if !safeIDRe.MatchString(idRaw) {
			return CommandResult{Status: "failed", ErrText: "invalid rahban_stealth tunnel id"}
		}
		if _, err := os.Stat(bin); err != nil {
			if activeStealthFetcher != nil {
				if ferr := activeStealthFetcher(ctx, "rahban-stealth", bin); ferr != nil {
					return CommandResult{Status: "failed", ErrText: "binary_missing: auto-download rahban-stealth failed: " + ferr.Error()}
				}
			}
			if _, err2 := os.Stat(bin); err2 != nil {
				return CommandResult{Status: "failed", ErrText: "binary_missing: rahban-stealth not installed at " + bin}
			}
		}
		side := strings.ToLower(strings.TrimSpace(p["side"]))
		if side != "eu" {
			side = "iran"
		}
		dirMode := strings.ToLower(strings.TrimSpace(p["dir"]))
		if dirMode != "direct" && dirMode != "reverse" {
			dirMode = "auto"
		}
		ipMode := strings.ToLower(strings.TrimSpace(p["ip_version"]))
		if ipMode != "v4" && ipMode != "v6" {
			ipMode = "dual"
		}
		poolNum, perr := strconv.Atoi(strings.TrimSpace(p["pool"]))
		if perr != nil || poolNum < 1 || poolNum > 64 {
			poolNum = 8
		}
		portNum, perr := strconv.Atoi(strings.TrimSpace(p["tunnel_port"]))
		if perr != nil || portNum < 1 || portNum > 65535 {
			portNum = 24443
		}
		psk := strings.TrimSpace(p["token"])
		if psk == "" {
			return CommandResult{Status: "failed", ErrText: "security: missing random PSK token for rahban_stealth"}
		}
		target := ""
		if ip := net.ParseIP(remoteIP); ip != nil {
			target = net.JoinHostPort(ip.String(), strconv.Itoa(portNum))
		}
		pskDir := "/etc/rahban/stealth"
		if err := os.MkdirAll(pskDir, 0o700); err != nil {
			return CommandResult{Status: "failed", ErrText: err.Error()}
		}
		_ = os.Chmod(pskDir, 0o700)
		pskPath := filepath.Join(pskDir, "l4-"+idRaw+".psk")
		if err := os.WriteFile(pskPath, []byte(psk+"\n"), 0o600); err != nil {
			return CommandResult{Status: "failed", ErrText: err.Error()}
		}
		_ = os.Chmod(pskPath, 0o600)
		args := fmt.Sprintf("-mode dual -side %s -dir %s -listen :%d -psk-file %s -ip %s -pool %d",
			side, dirMode, portNum, pskPath, ipMode, poolNum)
		if target != "" {
			args += " -targets " + target
		}
		// Build multi-port -fwd spec from explicit p["fwd"] or from p["ports"] (auto-skipping tunnel_port to prevent conflicts).
		fwdSpec := strings.TrimSpace(p["fwd"])
		if fwdSpec == "" && side == "iran" && strings.TrimSpace(p["ports"]) != "" {
			var rules []string
			seenPort := make(map[int]bool)
			for _, tok := range strings.FieldsFunc(p["ports"], func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
				tok = strings.TrimSpace(tok)
				if tok == "" {
					continue
				}
				if strings.Contains(tok, "=") {
					kv := strings.SplitN(tok, "=", 2)
					lp, lerr := strconv.Atoi(strings.TrimSpace(kv[0]))
					rp, rerr := strconv.Atoi(strings.TrimSpace(kv[1]))
					if lerr == nil && rerr == nil && lp >= 1 && lp <= 65535 && rp >= 1 && rp <= 65535 && lp != portNum && !seenPort[lp] {
						seenPort[lp] = true
						rules = append(rules, fmt.Sprintf("%d=127.0.0.1:%d", lp, rp))
					}
					continue
				}
				if pn, perr := strconv.Atoi(tok); perr == nil && pn >= 1 && pn <= 65535 && pn != portNum && !seenPort[pn] {
					seenPort[pn] = true
					rules = append(rules, fmt.Sprintf("%d=127.0.0.1:%d", pn, pn))
				}
			}
			fwdSpec = strings.Join(rules, ",")
		}
		if fwdSpec != "" {
			args += " -fwd " + fwdSpec
		}
		unitName := fmt.Sprintf("rahban-stealth-%s.service", idRaw)
		unit := fmt.Sprintf(`[Unit]
Description=Rahban-Stealth Dual-Mode Tunnel (%s)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s %s
Restart=always
RestartSec=3
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
`, idRaw, bin, args)
		if err := os.WriteFile(filepath.Join("/etc/systemd/system", unitName), []byte(unit), 0o644); err != nil {
			return CommandResult{Status: "failed", ErrText: err.Error()}
		}
		_, _ = exec.CommandContext(rCtx, "systemctl", "daemon-reload").CombinedOutput()
		_, _ = exec.CommandContext(rCtx, "systemctl", "enable", "--", unitName).CombinedOutput()
		if out, err := exec.CommandContext(rCtx, "systemctl", "restart", "--", unitName).CombinedOutput(); err != nil {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
		return CommandResult{OK: true, Status: "succeeded", Output: fmt.Sprintf("rahban-stealth active via %s (dir=%s, ip=%s, pool=%d, fwd=%s)", unitName, dirMode, ipMode, poolNum, fwdSpec)}

	case "sarab", "paqet":
		bin := "/usr/local/bin/" + tType
		idRaw := strings.TrimSpace(p["tunnel_id"])
		if idRaw == "" {
			idRaw = iface
		}
		if !safeIDRe.MatchString(idRaw) {
			return CommandResult{Status: "failed", ErrText: "invalid " + tType + " tunnel id"}
		}
		cfgPath := filepath.Join("/etc/rahban", tType, idRaw+".yaml")
		if tType == "paqet" {
			if err := ensureBinaryInstalled(ctx, "paqet"); err != nil {
				return CommandResult{Status: "failed", ErrText: "paqet auto-install failed: " + err.Error()}
			}
			role := strings.ToLower(strings.TrimSpace(p["role"]))
			if role != "client" {
				role = "server"
			}
			portNum, perr := strconv.Atoi(strings.TrimSpace(p["tunnel_port"]))
			if perr != nil || portNum < 1 || portNum > 65535 {
				portNum = 9999
			}
			key := strings.TrimSpace(p["token"])
			if key == "" {
				key = "rahban-paqet-" + idRaw
			}
			if err := writePaqetConfig(rCtx, cfgPath, role, remoteIP, portNum, key, p["ports"]); err != nil {
				return CommandResult{Status: "failed", ErrText: "failed to generate paqet config: " + err.Error()}
			}
		} else {
			if _, err := os.Stat(bin); err != nil {
				return CommandResult{Status: "failed", ErrText: fmt.Sprintf("binary_missing: %s not installed at %s (proprietary external engine)", tType, bin)}
			}
			if _, err := os.Stat(cfgPath); err != nil {
				return CommandResult{Status: "failed", ErrText: fmt.Sprintf("%s config not staged at %s", tType, cfgPath)}
			}
		}
		execArgs := fmt.Sprintf("%s -c %s", bin, cfgPath)
		if tType == "paqet" {
			execArgs = fmt.Sprintf("%s run -c %s", bin, cfgPath)
		}
		unitName := fmt.Sprintf("rahban-%s-%s.service", tType, idRaw)
		unit := fmt.Sprintf(`[Unit]
Description=Rahban Managed %s (%s)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s
Restart=always
RestartSec=3
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
`, strings.ToUpper(tType), idRaw, execArgs)
		if err := os.WriteFile(filepath.Join("/etc/systemd/system", unitName), []byte(unit), 0o644); err != nil {
			return CommandResult{Status: "failed", ErrText: err.Error()}
		}
		_, _ = exec.CommandContext(rCtx, "systemctl", "daemon-reload").CombinedOutput()
		_, _ = exec.CommandContext(rCtx, "systemctl", "enable", "--", unitName).CombinedOutput()
		if out, err := exec.CommandContext(rCtx, "systemctl", "restart", "--", unitName).CombinedOutput(); err != nil {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
		return CommandResult{OK: true, Status: "succeeded", Output: tType + " service active via " + unitName}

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
	case "gre", "ipip", "gre6", "gre_link", "sit":
		removeL3PortForwarding(rCtx, iface)
		removeMSSClamp(rCtx, iface)
		unitName := "rahban-tun-" + iface + ".service"
		_, _ = exec.CommandContext(rCtx, "systemctl", "disable", "--now", unitName).CombinedOutput()
		_ = os.Remove(filepath.Join("/etc/systemd/system", unitName))
		_, _ = exec.CommandContext(rCtx, "systemctl", "daemon-reload").CombinedOutput()
		out, err := exec.CommandContext(rCtx, "ip", "link", "del", iface).CombinedOutput()
		if err != nil && !strings.Contains(string(out), "No such device") && !strings.Contains(string(out), "Cannot find device") {
			out2, err2 := exec.CommandContext(rCtx, "ip", "tunnel", "del", iface).CombinedOutput()
			if err2 != nil && !strings.Contains(string(out2), "No such device") && !strings.Contains(string(out2), "Cannot find device") {
				return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out2)), ErrText: err2.Error()}
			}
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
	case "frp", "ssh", "sarab", "paqet", "rahban_stealth", "rahban_stealth_l3":
		// STRICT SAFETY: only remove Rahban-managed units prefixed with rahban-.
		idRaw := strings.TrimSpace(p["tunnel_id"])
		if idRaw == "" {
			idRaw = iface
		}
		if !safeIDRe.MatchString(idRaw) {
			return CommandResult{Status: "failed", ErrText: "invalid " + tType + " id"}
		}
		var units []string
		if tType == "frp" {
			units = []string{"rahban-frps-" + idRaw + ".service", "rahban-frpc-" + idRaw + ".service"}
		} else if tType == "rahban_stealth_l3" {
			removeL3PortForwarding(rCtx, iface)
			_ = os.Remove(filepath.Join("/etc/rahban/stealth", "l3-"+idRaw+".psk"))
			_ = os.Remove(filepath.Join("/etc/rahban/stealth", "rahban-stealth-l3-"+idRaw+".psk"))
			units = []string{"rahban-stealth-l3-" + idRaw + ".service"}
		} else if tType == "rahban_stealth" {
			_ = os.Remove(filepath.Join("/etc/rahban/stealth", "l4-"+idRaw+".psk"))
			_ = os.Remove(filepath.Join("/etc/rahban/stealth", "rahban-stealth-"+idRaw+".psk"))
			units = []string{"rahban-stealth-" + idRaw + ".service"}
		} else {
			units = []string{fmt.Sprintf("rahban-%s-%s.service", tType, idRaw)}
		}
		for _, u := range units {
			_, _ = exec.CommandContext(rCtx, "systemctl", "disable", "--now", "--", u).CombinedOutput()
			_ = os.Remove(filepath.Join("/etc/systemd/system", u))
		}
		_, _ = exec.CommandContext(rCtx, "systemctl", "daemon-reload").CombinedOutput()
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
	// Use symhash on ip saddr . ip daddr for stable flow affinity + masquerade for proper return path.
	ruleset := fmt.Sprintf(`table inet rahban_lb {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    tcp dport %d meta mark set 0x524c symhash mod 100 vmap { %s }
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    meta mark 0x524c ct status dnat masquerade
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

// resolveLocalBindIP checks if localIP is actually bound on a local interface;
// if not (common on NAT VPS hosts in Iran), falls back to the source IP from `ip route get <remoteIP>`,
// and returns "" if neither is available so kernel can choose safely without EADDRNOTAVAIL.
func resolveLocalBindIP(ctx context.Context, localIP, remoteIP string) string {
	if localIP != "" {
		if out, err := exec.CommandContext(ctx, "ip", "-o", "addr", "show").Output(); err == nil {
			if strings.Contains(string(out), " "+localIP+"/") {
				return localIP
			}
		}
	}
	if remoteIP != "" {
		if out, err := exec.CommandContext(ctx, "ip", "route", "get", remoteIP).Output(); err == nil {
			fields := strings.Fields(string(out))
			for i := 0; i < len(fields)-1; i++ {
				if fields[i] == "src" && net.ParseIP(fields[i+1]) != nil {
					return fields[i+1]
				}
			}
		}
	}
	return ""
}

// applyMSSClamp creates an isolated inet nftables table to clamp TCP SYN MSS on a tunnel interface
// so HTTPS/TLS sessions never stall due to GRE/IPIP encapsulation overhead.
func applyMSSClamp(ctx context.Context, iface string, mss int) {
	if !safeIfaceRe.MatchString(iface) || mss < 536 || mss > 1460 {
		return
	}
	nftBin, err := exec.LookPath("nft")
	if err != nil {
		return
	}
	tableName := "rahban_mss_" + strings.ReplaceAll(strings.ReplaceAll(iface, "-", "_"), ".", "_")
	script := fmt.Sprintf(`add table inet %s
delete table inet %s
table inet %s {
  chain forward {
    type filter hook forward priority mangle; policy accept;
    oifname "%s" tcp flags syn tcp option maxseg size set %d
    iifname "%s" tcp flags syn tcp option maxseg size set %d
  }
}
`, tableName, tableName, tableName, iface, mss, iface, mss)
	cmd := exec.CommandContext(ctx, nftBin, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	_, _ = cmd.CombinedOutput()
}

func removeMSSClamp(ctx context.Context, iface string) {
	if !safeIfaceRe.MatchString(iface) {
		return
	}
	nftBin, err := exec.LookPath("nft")
	if err != nil {
		return
	}
	tableName := "rahban_mss_" + strings.ReplaceAll(strings.ReplaceAll(iface, "-", "_"), ".", "_")
	_, _ = exec.CommandContext(ctx, nftBin, "delete", "table", "inet", tableName).CombinedOutput()
}

// execDNSRelay forwards an encrypted mTLS DNS API update exclusively to Cloudflare or ArvanCloud.
// Strict host allowlist prevents SSRF; auth header is consumed in memory and never logged or written to disk.
func execDNSRelay(ctx context.Context, p map[string]string) CommandResult {
	rawURL := strings.TrimSpace(p["endpoint"])
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" {
		return CommandResult{Status: "failed", ErrText: "rejected: dns_relay requires https endpoint"}
	}
	host := strings.ToLower(u.Hostname())
	if host != "api.cloudflare.com" && host != "napi.arvancloud.ir" {
		return CommandResult{Status: "failed", ErrText: "rejected: host not allowed for dns_relay: " + host}
	}
	method := strings.ToUpper(strings.TrimSpace(p["method"]))
	if method != http.MethodPut && method != http.MethodPost {
		method = http.MethodPut
	}
	rCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rCtx, method, rawURL, strings.NewReader(p["body"]))
	if err != nil {
		return CommandResult{Status: "failed", ErrText: "invalid relay request"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if auth := strings.TrimSpace(p["auth"]); auth != "" {
		req.Header.Set("Authorization", auth)
	}
	client := &http.Client{Timeout: 12 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return CommandResult{Status: "failed", ErrText: "dns relay request failed: " + err.Error()}
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return CommandResult{Status: "failed", ErrText: fmt.Sprintf("dns relay upstream HTTP %d", resp.StatusCode)}
	}
	return CommandResult{OK: true, Status: "succeeded", Output: fmt.Sprintf("dns relay succeeded via %s (HTTP %d)", host, resp.StatusCode)}
}

// writePaqetConfig auto-detects the host's primary interface, IPv4 address, and gateway MAC
// and writes a real official hanselime/paqet YAML config with mode 0600.
func writePaqetConfig(ctx context.Context, cfgPath, role, remoteIP string, port int, key, portsRaw string) error {
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		return err
	}
	iface := "eth0"
	localIP := "0.0.0.0"
	gwIP := ""
	routerMAC := "00:00:00:00:00:00"
	if out, err := exec.CommandContext(ctx, "ip", "-4", "route", "get", "1.1.1.1").Output(); err == nil {
		fields := strings.Fields(string(out))
		for i := 0; i < len(fields)-1; i++ {
			switch fields[i] {
			case "dev":
				iface = fields[i+1]
			case "src":
				localIP = fields[i+1]
			case "via":
				gwIP = fields[i+1]
			}
		}
	}
	if gwIP != "" {
		if out, err := exec.CommandContext(ctx, "ip", "neigh", "show", gwIP).Output(); err == nil {
			fields := strings.Fields(string(out))
			for i := 0; i < len(fields)-1; i++ {
				if fields[i] == "lladdr" {
					routerMAC = fields[i+1]
					break
				}
			}
		}
	}
	var yamlBody string
	if role == "client" {
		if remoteIP == "" {
			return errors.New("paqet client requires remote_endpoint IP")
		}
		var fwd strings.Builder
		if strings.TrimSpace(portsRaw) != "" {
			fwd.WriteString("socks5:\n  - listen: \"127.0.0.1:1080\"\n")
		}
		yamlBody = fmt.Sprintf(`role: "client"
log:
  level: "info"
%snetwork:
  interface: %q
  ipv4:
    addr: "%s:0"
    router_mac: %q
server:
  addr: "%s:%d"
transport:
  protocol: "kcp"
  conn: 1
  kcp:
    mode: "fast"
    block: "aes"
    key: %q
`, fwd.String(), iface, localIP, routerMAC, remoteIP, port, key)
	} else {
		yamlBody = fmt.Sprintf(`role: "server"
log:
  level: "info"
listen:
  addr: ":%d"
network:
  interface: %q
transport:
  protocol: "kcp"
  conn: 1
  kcp:
    mode: "fast"
    block: "aes"
    key: %q
`, port, iface, key)
	}
	return os.WriteFile(cfgPath, []byte(yamlBody), 0o600)
}
