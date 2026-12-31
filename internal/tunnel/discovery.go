package tunnel

import (
	"context"
	"net"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"sentinel/internal/models"
)

// kernelDummyIfaces are built-in Linux placeholder interfaces that must NOT be reported as tunnels.
var kernelDummyIfaces = map[string]bool{
	"gre0": true, "gretap0": true, "erspan0": true,
	"tunl0": true, "sit0": true, "ip6tnl0": true, "ip6gre0": true,
}

// NormalizeInterfaceName strips Linux link suffixes like "@NONE" (e.g., "gre1@NONE" -> "gre1").
func NormalizeInterfaceName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if idx := strings.IndexByte(n, '@'); idx > 0 {
		n = n[:idx]
	}
	return n
}

// ClassifyInterface infers tunnel protocol from an interface name without touching configs.
// Existence alone never marks a tunnel as healthy — status starts as TunnelUnknown until verified.
func ClassifyInterface(name string) (models.TunnelType, bool) {
	n := NormalizeInterfaceName(name)
	if n == "" || kernelDummyIfaces[n] {
		return "", false
	}
	switch {
	case strings.HasPrefix(n, "wgg"), strings.HasPrefix(n, "wg-game"), strings.Contains(n, "gaming"):
		return models.TunnelWireGuardGaming, true
	case strings.HasPrefix(n, "wg"):
		return models.TunnelWireGuard, true
	case strings.HasPrefix(n, "ipx-icmp"):
		return models.TunnelIPXICMP, true
	case strings.HasPrefix(n, "ipx-bip"):
		return models.TunnelIPXBIP, true
	case strings.HasPrefix(n, "ipx"):
		return models.TunnelIPX, true
	case strings.HasPrefix(n, "loc"), strings.HasPrefix(n, "mesh"):
		return models.TunnelLocalIP, true
	case strings.HasPrefix(n, "stls"), strings.HasPrefix(n, "tls-tun"):
		return models.TunnelStealthTLS, true
	case strings.HasPrefix(n, "gre"), strings.HasPrefix(n, "erspan"):
		return models.TunnelGRE, true
	case strings.HasPrefix(n, "ipip"), strings.HasPrefix(n, "tunl"), strings.HasPrefix(n, "sit"):
		return models.TunnelIPIP, true
	case strings.HasPrefix(n, "vxlan"):
		return models.TunnelVXLAN, true
	case strings.HasPrefix(n, "tun"), strings.HasPrefix(n, "tap"):
		return models.TunnelOpenVPN, true
	case strings.HasPrefix(n, "xray-rev"), strings.HasPrefix(n, "xrev"):
		return models.TunnelXrayRev, true
	case strings.HasPrefix(n, "hy"), strings.HasPrefix(n, "hysteria"):
		return models.TunnelHysteria, true
	case strings.HasPrefix(n, "bh-rev"), strings.HasPrefix(n, "backhaul-rev"):
		return models.TunnelBackhaulRev, true
	case strings.HasPrefix(n, "bh-tun"), strings.HasPrefix(n, "backhaul-tun"):
		return models.TunnelBackhaulTUN, true
	case strings.HasPrefix(n, "bh-ws"), strings.HasPrefix(n, "backhaul-ws"):
		return models.TunnelBackhaulWSS, true
	case strings.HasPrefix(n, "bh-anytls"):
		return models.TunnelBackhaulAnyTLS, true
	case strings.HasPrefix(n, "bh-"), strings.HasPrefix(n, "backhaul-"):
		return models.TunnelBackhaulTUN, true
	case strings.HasPrefix(n, "rh-rev"), strings.HasPrefix(n, "rathole-rev"):
		return models.TunnelRatholeRev, true
	case strings.HasPrefix(n, "gost-rev"):
		return models.TunnelGostRev, true
	case strings.HasPrefix(n, "tuic"):
		return models.TunnelTUIC, true
	case strings.HasPrefix(n, "shadowtls"), strings.HasPrefix(n, "st-tls"):
		return models.TunnelShadowTLS, true
	case strings.HasPrefix(n, "paqet"):
		return models.TunnelPaqet, true
	case strings.HasPrefix(n, "ww"), strings.HasPrefix(n, "waterwall"):
		return models.TunnelWaterwall, true
	case strings.HasPrefix(n, "chisel"):
		return models.TunnelChisel, true
	case strings.HasPrefix(n, "frp"):
		return models.TunnelFRP, true
	default:
		return "", false
	}
}

// ClassifyService maps running systemd unit names (e.g., xray-rev-9876.service) to tunnel protocols.
func ClassifyService(unitName string) (models.TunnelType, bool) {
	u := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(unitName), ".service"))
	switch {
	case strings.HasPrefix(u, "xray-rev"), strings.HasPrefix(u, "xray-dl-relay"), strings.HasPrefix(u, "xray-relay"), strings.HasPrefix(u, "xray-tun"):
		return models.TunnelXrayRev, true
	case strings.HasPrefix(u, "wg-quick@"):
		if strings.Contains(u, "game") {
			return models.TunnelWireGuardGaming, true
		}
		return models.TunnelWireGuard, true
	case strings.HasPrefix(u, "openvpn"):
		return models.TunnelOpenVPN, true
	case strings.HasPrefix(u, "rahban-stealth-l3-"):
		return models.TunnelRahbanStealthL3, true
	case strings.HasPrefix(u, "rahban-stealth-"):
		return models.TunnelRahbanStealth, true
	case strings.HasPrefix(u, "backhaul-rev"), strings.HasPrefix(u, "bh-rev"):
		return models.TunnelBackhaulRev, true
	case strings.HasPrefix(u, "backhaul-tcpmux"), strings.HasPrefix(u, "bh-tcpmux"):
		return models.TunnelBackhaulTCPMux, true
	case strings.HasPrefix(u, "backhaul-wssmux"), strings.HasPrefix(u, "bh-wssmux"):
		return models.TunnelBackhaulWSSMux, true
	case strings.HasPrefix(u, "backhaul-wsmux"), strings.HasPrefix(u, "bh-wsmux"):
		return models.TunnelBackhaulWSMux, true
	case strings.HasPrefix(u, "backhaul-xwsmux"), strings.HasPrefix(u, "bh-xwsmux"):
		return models.TunnelBackhaulXWsMux, true
	case strings.HasPrefix(u, "backhaul-wss"), strings.HasPrefix(u, "bh-wss"):
		return models.TunnelBackhaulWSS, true
	case strings.HasPrefix(u, "backhaul-ws"), strings.HasPrefix(u, "bh-ws"):
		return models.TunnelBackhaulWS, true
	case strings.HasPrefix(u, "backhaul-anytls"), strings.HasPrefix(u, "bh-anytls"):
		return models.TunnelBackhaulAnyTLS, true
	case strings.HasPrefix(u, "backhaul-tun"), strings.HasPrefix(u, "bh-tun"):
		return models.TunnelBackhaulTUN, true
	case strings.HasPrefix(u, "backhaul-xtcpmux"), strings.HasPrefix(u, "bh-xtcpmux"):
		return models.TunnelBackhaulXtcpmux, true
	case strings.HasPrefix(u, "backhaul"):
		return models.TunnelBackhaul, true
	case strings.HasPrefix(u, "rathole-rev"), strings.HasPrefix(u, "rh-rev"):
		return models.TunnelRatholeRev, true
	case strings.HasPrefix(u, "rathole"):
		return models.TunnelRathole, true
	case strings.HasPrefix(u, "gost-rev"):
		return models.TunnelGostRev, true
	case strings.HasPrefix(u, "gost"):
		return models.TunnelGost, true
	case strings.HasPrefix(u, "tuic"):
		return models.TunnelTUIC, true
	case strings.HasPrefix(u, "shadowtls"):
		return models.TunnelShadowTLS, true
	case strings.HasPrefix(u, "paqet"):
		return models.TunnelPaqet, true
	case strings.HasPrefix(u, "hysteria"):
		return models.TunnelHysteria, true
	case strings.HasPrefix(u, "waterwall"):
		return models.TunnelWaterwall, true
	case strings.HasPrefix(u, "chisel"):
		return models.TunnelChisel, true
	case strings.HasPrefix(u, "frp"):
		return models.TunnelFRP, true
	case strings.HasPrefix(u, "autossh"):
		return models.TunnelSSH, true
	default:
		return "", false
	}
}

// DiscoverLocalInterfaces inspects host network interfaces safely (read-only).
func DiscoverLocalInterfaces(serverID string) ([]models.NetInterface, []models.Tunnel) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil
	}
	netIfs := make([]models.NetInterface, 0, len(ifaces))
	tunnels := make([]models.Tunnel, 0)
	now := time.Now().UTC()

	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		state := "down"
		if iface.Flags&net.FlagUp != 0 {
			state = "up"
		}
		addrs, _ := iface.Addrs()
		ips := make([]string, 0, len(addrs))
		for _, a := range addrs {
			ips = append(ips, a.String())
		}
		tType, isTun := ClassifyInterface(iface.Name)
		netIfs = append(netIfs, models.NetInterface{
			Name:  iface.Name,
			State: state,
			MTU:   iface.MTU,
			IPs:   ips,
			IsTun: isTun,
		})
		if isTun {
			t := models.Tunnel{
				ID:              serverID + "-" + iface.Name,
				Name:            iface.Name + " (" + string(tType) + ")",
				Type:            tType,
				SourceServerID:  serverID,
				InterfaceName:   iface.Name,
				Status:          models.TunnelUnknown, // NEVER assume healthy from existence alone
				Discovered:      true,                 // Pre-existing tunnel: read-only until admin opts in
				AutoHealEnabled: false,
				LastVerified:    now,
				FailureReason:   "pending connectivity verification",
			}
			if len(ips) > 0 {
				t.LocalEndpoint = ips[0]
				if peer := inferSlash30Peer(ips[0]); peer != "" {
					t.RemoteEndpoint = peer
				}
			}
			tunnels = append(tunnels, t)
		}
	}
	return netIfs, tunnels
}

// inferSlash30Peer computes the peer IP of a /30 point-to-point IPv4 tunnel address
// (e.g. "10.237.43.2/30" -> "10.237.43.1"). Returns "" for any other CIDR.
func inferSlash30Peer(cidr string) string {
	ip, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return ""
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones != 30 {
		return ""
	}
	v4 := ip.To4()
	if v4 == nil {
		return ""
	}
	switch v4[3] % 4 {
	case 1:
		v4[3]++
	case 2:
		v4[3]--
	default:
		return ""
	}
	return v4.String()
}

// DiscoverLocalServices safely lists running Linux systemd services (read-only)
// and detects existing tunnel units without modifying any service or config.
func DiscoverLocalServices(serverID string) []models.Tunnel {
	if runtime.GOOS != "linux" {
		return nil
	}
	systemctl, err := exec.LookPath("systemctl")
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, systemctl, "list-units", "--type=service", "--state=running", "--no-legend", "--plain").Output()
	if err != nil {
		return nil
	}
	now := time.Now().UTC()
	var tunnels []models.Tunnel
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		unit := fields[0]
		tType, ok := ClassifyService(unit)
		if !ok {
			continue
		}
		tunnels = append(tunnels, models.Tunnel{
			ID:              serverID + "-svc-" + strings.TrimSuffix(unit, ".service"),
			Name:            unit + " (" + string(tType) + ")",
			Type:            tType,
			SourceServerID:  serverID,
			InterfaceName:   unit,
			Status:          models.TunnelUnknown, // NEVER assume healthy from running unit alone
			Discovered:      true,                 // Pre-existing service: read-only until admin opts in
			AutoHealEnabled: false,                // Discovered legacy services default to read-only until admin opts in
			LastVerified:    now,
			FailureReason:   "discovered existing service (pending connectivity verification)",
		})
	}
	return tunnels
}

// RecoveryCommandForTunnel returns the allowlisted safe recovery action for a tunnel type.
func RecoveryCommandForTunnel(t models.Tunnel) (action string, serviceName string) {
	switch t.Type {
	case models.TunnelWireGuard, models.TunnelWireGuardGaming:
		return "restart_tunnel", "wg-quick@" + t.InterfaceName
	case models.TunnelIPX, models.TunnelLocalIP:
		return "apply_route", t.InterfaceName
	case models.TunnelStealthTLS:
		return "restart_service", "sentinel-tls-" + t.InterfaceName
	case models.TunnelOpenVPN:
		return "restart_tunnel", "openvpn@" + t.InterfaceName
	case models.TunnelSSH:
		return "restart_service", "autossh-" + t.InterfaceName
	case models.TunnelGost, models.TunnelGostRev:
		return "restart_service", "gost"
	case models.TunnelBackhaul, models.TunnelBackhaulRev,
		models.TunnelBackhaulTCPMux, models.TunnelBackhaulXtcpmux, models.TunnelBackhaulWS, models.TunnelBackhaulWSS,
		models.TunnelBackhaulWSMux, models.TunnelBackhaulWSSMux, models.TunnelBackhaulXWsMux,
		models.TunnelBackhaulAnyTLS, models.TunnelBackhaulTUN,
		models.TunnelBackhaulIPXICMP, models.TunnelBackhaulIPXGRE, models.TunnelBackhaulIPXIPIP,
		models.TunnelBackhaulIPXUDP, models.TunnelBackhaulIPXTCP, models.TunnelBackhaulIPXBIP:
		if strings.HasSuffix(t.InterfaceName, ".service") || strings.HasPrefix(t.InterfaceName, "rahban-bh-") {
			svc := t.InterfaceName
			if !strings.HasSuffix(svc, ".service") {
				svc += ".service"
			}
			return "restart_service", svc
		}
		if t.InterfaceName != "" {
			return "restart_service", "rahban-bh-" + strings.TrimPrefix(t.InterfaceName, "bh-") + ".service"
		}
		return "restart_service", "backhaul"
	case models.TunnelRahbanStealth:
		if t.InterfaceName != "" {
			name := strings.TrimPrefix(strings.TrimSuffix(t.InterfaceName, ".service"), "rahban-stealth-")
			return "restart_service", "rahban-stealth-" + name + ".service"
		}
		return "verify_health", t.InterfaceName
	case models.TunnelRahbanStealthL3:
		if t.InterfaceName != "" {
			name := strings.TrimPrefix(strings.TrimSuffix(t.InterfaceName, ".service"), "rahban-stealth-l3-")
			return "restart_service", "rahban-stealth-l3-" + name + ".service"
		}
		return "verify_health", t.InterfaceName
	case models.TunnelIPXICMP, models.TunnelIPXBIP:
		return "apply_route", t.InterfaceName
	case models.TunnelRathole, models.TunnelRatholeRev:
		return "restart_service", "rathole"
	case models.TunnelXrayRev:
		return "restart_service", t.InterfaceName
	case models.TunnelHysteria:
		return "restart_service", "hysteria-server"
	case models.TunnelTUIC:
		return "restart_service", "tuic-server"
	case models.TunnelShadowTLS:
		return "restart_service", "shadow-tls"
	case models.TunnelPaqet:
		return "restart_service", "paqet"
	case models.TunnelWaterwall:
		return "restart_service", "waterwall"
	case models.TunnelChisel:
		return "restart_service", "chisel"
	case models.TunnelFRP:
		return "restart_service", "frp"
	case models.TunnelGRE, models.TunnelGRE6, models.TunnelGRELink, models.TunnelIPIP, models.TunnelVXLAN, models.TunnelSIT:
		return "apply_route", t.InterfaceName
	default:
		return "verify_health", t.InterfaceName
	}
}
