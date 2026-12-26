package tunnel

import (
	"net"
	"strings"
	"time"

	"sentinel/internal/models"
)

// ClassifyInterface infers tunnel protocol from an interface name without touching configs.
// Existence alone never marks a tunnel as healthy — status starts as TunnelUnknown until verified.
func ClassifyInterface(name string) (models.TunnelType, bool) {
	n := strings.ToLower(strings.TrimSpace(name))
	switch {
	case strings.HasPrefix(n, "wgg"), strings.HasPrefix(n, "wg-game"), strings.Contains(n, "gaming"):
		return models.TunnelWireGuardGaming, true
	case strings.HasPrefix(n, "wg"):
		return models.TunnelWireGuard, true
	case strings.HasPrefix(n, "ipx"):
		return models.TunnelIPX, true
	case strings.HasPrefix(n, "loc"), strings.HasPrefix(n, "mesh"):
		return models.TunnelLocalIP, true
	case strings.HasPrefix(n, "stls"), strings.HasPrefix(n, "tls-tun"):
		return models.TunnelStealthTLS, true
	case strings.HasPrefix(n, "gre"):
		return models.TunnelGRE, true
	case strings.HasPrefix(n, "ipip"), strings.HasPrefix(n, "tunl"):
		return models.TunnelIPIP, true
	case strings.HasPrefix(n, "vxlan"):
		return models.TunnelVXLAN, true
	case strings.HasPrefix(n, "tun"), strings.HasPrefix(n, "tap"):
		return models.TunnelOpenVPN, true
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
			tunnels = append(tunnels, models.Tunnel{
				ID:              serverID + "-" + iface.Name,
				Name:            iface.Name + " (" + string(tType) + ")",
				Type:            tType,
				SourceServerID:  serverID,
				InterfaceName:   iface.Name,
				Status:          models.TunnelUnknown, // NEVER assume healthy from existence alone
				AutoHealEnabled: true,
				LastVerified:    now,
				FailureReason:   "pending connectivity verification",
			})
		}
	}
	return netIfs, tunnels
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
	case models.TunnelGost:
		return "restart_service", "gost"
	case models.TunnelBackhaul:
		return "restart_service", "backhaul"
	case models.TunnelRathole:
		return "restart_service", "rathole"
	case models.TunnelGRE, models.TunnelIPIP, models.TunnelVXLAN:
		return "apply_route", t.InterfaceName
	default:
		return "verify_health", t.InterfaceName
	}
}
