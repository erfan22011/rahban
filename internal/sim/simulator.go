package sim

import (
	"math"
	"math/rand"
	"time"

	"sentinel/internal/models"
	"sentinel/internal/security"
	"sentinel/internal/store"
)

// SeedDemoData populates a clearly labeled simulated topology so operators can test
// monitoring, multi-tunnel self-healing, failover, backups, and Cloudflare DNS switching
// without requiring live production servers.
func SeedDemoData(st *store.Store, enc *security.Encryptor) {
	if len(st.ListServers()) > 0 {
		return
	}
	now := time.Now().UTC()

	servers := []*models.Server{
		{
			ID: "srv_ir_edge1", Name: "IR-Edge-Tehran-01", IP: "185.140.10.11", SSHPort: 22022,
			Role: models.RolePrimary, Status: models.StatusHealthy, OS: "Ubuntu 24.04 LTS",
			CPUCores: 4, RAMMB: 8192, DiskGB: 80, AgentVersion: "1.0.0-sim",
			Region: "Tehran (IR)", Provider: "Local DC", Simulated: true,
			LastHeartbeat: now, LastStateChange: now, CreatedAt: now, UpdatedAt: now,
			Metrics: models.ServerMetrics{
				CPUPercent: 34.2, RAMPercent: 48.5, DiskPercent: 31.0,
				RxMbps: 142.4, TxMbps: 138.9, LatencyMs: 42.5, PacketLossPercent: 0.2,
				ActiveConnections: 618, ICMPReachable: true, ServiceHealthy: true, TunnelHealthy: true,
				RecordedAt: now,
			},
		},
		{
			ID: "srv_de_exit1", Name: "EU-Exit-Frankfurt-01", IP: "91.198.20.41", SSHPort: 22,
			Role: models.RoleTransit, Status: models.StatusHealthy, OS: "Debian 12",
			CPUCores: 4, RAMMB: 8192, DiskGB: 120, AgentVersion: "1.0.0-sim",
			Region: "Frankfurt (DE)", Provider: "Hetzner", HasOOB: true, Simulated: true,
			LastHeartbeat: now, LastStateChange: now, CreatedAt: now, UpdatedAt: now,
			Metrics: models.ServerMetrics{
				CPUPercent: 28.7, RAMPercent: 41.2, DiskPercent: 26.8,
				RxMbps: 136.0, TxMbps: 144.2, LatencyMs: 38.0, PacketLossPercent: 0.0,
				ActiveConnections: 540, ICMPReachable: true, ServiceHealthy: true, TunnelHealthy: true,
				RecordedAt: now,
			},
		},
		{
			ID: "srv_tr_relay1", Name: "TR-Relay-Istanbul-01", IP: "45.84.30.22", SSHPort: 22,
			Role: models.RoleStandby, Status: models.StatusStandby, OS: "Ubuntu 22.04 LTS",
			CPUCores: 2, RAMMB: 4096, DiskGB: 60, AgentVersion: "1.0.0-sim",
			Region: "Istanbul (TR)", Provider: "Relay VPS", Simulated: true,
			LastHeartbeat: now, LastStateChange: now, CreatedAt: now, UpdatedAt: now,
			Metrics: models.ServerMetrics{
				CPUPercent: 14.5, RAMPercent: 29.0, DiskPercent: 22.4,
				RxMbps: 12.1, TxMbps: 11.4, LatencyMs: 54.0, PacketLossPercent: 0.4,
				ActiveConnections: 64, ICMPReachable: true, ServiceHealthy: true, TunnelHealthy: true,
				RecordedAt: now,
			},
		},
		{
			ID: "srv_nl_backup1", Name: "EU-Backup-Amsterdam-02", IP: "145.239.40.88", SSHPort: 22,
			Role: models.RoleStandby, Status: models.StatusStandby, OS: "Debian 12",
			CPUCores: 4, RAMMB: 8192, DiskGB: 100, AgentVersion: "1.0.0-sim",
			Region: "Amsterdam (NL)", Provider: "Cloud VPS", HasOOB: true, Simulated: true,
			LastHeartbeat: now, LastStateChange: now, CreatedAt: now, UpdatedAt: now,
			Metrics: models.ServerMetrics{
				CPUPercent: 11.8, RAMPercent: 24.6, DiskPercent: 19.5,
				RxMbps: 8.3, TxMbps: 7.9, LatencyMs: 49.2, PacketLossPercent: 0.1,
				ActiveConnections: 32, ICMPReachable: true, ServiceHealthy: true, TunnelHealthy: true,
				RecordedAt: now,
			},
		},
	}
	for _, s := range servers {
		_ = st.UpsertServer(s)
	}

	tunnels := []*models.Tunnel{
		{
			ID: "tun_wg_main", Name: "WireGuard Primary (IR→DE)", Type: models.TunnelWireGuard,
			SourceServerID: "srv_ir_edge1", TargetServerID: "srv_de_exit1",
			InterfaceName: "wg0", LocalEndpoint: "185.140.10.11:51820", RemoteEndpoint: "91.198.20.41:51820",
			Status: models.TunnelHealthy, IsPrimary: true, LatencyMs: 41.2, JitterMs: 2.1,
			PacketLossPct: 0.1, ThroughputMbps: 140.5, StabilityScore: 98.2,
			AutoHealEnabled: true, LastHandshake: now, LastVerified: now, Simulated: true,
		},
		{
			ID: "tun_gre_bkp", Name: "GRE Backup (IR→TR)", Type: models.TunnelGRE,
			SourceServerID: "srv_ir_edge1", TargetServerID: "srv_tr_relay1",
			InterfaceName: "gre-tr1", LocalEndpoint: "185.140.10.11", RemoteEndpoint: "45.84.30.22",
			Status: models.TunnelHealthy, IsBackup: true, LatencyMs: 52.8, JitterMs: 3.4,
			PacketLossPct: 0.3, ThroughputMbps: 95.0, StabilityScore: 94.5,
			AutoHealEnabled: true, LastVerified: now, Simulated: true,
		},
		{
			ID: "tun_vxlan_eu", Name: "VXLAN Mesh (TR→DE)", Type: models.TunnelVXLAN,
			SourceServerID: "srv_tr_relay1", TargetServerID: "srv_de_exit1",
			InterfaceName: "vxlan100", LocalEndpoint: "45.84.30.22:4789", RemoteEndpoint: "91.198.20.41:4789",
			Status: models.TunnelHealthy, IsBackup: true, LatencyMs: 31.4, JitterMs: 1.8,
			PacketLossPct: 0.0, ThroughputMbps: 112.0, StabilityScore: 97.1,
			AutoHealEnabled: true, LastVerified: now, Simulated: true,
		},
		{
			ID: "tun_backhaul_nl", Name: "Backhaul Failover (IR→NL)", Type: models.TunnelBackhaul,
			SourceServerID: "srv_ir_edge1", TargetServerID: "srv_nl_backup1",
			InterfaceName: "bh0", LocalEndpoint: "185.140.10.11:8444", RemoteEndpoint: "145.239.40.88:8444",
			Status: models.TunnelHealthy, IsBackup: true, LatencyMs: 48.9, JitterMs: 2.7,
			PacketLossPct: 0.2, ThroughputMbps: 120.4, StabilityScore: 95.0,
			AutoHealEnabled: true, LastVerified: now, Simulated: true,
		},
		{
			ID: "tun_rathole_alt", Name: "Rathole Alt (TR→NL)", Type: models.TunnelRathole,
			SourceServerID: "srv_tr_relay1", TargetServerID: "srv_nl_backup1",
			InterfaceName: "rh0", LocalEndpoint: "45.84.30.22:2333", RemoteEndpoint: "145.239.40.88:2333",
			Status: models.TunnelDegraded, IsBackup: true, LatencyMs: 89.6, JitterMs: 9.2,
			PacketLossPct: 3.1, ThroughputMbps: 46.2, StabilityScore: 72.4,
			AutoHealEnabled: true, LastVerified: now, FailureReason: "elevated jitter detected (simulated)",
			Simulated: true,
		},
		{
			ID: "tun_wg_gaming", Name: "WireGuard Gaming Low-Jitter (IR→DE)", Type: models.TunnelWireGuardGaming,
			SourceServerID: "srv_ir_edge1", TargetServerID: "srv_de_exit1",
			InterfaceName: "wg-game0", LocalEndpoint: "185.140.10.11:51822", RemoteEndpoint: "91.198.20.41:51822",
			Status: models.TunnelHealthy, IsBackup: true, LatencyMs: 36.4, JitterMs: 1.1,
			PacketLossPct: 0.0, ThroughputMbps: 98.0, StabilityScore: 99.0,
			AutoHealEnabled: true, LastHandshake: now, LastVerified: now, Simulated: true,
		},
		{
			ID: "tun_local_ip", Name: "Local-IP Private Mesh (IR→TR)", Type: models.TunnelLocalIP,
			SourceServerID: "srv_ir_edge1", TargetServerID: "srv_tr_relay1",
			InterfaceName: "mesh0", LocalEndpoint: "10.200.1.1", RemoteEndpoint: "10.200.1.2",
			Status: models.TunnelHealthy, IsBackup: true, LatencyMs: 29.8, JitterMs: 1.6,
			PacketLossPct: 0.1, ThroughputMbps: 132.0, StabilityScore: 97.6,
			AutoHealEnabled: true, LastVerified: now, Simulated: true,
		},
		{
			ID: "tun_ipx_fast", Name: "IPX Low-Overhead (TR→DE)", Type: models.TunnelIPX,
			SourceServerID: "srv_tr_relay1", TargetServerID: "srv_de_exit1",
			InterfaceName: "ipx0", LocalEndpoint: "10.200.2.1", RemoteEndpoint: "10.200.2.2",
			Status: models.TunnelHealthy, IsBackup: true, LatencyMs: 27.5, JitterMs: 1.2,
			PacketLossPct: 0.0, ThroughputMbps: 118.4, StabilityScore: 98.4,
			AutoHealEnabled: true, LastVerified: now, Simulated: true,
		},
		{
			ID: "tun_stealth_tls", Name: "Encrypted TLS Transport (IR→NL)", Type: models.TunnelStealthTLS,
			SourceServerID: "srv_ir_edge1", TargetServerID: "srv_nl_backup1",
			InterfaceName: "stls0", LocalEndpoint: "185.140.10.11:443", RemoteEndpoint: "145.239.40.88:443",
			Status: models.TunnelHealthy, IsBackup: true, LatencyMs: 51.0, JitterMs: 2.3,
			PacketLossPct: 0.1, ThroughputMbps: 109.2, StabilityScore: 96.5,
			AutoHealEnabled: true, LastVerified: now, Simulated: true,
		},
	}
	for _, t := range tunnels {
		_ = st.UpsertTunnel(t)
	}

	// Demo Cloudflare account in strict DryRun/Simulated mode until real API token is added.
	encTok, _ := enc.EncryptString("demo-dry-run-placeholder")
	acc := &models.CloudflareAccount{
		ID:             "cf_demo_zone",
		Name:           "Primary Domain (Dry-Run)",
		ZoneID:         "0000000000000000demozone",
		Domain:         "example.com",
		MaskedToken:    "********demo",
		TokenEncrypted: encTok,
		DryRun:         true,
		Enabled:        true,
		CreatedAt:      now,
	}
	_ = st.UpsertCloudflareAccount(acc)

	records := []*models.DNSRecord{
		{
			ID: "dns_edge_sub", AccountID: acc.ID, Name: "edge.example.com", Type: "A",
			Content: "185.140.10.11", TTL: 60, Proxied: false,
			PrimaryServerID: "srv_ir_edge1", FallbackOrder: []string{"srv_tr_relay1", "srv_nl_backup1"},
			AutoFailover: true, Simulated: true,
		},
		{
			ID: "dns_api_sub", AccountID: acc.ID, Name: "api.example.com", Type: "A",
			Content: "91.198.20.41", TTL: 60, Proxied: true,
			PrimaryServerID: "srv_de_exit1", FallbackOrder: []string{"srv_nl_backup1", "srv_tr_relay1"},
			AutoFailover: true, Simulated: true,
		},
	}
	for _, r := range records {
		_ = st.UpsertDNSRecord(r)
	}

	_ = st.AppendEvent(models.Event{
		ID: security.NewID("evt"), Type: "system_start", Severity: "info",
		Message: "Sentinel در حالت توسعه و شبیه‌سازی (Simulated Mode) راه‌اندازی شد.",
		Details: "تمام سرورها و رکوردهای نمایشی اولیه با برچسب simulated علامت‌گذاری شده‌اند.",
		Actor: "system", Simulated: true, CreatedAt: now,
	})
}

// Tick applies gentle realistic jitter to simulated server & tunnel metrics.
func Tick(st *store.Store) {
	now := time.Now().UTC()
	for _, s := range st.ListServers() {
		if !s.Simulated || s.Status == models.StatusFailed {
			continue
		}
		s.Metrics.CPUPercent = clamp(s.Metrics.CPUPercent+(rand.Float64()-0.5)*4, 5, 92)
		s.Metrics.RAMPercent = clamp(s.Metrics.RAMPercent+(rand.Float64()-0.5)*1.5, 10, 90)
		s.Metrics.LatencyMs = clamp(s.Metrics.LatencyMs+(rand.Float64()-0.5)*3, 18, 120)
		s.Metrics.RxMbps = clamp(s.Metrics.RxMbps+(rand.Float64()-0.5)*8, 2, 400)
		s.Metrics.TxMbps = clamp(s.Metrics.TxMbps+(rand.Float64()-0.5)*8, 2, 400)
		s.Metrics.RecordedAt = now
		s.LastHeartbeat = now
		_ = st.UpsertServer(s)
	}
	for _, t := range st.ListTunnels() {
		if !t.Simulated || t.Status == models.TunnelDown {
			continue
		}
		t.LatencyMs = clamp(t.LatencyMs+(rand.Float64()-0.5)*2.5, 15, 140)
		t.JitterMs = clamp(t.JitterMs+(rand.Float64()-0.5)*0.6, 0.5, 18)
		t.ThroughputMbps = clamp(t.ThroughputMbps+(rand.Float64()-0.5)*10, 5, 450)
		t.LastVerified = now
		_ = st.UpsertTunnel(t)
	}
}

func clamp(v, minV, maxV float64) float64 {
	if v < minV {
		return math.Round(minV*10) / 10
	}
	if v > maxV {
		return math.Round(maxV*10) / 10
	}
	return math.Round(v*10) / 10
}
