package models

import "time"

// ServerRole defines the operational role of a managed server.
type ServerRole string

const (
	RolePrimary ServerRole = "primary"
	RoleStandby ServerRole = "standby"
	RoleTransit ServerRole = "transit"
	RoleEdge    ServerRole = "edge"
)

// ServerStatus defines the state machine status of a managed server.
type ServerStatus string

const (
	StatusHealthy        ServerStatus = "healthy"
	StatusSuspect        ServerStatus = "suspect"
	StatusDegraded       ServerStatus = "degraded"
	StatusFailed         ServerStatus = "failed"
	StatusRecovering     ServerStatus = "recovering"
	StatusStandby        ServerStatus = "standby"
	StatusFailoverActive ServerStatus = "failover_active"
	StatusUnknown        ServerStatus = "unknown"
)

// TunnelType enumerates supported tunnel protocols/services.
type TunnelType string

const (
	TunnelWireGuard       TunnelType = "wireguard"
	TunnelWireGuardGaming TunnelType = "wireguard_gaming"
	TunnelLocalIP         TunnelType = "local_ip"
	TunnelIPX             TunnelType = "ipx"
	TunnelStealthTLS      TunnelType = "stealth_tls"
	TunnelGRE             TunnelType = "gre"
	TunnelGRE6            TunnelType = "gre6"
	TunnelGRELink         TunnelType = "gre_link"
	TunnelIPIP            TunnelType = "ipip"
	TunnelSIT             TunnelType = "sit"
	TunnelVXLAN           TunnelType = "vxlan"
	TunnelOpenVPN         TunnelType = "openvpn"
	TunnelSSH             TunnelType = "ssh"
	TunnelGost            TunnelType = "gost"
	TunnelBackhaul        TunnelType = "backhaul"
	TunnelBackhaulRev     TunnelType = "backhaul_rev"
	TunnelBackhaulTCPMux  TunnelType = "backhaul_tcpmux"
	TunnelBackhaulWS      TunnelType = "backhaul_ws"
	TunnelBackhaulWSS     TunnelType = "backhaul_wss"
	TunnelBackhaulWSMux   TunnelType = "backhaul_wsmux"
	TunnelBackhaulWSSMux  TunnelType = "backhaul_wssmux"
	TunnelBackhaulXWsMux  TunnelType = "backhaul_xwsmux"
	TunnelBackhaulAnyTLS  TunnelType = "backhaul_anytls"
	TunnelBackhaulTUN     TunnelType = "backhaul_tun"
	TunnelBackhaulXtcpmux TunnelType = "backhaul_xtcpmux"
	TunnelBackhaulIPXICMP TunnelType = "backhaul_ipx_icmp"
	TunnelBackhaulIPXGRE  TunnelType = "backhaul_ipx_gre"
	TunnelBackhaulIPXIPIP TunnelType = "backhaul_ipx_ipip"
	TunnelBackhaulIPXUDP  TunnelType = "backhaul_ipx_udp"
	TunnelBackhaulIPXTCP  TunnelType = "backhaul_ipx_tcp"
	TunnelBackhaulIPXBIP  TunnelType = "backhaul_ipx_bip"
	TunnelIPXICMP         TunnelType = "ipx_icmp"
	TunnelIPXBIP          TunnelType = "ipx_bip"
	TunnelRathole         TunnelType = "rathole"
	TunnelRatholeRev      TunnelType = "rathole_rev"
	TunnelGostRev         TunnelType = "gost_rev"
	TunnelXrayRev         TunnelType = "xray_rev"
	TunnelHysteria        TunnelType = "hysteria"
	TunnelTUIC            TunnelType = "tuic"
	TunnelShadowTLS       TunnelType = "shadowtls"
	TunnelPaqet           TunnelType = "paqet"
	TunnelWaterwall       TunnelType = "waterwall"
	TunnelChisel          TunnelType = "chisel"
	TunnelFRP             TunnelType = "frp"
	TunnelRahbanStealth   TunnelType = "rahban_stealth"
	TunnelRahbanStealthL3 TunnelType = "rahban_stealth_l3"
)

// TunnelStatus defines verified operational health of a tunnel.
type TunnelStatus string

const (
	TunnelHealthy  TunnelStatus = "healthy"
	TunnelDegraded TunnelStatus = "degraded"
	TunnelDown     TunnelStatus = "down"
	TunnelUnknown  TunnelStatus = "unknown"
)

// FailureCategory represents the 7-category failure taxonomy.
type FailureCategory string

const (
	FailServerUnavailable   FailureCategory = "server_unavailable"
	FailNetworkConnectivity FailureCategory = "network_connectivity_failure"
	FailTunnel              FailureCategory = "tunnel_failure"
	FailRouting             FailureCategory = "routing_failure"
	FailService             FailureCategory = "service_failure"
	FailResourceExhaustion  FailureCategory = "resource_exhaustion"
	FailProvider            FailureCategory = "provider_failure"
)

// XUIInboundStat holds read-only traffic counters read from a server's local 3X-UI SQLite database.
type XUIInboundStat struct {
	ServerID   string `json:"server_id,omitempty"`
	ServerName string `json:"server_name,omitempty"`
	ServerIP   string `json:"server_ip,omitempty"`
	PanelPath  string `json:"panel_path,omitempty"`
	ID         int    `json:"id"`
	Remark     string `json:"remark"`
	Protocol   string `json:"protocol"`
	Port       int    `json:"port"`
	Enable     bool   `json:"enable"`
	UpBytes    int64  `json:"up_bytes"`
	DownBytes  int64  `json:"down_bytes"`
}

// Server represents a managed infrastructure node.
// Credentials and private keys are NEVER stored here or returned via API.
type Server struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	IP              string         `json:"ip"`
	SSHPort         int            `json:"ssh_port"`
	SSHUser         string         `json:"ssh_user,omitempty"`
	Role            ServerRole     `json:"role"`
	Status          ServerStatus   `json:"status"`
	OS              string         `json:"os"`
	CPUCores        int            `json:"cpu_cores"`
	RAMMB           int            `json:"ram_mb"`
	DiskGB          int            `json:"disk_gb"`
	AgentVersion    string         `json:"agent_version"`
	CertFingerprint string         `json:"cert_fingerprint,omitempty"`
	Region          string         `json:"region"`
	Location        string         `json:"location,omitempty"` // iran | foreign
	TunnelType       TunnelType     `json:"tunnel_type,omitempty"`
	AutoHealDisabled   bool                `json:"auto_heal_disabled"`
	ClusterID          string              `json:"cluster_id,omitempty"`
	MembershipState    NodeMembershipState `json:"membership_state,omitempty"`
	NodeState          ClusterNodeState    `json:"node_state,omitempty"`
	EpochSeen          uint64              `json:"epoch_seen,omitempty"`
	Maintenance        bool                `json:"maintenance,omitempty"`
	Isolated           bool                `json:"isolated,omitempty"`
	LastVerifiedHealth time.Time           `json:"last_verified_health,omitempty"`
	ActiveOperationID  string              `json:"active_operation_id,omitempty"`
	AuthSecretEnc      string              `json:"-"` // AES-256-GCM encrypted; NEVER returned via API
	HasSecret       bool           `json:"has_secret"`
	Provider        string         `json:"provider,omitempty"`
	HasOOB          bool           `json:"has_oob"`
	Simulated       bool           `json:"simulated"`
	FailCount       int            `json:"fail_count"`
	SuccessCount    int            `json:"success_count"`
	LastHeartbeat   time.Time      `json:"last_heartbeat"`
	LastStateChange time.Time      `json:"last_state_change"`
	LastFailoverAt  time.Time      `json:"last_failover_at,omitempty"`
	Metrics         ServerMetrics  `json:"metrics"`
	Interfaces      []NetInterface `json:"interfaces,omitempty"`
	Routes          []RouteInfo    `json:"routes,omitempty"`
	Services        []ServiceState   `json:"services,omitempty"`
	XUIInbounds     []XUIInboundStat `json:"xui_inbounds,omitempty"`
	Tags            []string         `json:"tags,omitempty"`
	CreatedAt       time.Time      `json:"created_at"`
	UpdatedAt       time.Time      `json:"updated_at"`
}

type ServerMetrics struct {
	CPUPercent        float64   `json:"cpu_percent"`
	RAMPercent        float64   `json:"ram_percent"`
	DiskPercent       float64   `json:"disk_percent"`
	RxMbps            float64   `json:"rx_mbps"`
	TxMbps            float64   `json:"tx_mbps"`
	LatencyMs         float64   `json:"latency_ms"`
	PacketLossPercent float64   `json:"packet_loss_percent"`
	ActiveConnections int       `json:"active_connections"`
	ICMPReachable     bool      `json:"icmp_reachable"`
	ServiceHealthy    bool      `json:"service_healthy"`
	TunnelHealthy     bool      `json:"tunnel_healthy"`
	RecordedAt        time.Time `json:"recorded_at"`
}

type NetInterface struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	MTU    int    `json:"mtu"`
	IPs    []string `json:"ips,omitempty"`
	IsTun  bool   `json:"is_tun"`
}

type RouteInfo struct {
	Destination string `json:"destination"`
	Gateway     string `json:"gateway,omitempty"`
	Interface   string `json:"interface"`
	Metric      int    `json:"metric"`
}

type ServiceState struct {
	Name    string `json:"name"`
	Active  bool   `json:"active"`
	SubState string `json:"sub_state"`
}

// Tunnel represents a discovered or managed network tunnel between two servers.
// Private keys, PSKs, and raw secrets are strictly excluded.
type Tunnel struct {
	ID              string       `json:"id"`
	Name            string       `json:"name"`
	Type            TunnelType   `json:"type"`
	SourceServerID  string       `json:"source_server_id"`
	TargetServerID  string       `json:"target_server_id"`
	InterfaceName   string       `json:"interface_name"`
	LocalEndpoint   string       `json:"local_endpoint"`
	RemoteEndpoint  string       `json:"remote_endpoint"`
	TunnelPort      int          `json:"tunnel_port,omitempty"`    // Unique outer transport port per server
	Ports           string       `json:"ports,omitempty"`          // Shared config/inbound ports (may match standby tunnels)
	FailoverGroup   string       `json:"failover_group,omitempty"` // Logical group for primary/standby auto-failover
	Priority        int          `json:"priority,omitempty"`       // Lower = higher failover priority
	GREMode         string       `json:"gre_mode,omitempty"`       // raw_gre | kernel_fwd | frp_encrypted
	IPVersion       string       `json:"ip_version,omitempty"`     // v4 | v6 | dual
	StealthDir      string       `json:"stealth_dir,omitempty"`    // auto | direct | reverse (for rahban_stealth)
	StealthPool     int          `json:"stealth_pool,omitempty"`   // connections per family (for rahban_stealth, default 8)
	EnableUDP       *bool        `json:"enable_udp,omitempty"`     // Defaults to true (auto UDP forwarding/companion)
	HTTP3Enabled    bool         `json:"http3_enabled,omitempty"`  // Ensure UDP 443 / QUIC path for Xray Reality
	Disabled        bool         `json:"disabled"`
	Status          TunnelStatus `json:"status"`
	IsPrimary       bool         `json:"is_primary"`
	IsBackup        bool         `json:"is_backup"`
	LatencyMs       float64      `json:"latency_ms"`
	JitterMs        float64      `json:"jitter_ms"`
	PacketLossPct   float64      `json:"packet_loss_percent"`
	ThroughputMbps  float64      `json:"throughput_mbps"`
	StabilityScore  float64      `json:"stability_score"`
	AutoHealEnabled bool         `json:"auto_heal_enabled"`
	RoutingDeps     []string     `json:"routing_deps,omitempty"`
	LastHandshake   time.Time    `json:"last_handshake,omitempty"`
	LastVerified    time.Time    `json:"last_verified"`
	FailureReason   string       `json:"failure_reason,omitempty"`
	Discovered      bool         `json:"discovered,omitempty"` // True for pre-existing tunnels discovered read-only on server
	Simulated       bool         `json:"simulated"`
	Score           float64      `json:"score"`
}

// FailoverPolicy configures failover thresholds, hysteresis and cooldowns.
type FailoverPolicy struct {
	Enabled             bool    `json:"enabled"`
	MinIndependentChecks int    `json:"min_independent_checks"`
	HysteresisThreshold int     `json:"hysteresis_threshold"`
	RecoveryThreshold   int     `json:"recovery_threshold"`
	CooldownSec         int     `json:"cooldown_sec"`
	MaxLatencyMs        float64 `json:"max_latency_ms"`
	MaxPacketLossPct     float64 `json:"max_packet_loss_percent"`
	AutoSwitchCloudflare bool    `json:"auto_switch_cloudflare"`
	DNSGraceSec          int     `json:"dns_grace_sec,omitempty"` // Retain server in DNS up to N sec (default 600 = 10m) before failover
	MeshRotationEnabled  bool    `json:"mesh_rotation_enabled"`   // Optional Iran<->Foreign rotating failover (default OFF)
}

// RecoveryPolicy configures self-healing and circuit breaker safety.
type RecoveryPolicy struct {
	Enabled              bool `json:"enabled"`
	MaxAttemptsPerWindow int  `json:"max_attempts_per_window"`
	WindowSec            int  `json:"window_sec"`
	CooldownSec          int  `json:"cooldown_sec"`
	RequireBackupFirst   bool `json:"require_backup_first"`
	AutoReturnToStandby  bool `json:"auto_return_to_standby"`
}

// CloudflareAccount holds encrypted API token metadata.
// TokenEncrypted is never serialized to JSON API responses.
type CloudflareAccount struct {
	ID             string    `json:"id"`
	Provider       string    `json:"provider,omitempty"` // cloudflare (default) | arvancloud
	Name           string    `json:"name"`
	ZoneID         string    `json:"zone_id"`
	Domain         string    `json:"domain"`
	MaskedToken    string    `json:"masked_token"`
	TokenEncrypted string    `json:"-"`
	DryRun         bool      `json:"dry_run"`
	Enabled        bool      `json:"enabled"`
	LastSyncAt     time.Time `json:"last_sync_at,omitempty"`
	LastError      string    `json:"last_error,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

// DNSRecord represents a subdomain record managed by Sentinel for failover/switching.
type DNSRecord struct {
	ID               string    `json:"id"`
	AccountID        string    `json:"account_id"`
	CloudflareRecID  string    `json:"cloudflare_record_id,omitempty"`
	Name             string    `json:"name"`
	Type             string    `json:"type"`
	Content          string    `json:"content"`
	PrimaryIP        string    `json:"primary_ip,omitempty"`
	PreviousContent  string    `json:"previous_content,omitempty"`
	TTL              int       `json:"ttl"`
	Weight           int       `json:"weight,omitempty"` // Real DNS failover weight (default 100)
	Proxied          bool      `json:"proxied"`
	PreviousProxied  bool      `json:"previous_proxied"`
	PrimaryServerID  string    `json:"primary_server_id,omitempty"`
	FallbackOrder    []string  `json:"fallback_order,omitempty"`
	FallbackIPs      []string  `json:"fallback_ips,omitempty"` // Up to 5 fallback IPs for automatic DNS failover
	ActiveServerID   string    `json:"active_server_id,omitempty"`
	PreferredTunnel  string    `json:"preferred_tunnel,omitempty"`
	PreservePorts    bool      `json:"preserve_ports"`
	AutoFailover     bool      `json:"auto_failover"`
	AutoFailback     bool      `json:"auto_failback"`
	LastSwitchAt     time.Time `json:"last_switch_at,omitempty"`
	LastSwitchReason string    `json:"last_switch_reason,omitempty"`
	Simulated        bool      `json:"simulated"`
}

// BackupRecord represents an encrypted, integrity-verified configuration snapshot.
type BackupRecord struct {
	ID              string    `json:"id"`
	Version         int       `json:"version"`
	ServerID        string    `json:"server_id"`
	Category        string    `json:"category"`
	Description     string    `json:"description"`
	FilePath        string    `json:"file_path"`
	SHA256          string    `json:"sha256"`
	SizeBytes       int64     `json:"size_bytes"`
	Encrypted       bool      `json:"encrypted"`
	Verified        bool      `json:"verified"`
	RestoredFromID  string    `json:"restored_from_id,omitempty"`
	Status          string    `json:"status"`
	CreatedAt       time.Time `json:"created_at"`
}

// LoadBalancerConfig holds optional multi-server traffic distribution settings.
// CRITICAL RULE: Enabled MUST default to false.
type LoadBalancerConfig struct {
	Enabled         bool            `json:"enabled"`
	Strategy        string          `json:"strategy"` // weighted | capacity | connection | health
	SessionAffinity bool            `json:"session_affinity"`
	ExcludeUnhealthy bool           `json:"exclude_unhealthy"`
	Members         []LBMemberState `json:"members"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

type LBMemberState struct {
	ServerID      string  `json:"server_id"`
	Weight        int     `json:"weight"`
	Active        bool    `json:"active"`
	EffectivePct  float64 `json:"effective_percent"`
	ActiveConns   int     `json:"active_connections"`
	HealthScore   float64 `json:"health_score"`
	TrafficMbps   float64 `json:"traffic_mbps"`
}

// NodeMembershipState represents authenticated cluster membership lifecycle.
type NodeMembershipState string

const (
	MembershipPending  NodeMembershipState = "pending"
	MembershipJoining  NodeMembershipState = "joining"
	MembershipApproved NodeMembershipState = "approved"
	MembershipRevoked  NodeMembershipState = "revoked"
	MembershipRemoved  NodeMembershipState = "removed"
)

// ClusterNodeState is the unified authoritative node state shared by Cluster, Self-Healing, and LB.
// Unknown MUST NEVER be treated as Healthy.
type ClusterNodeState string

const (
	NodePending     ClusterNodeState = "pending"
	NodeJoining     ClusterNodeState = "joining"
	NodeHealthy     ClusterNodeState = "healthy"
	NodeDegraded    ClusterNodeState = "degraded"
	NodeUnreachable ClusterNodeState = "unreachable"
	NodeIsolated    ClusterNodeState = "isolated"
	NodeRecovering  ClusterNodeState = "recovering"
	NodeMaintenance ClusterNodeState = "maintenance"
	NodeRemoved     ClusterNodeState = "removed"
	NodeUnknown     ClusterNodeState = "unknown"
)

// ClusterState holds persistent single-controller cluster foundation state and fencing epoch.
type ClusterState struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	LeaderID       string    `json:"leader_id"`
	Epoch          uint64    `json:"epoch"`
	LeaseExpiresAt time.Time `json:"lease_expires_at"`
	Scope          string    `json:"scope"` // "single_controller" (multi-controller consensus not in Phase 1)
	UpdatedAt      time.Time `json:"updated_at"`
}

// EligibilityResult explains whether a node may receive new LB or failover traffic.
type EligibilityResult struct {
	Eligible bool     `json:"eligible"`
	Reasons  []string `json:"reasons,omitempty"`
}

// Shared Phase 1 infrastructure event names.
const (
	EventNodeHealthChanged        = "NodeHealthChanged"
	EventNodeDisconnected         = "NodeDisconnected"
	EventNodeRecovered            = "NodeRecovered"
	EventTunnelFailed             = "TunnelFailed"
	EventTunnelRecovered          = "TunnelRecovered"
	EventRecoveryStarted          = "RecoveryStarted"
	EventRecoveryCompleted        = "RecoveryCompleted"
	EventRecoveryFailed           = "RecoveryFailed"
	EventClusterMembershipChanged = "ClusterMembershipChanged"
	EventClusterLeaderChanged     = "ClusterLeaderChanged"
	EventNodeEligibilityChanged   = "NodeEligibilityChanged"
)

// Event represents an operational alert, recovery, failover, DNS switch, or security event.
type Event struct {
	ID             string          `json:"id"`
	Type           string          `json:"type"`
	Severity       string          `json:"severity"` // info | warning | error | critical
	Category       FailureCategory `json:"category,omitempty"`
	ServerID       string          `json:"server_id,omitempty"`
	TunnelID       string          `json:"tunnel_id,omitempty"`
	CorrelationID  string          `json:"correlation_id,omitempty"`
	IdempotencyKey string          `json:"idempotency_key,omitempty"`
	Message        string          `json:"message"`
	Details        string          `json:"details,omitempty"`
	Actor          string          `json:"actor"`
	Simulated      bool            `json:"simulated"`
	CreatedAt      time.Time       `json:"created_at"`
}

// EnrollmentToken is a short-lived one-time token for secure Agent mTLS enrollment.
type EnrollmentToken struct {
	TokenHash string     `json:"token_hash"`
	ServerID  string     `json:"server_id,omitempty"` // Pre-registered server ID to bind on enroll (prevents duplicates)
	Role      ServerRole `json:"role"`
	Label     string     `json:"label"`
	ExpiresAt time.Time  `json:"expires_at"`
	Used      bool       `json:"used"`
	UsedBy    string     `json:"used_by,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// IssuedCertificate tracks issued Agent certificates for revocation/CRL checks.
type IssuedCertificate struct {
	SerialNumber string    `json:"serial_number"`
	Fingerprint  string    `json:"fingerprint"`
	ServerID     string    `json:"server_id"`
	CommonName   string    `json:"common_name"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	Revoked      bool      `json:"revoked"`
	RevokedAt    time.Time `json:"revoked_at,omitempty"`
	RevokeReason string    `json:"revoke_reason,omitempty"`
}

// AuditLog records every automated and manual action without exposing secrets.
type AuditLog struct {
	ID        string    `json:"id"`
	Actor     string    `json:"actor"`
	Role      string    `json:"role"`
	Action    string    `json:"action"`
	Target    string    `json:"target"`
	Outcome   string    `json:"outcome"`
	Details   string    `json:"details,omitempty"`
	IP        string    `json:"ip,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Settings aggregates runtime configurable platform settings.
type Settings struct {
	MonitorNormalSec        int            `json:"monitor_normal_sec"`
	MonitorFastSec          int            `json:"monitor_fast_sec"`
	BackupRetention         int            `json:"backup_retention"`
	RateLimitPerMin         int            `json:"rate_limit_per_min"`
	DiscoverExternalTunnels bool           `json:"discover_external_tunnels"`
	DCBillingAlertEnabled   bool           `json:"dc_billing_alert_enabled"`
	SelectedXUIInbounds     []string       `json:"selected_xui_inbounds,omitempty"`
	Failover                FailoverPolicy `json:"failover"`
	Recovery                RecoveryPolicy `json:"recovery"`
}

// TrafficSplitRule binds a user group, subnet, or weight share to a specific tunnel path.
type TrafficSplitRule struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Match    string `json:"match"`     // CIDR, user group label, or "all"
	TunnelID string `json:"tunnel_id"` // Target tunnel ID
	Weight   int    `json:"weight"`    // 1..100
	Enabled  bool   `json:"enabled"`
}

// TrafficSplitConfig enables optional multi-tunnel traffic separation with stable flow affinity.
// MUST remain disabled by default.
type TrafficSplitConfig struct {
	Enabled         bool               `json:"enabled"`
	AffinityMode    string             `json:"affinity_mode"` // flow_hash | subnet | group
	AutoExcludeDown bool               `json:"auto_exclude_down"`
	Rules           []TrafficSplitRule `json:"rules,omitempty"`
	ActiveShares    map[string]float64 `json:"active_shares,omitempty"`
	DataPlaneStatus string             `json:"data_plane_status,omitempty"`
	AppliedAt       string             `json:"applied_at,omitempty"`
}

// TrafficRecord stores measured payload, tunnel raw bytes, and optional datacenter billed traffic
// for a server (and optionally a specific tunnel) so encapsulation overhead and inflated datacenter
// billing multipliers are visible.
type TrafficRecord struct {
	ID                 string    `json:"id"`
	ServerID           string    `json:"server_id"`
	ServerName         string    `json:"server_name,omitempty"`
	TunnelID           string    `json:"tunnel_id,omitempty"`
	TunnelName         string    `json:"tunnel_name,omitempty"`
	Location           string    `json:"location,omitempty"`
	RealPayloadGB      float64   `json:"real_payload_gb"`
	TunnelRawGB        float64   `json:"tunnel_raw_gb"`
	DatacenterBilledGB float64   `json:"datacenter_billed_gb"`
	Notes              string    `json:"notes,omitempty"`
	RecordedAt         time.Time `json:"recorded_at"`
}

// TrafficAuditItem is the computed comparison row returned by /api/v1/traffic/audit.
type TrafficAuditItem struct {
	ServerID             string  `json:"server_id"`
	ServerName           string  `json:"server_name"`
	TunnelID             string  `json:"tunnel_id,omitempty"`
	TunnelName           string  `json:"tunnel_name,omitempty"`
	IP                   string  `json:"ip"`
	Location             string  `json:"location"`
	RealPayloadGB        float64 `json:"real_payload_gb"`
	TunnelRawGB          float64 `json:"tunnel_raw_gb"`
	OverheadGB           float64 `json:"overhead_gb"`
	OverheadPct          float64 `json:"overhead_pct"`
	DatacenterBilledGB   float64 `json:"datacenter_billed_gb"`
	BillingMultiplier    float64 `json:"billing_multiplier"`
	BillingMultiplierPct float64 `json:"billing_multiplier_pct"`
	MultiplierVerdict    string  `json:"multiplier_verdict,omitempty"` // no_multiplier | normal_overhead | high_multiplier | pending
	RatioAnomaly         bool    `json:"ratio_anomaly"`
	Notes                string  `json:"notes,omitempty"`
}

// TrafficAuditSummary aggregates cluster-wide real payload, tunnel overhead, and anomaly count.
type TrafficAuditSummary struct {
	Items               []TrafficAuditItem `json:"items"`
	TotalRealPayloadGB  float64            `json:"total_real_payload_gb"`
	TotalTunnelRawGB    float64            `json:"total_tunnel_raw_gb"`
	TotalOverheadGB     float64            `json:"total_overhead_gb"`
	TotalOverheadPct    float64            `json:"total_overhead_pct"`
	TotalBilledGB       float64            `json:"total_billed_gb"`
	AnomalyCount        int                `json:"anomaly_count"`
}

// TopologyGraph represents dynamic network topology for visualization.
type TopologyGraph struct {
	Nodes     []TopologyNode `json:"nodes"`
	Edges     []TopologyEdge `json:"edges"`
	UpdatedAt time.Time      `json:"updated_at"`
}

type TopologyNode struct {
	ID        string       `json:"id"`
	Name      string       `json:"name"`
	IP        string       `json:"ip"`
	Role      ServerRole   `json:"role"`
	Status    ServerStatus `json:"status"`
	Region    string       `json:"region"`
	LatencyMs float64      `json:"latency_ms"`
	CPUPct    float64      `json:"cpu_percent"`
	RAMPct    float64      `json:"ram_percent"`
	Simulated bool         `json:"simulated"`
}

type TopologyEdge struct {
	ID             string       `json:"id"`
	Source         string       `json:"source"`
	Target         string       `json:"target"`
	Name           string       `json:"name"`
	Type           TunnelType   `json:"type"`
	Status         TunnelStatus `json:"status"`
	IsPrimary      bool         `json:"is_primary"`
	IsBackup       bool         `json:"is_backup"`
	LatencyMs      float64      `json:"latency_ms"`
	PacketLossPct  float64      `json:"packet_loss_percent"`
	ThroughputMbps float64      `json:"throughput_mbps"`
	Score          float64      `json:"score"`
}

// DashboardSummary aggregates high-level real-time state.
type DashboardSummary struct {
	TotalServers     int                `json:"total_servers"`
	HealthyServers   int                `json:"healthy_servers"`
	FailedServers    int                `json:"failed_servers"`
	StandbyServers   int                `json:"standby_servers"`
	ActiveTunnels    int                `json:"active_tunnels"`
	DegradedTunnels  int                `json:"degraded_tunnels"`
	FailedTunnels    int                `json:"failed_tunnels"`
	TotalTrafficMbps float64            `json:"total_traffic_mbps"`
	AvgCPUPercent    float64            `json:"avg_cpu_percent"`
	AvgRAMPercent    float64            `json:"avg_ram_percent"`
	ActiveBackups    int                `json:"active_backups"`
	CloudflareRecords int               `json:"cloudflare_records"`
	LBEnabled        bool               `json:"lb_enabled"`
	SimulationMode   bool               `json:"simulation_mode"`
	LeaderID         string             `json:"leader_id"`
	MTLSActive       bool               `json:"mtls_active"`
	UpdatedAt        time.Time          `json:"updated_at"`
}

// AgentCommand represents an authorized, allowlisted command dispatched to an Agent.
type AgentCommand struct {
	ID        string            `json:"id"`
	ServerID  string            `json:"server_id"`
	Action    string            `json:"action"` // discover | restart_service | restart_tunnel | backup_snapshot | apply_route | verify_health
	Params    map[string]string `json:"params,omitempty"`
	Status    string            `json:"status"` // pending | running | succeeded | failed
	Result    string            `json:"result,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
	UpdatedAt time.Time         `json:"updated_at"`
}
