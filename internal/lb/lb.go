package lb

import (
	"math"
	"time"

	"sentinel/internal/cluster"
	"sentinel/internal/models"
)

// Manager implements optional multi-server traffic distribution.
// CRITICAL RULE: Enabled MUST default to false. Single active primary + automatic standby
// failover remains the default architecture.
type Manager struct{}

func NewManager() *Manager {
	return &Manager{}
}

func memberScore(strategy string, weight int, healthScore float64, s *models.Server) float64 {
	switch strategy {
	case "capacity":
		free := math.Max(5, 100-(s.Metrics.CPUPercent*0.6+s.Metrics.RAMPercent*0.4))
		return free * float64(weight) / 100
	case "connection":
		return float64(weight) / math.Max(1, float64(s.Metrics.ActiveConnections+1)/50)
	case "health":
		return math.Max(1, healthScore) * float64(weight) / 100
	default: // weighted
		return float64(weight)
	}
}

// ComputeDistribution preserves backward compatibility by delegating to ComputeDistributionWithTunnels.
func (m *Manager) ComputeDistribution(cfg models.LoadBalancerConfig, servers []*models.Server) models.LoadBalancerConfig {
	return m.ComputeDistributionWithTunnels(cfg, servers, nil)
}

// ComputeDistributionWithTunnels recalculates effective traffic ratios using the authoritative
// cluster.EvaluateEligibility check INCLUDING real managed tunnel health.
// Uneligible nodes (stale, isolated, maintenance, revoked, removed, unhealthy, or all required
// tunnels down) NEVER receive new traffic.
func (m *Manager) ComputeDistributionWithTunnels(cfg models.LoadBalancerConfig, servers []*models.Server, tunnels []*models.Tunnel) models.LoadBalancerConfig {
	now := time.Now().UTC()
	srvMap := make(map[string]*models.Server, len(servers))
	for _, s := range servers {
		srvMap[s.ID] = s
	}

	// Preserve existing weights if already configured.
	weightMap := make(map[string]int, len(cfg.Members))
	for _, mem := range cfg.Members {
		weightMap[mem.ServerID] = mem.Weight
	}

	members := make([]models.LBMemberState, 0, len(servers))
	totalScore := 0.0

	for _, s := range servers {
		w := weightMap[s.ID]
		if w <= 0 {
			w = 100
		}
		elig := cluster.EvaluateEligibility(s, tunnels, now, cluster.DefaultMaxHeartbeatAge)
		healthScore := math.Max(0, 100-s.Metrics.CPUPercent*0.4-s.Metrics.RAMPercent*0.3-s.Metrics.PacketLossPercent*2)
		// Authoritative gating: only fully eligible nodes may receive new LB traffic.
		active := elig.Eligible

		if cfg.Enabled && active {
			totalScore += memberScore(cfg.Strategy, w, healthScore, s)
		}

		members = append(members, models.LBMemberState{
			ServerID:    s.ID,
			Weight:      w,
			Active:      active,
			ActiveConns: s.Metrics.ActiveConnections,
			HealthScore: math.Round(healthScore*10) / 10,
			TrafficMbps: math.Round((s.Metrics.RxMbps+s.Metrics.TxMbps)*10) / 10,
		})
	}

	if cfg.Enabled && totalScore > 0 {
		for i := range members {
			if !members[i].Active {
				members[i].EffectivePct = 0
				continue
			}
			s := srvMap[members[i].ServerID]
			score := memberScore(cfg.Strategy, members[i].Weight, members[i].HealthScore, s)
			members[i].EffectivePct = math.Round((score/totalScore)*1000) / 10
		}
	}

	cfg.Members = members
	cfg.UpdatedAt = now
	return cfg
}
