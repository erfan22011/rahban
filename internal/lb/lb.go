package lb

import (
	"math"
	"time"

	"sentinel/internal/models"
)

// Manager implements optional multi-server traffic distribution.
// CRITICAL RULE: Enabled MUST default to false. Single active primary + automatic standby
// failover remains the default architecture.
type Manager struct{}

func NewManager() *Manager {
	return &Manager{}
}

// ComputeDistribution recalculates effective traffic ratios across healthy servers.
// Unhealthy servers are automatically excluded when ExcludeUnhealthy is true.
func (m *Manager) ComputeDistribution(cfg models.LoadBalancerConfig, servers []*models.Server) models.LoadBalancerConfig {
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
		healthy := s.Status == models.StatusHealthy || s.Status == models.StatusStandby || s.Status == models.StatusFailoverActive
		healthScore := math.Max(0, 100-s.Metrics.CPUPercent*0.4-s.Metrics.RAMPercent*0.3-s.Metrics.PacketLossPercent*2)
		active := healthy || !cfg.ExcludeUnhealthy

		var score float64
		if cfg.Enabled && active {
			switch cfg.Strategy {
			case "capacity":
				free := math.Max(5, 100-(s.Metrics.CPUPercent*0.6+s.Metrics.RAMPercent*0.4))
				score = free * float64(w) / 100
			case "connection":
				score = float64(w) / math.Max(1, float64(s.Metrics.ActiveConnections+1)/50)
			case "health":
				score = math.Max(1, healthScore) * float64(w) / 100
			default: // weighted
				score = float64(w)
			}
			totalScore += score
		}

		members = append(members, models.LBMemberState{
			ServerID:    s.ID,
			Weight:      w,
			Active:      active,
			ActiveConns: s.Metrics.ActiveConnections,
			HealthScore: math.Round(healthScore*10) / 10,
			TrafficMbps: math.Round((s.Metrics.RxMbps+s.Metrics.TxMbps)*10) / 10,
		})
		_ = score
	}

	if cfg.Enabled && totalScore > 0 {
		for i := range members {
			if !members[i].Active {
				members[i].EffectivePct = 0
				continue
			}
			s := srvMap[members[i].ServerID]
			var score float64
			switch cfg.Strategy {
			case "capacity":
				free := math.Max(5, 100-(s.Metrics.CPUPercent*0.6+s.Metrics.RAMPercent*0.4))
				score = free * float64(members[i].Weight) / 100
			case "connection":
				score = float64(members[i].Weight) / math.Max(1, float64(s.Metrics.ActiveConnections+1)/50)
			case "health":
				score = math.Max(1, members[i].HealthScore) * float64(members[i].Weight) / 100
			default:
				score = float64(members[i].Weight)
			}
			members[i].EffectivePct = math.Round((score/totalScore)*1000) / 10
		}
	}

	cfg.Members = members
	cfg.UpdatedAt = time.Now().UTC()
	return cfg
}
