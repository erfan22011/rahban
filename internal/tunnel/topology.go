package tunnel

import (
	"math"
	"sort"
	"time"

	"sentinel/internal/models"
)

// ScorePath evaluates tunnel path quality (0-100, higher is better).
// Takes into account latency, packet loss, jitter, stability, and operational status.
func ScorePath(t *models.Tunnel) float64 {
	if t.Status == models.TunnelDown {
		return 0
	}
	if t.Status == models.TunnelUnknown {
		return 25
	}
	score := 100.0
	score -= math.Min(40, t.LatencyMs*0.18)
	score -= math.Min(35, t.PacketLossPct*2.5)
	score -= math.Min(15, t.JitterMs*0.5)
	if t.StabilityScore > 0 {
		score = score*0.75 + t.StabilityScore*0.25
	}
	if t.Status == models.TunnelDegraded {
		score *= 0.65
	}
	if score < 0 {
		score = 0
	}
	return math.Round(score*10) / 10
}

// BuildTopology constructs a dynamic graph of servers and tunnel paths.
func BuildTopology(servers []*models.Server, tunnels []*models.Tunnel) models.TopologyGraph {
	nodes := make([]models.TopologyNode, 0, len(servers))
	for _, s := range servers {
		nodes = append(nodes, models.TopologyNode{
			ID:        s.ID,
			Name:      s.Name,
			IP:        s.IP,
			Role:      s.Role,
			Status:    s.Status,
			Region:    s.Region,
			LatencyMs: s.Metrics.LatencyMs,
			CPUPct:    s.Metrics.CPUPercent,
			RAMPct:    s.Metrics.RAMPercent,
			Simulated: s.Simulated,
		})
	}
	edges := make([]models.TopologyEdge, 0, len(tunnels))
	for _, t := range tunnels {
		sc := ScorePath(t)
		t.Score = sc
		edges = append(edges, models.TopologyEdge{
			ID:             t.ID,
			Source:         t.SourceServerID,
			Target:         t.TargetServerID,
			Name:           t.Name,
			Type:           t.Type,
			Status:         t.Status,
			IsPrimary:      t.IsPrimary,
			IsBackup:       t.IsBackup,
			LatencyMs:      t.LatencyMs,
			PacketLossPct:  t.PacketLossPct,
			ThroughputMbps: t.ThroughputMbps,
			Score:          sc,
		})
	}
	return models.TopologyGraph{
		Nodes:     nodes,
		Edges:     edges,
		UpdatedAt: time.Now().UTC(),
	}
}

// RecommendBestTunnel picks the highest-scoring healthy alternative tunnel between two servers.
// Returns nil if no clearly better route exists (prevents route oscillation).
func RecommendBestTunnel(tunnels []*models.Tunnel, sourceID, targetID string) *models.Tunnel {
	var candidates []*models.Tunnel
	for _, t := range tunnels {
		if t.SourceServerID == sourceID && t.TargetServerID == targetID && t.Status == models.TunnelHealthy {
			cp := *t
			cp.Score = ScorePath(&cp)
			candidates = append(candidates, &cp)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].Score > candidates[j].Score
	})
	return candidates[0]
}
