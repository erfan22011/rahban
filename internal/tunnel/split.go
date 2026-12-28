package tunnel

import (
	"fmt"
	"hash/fnv"
	"math"
	"sort"
	"strings"

	"sentinel/internal/models"
)

// ValidateConcurrentTunnel enforces unique outer transport ports (TunnelPort) per source server
// while explicitly ALLOWING identical config/inbound Ports so multiple standby tunnels can run
// concurrently and remain ready for instant self-healing failover.
func ValidateConcurrentTunnel(candidate *models.Tunnel, existing []*models.Tunnel) error {
	if candidate.TunnelPort < 0 || candidate.TunnelPort > 65535 {
		return fmt.Errorf("invalid tunnel_port %d (must be 1..65535)", candidate.TunnelPort)
	}
	if candidate.TunnelPort == 0 || candidate.Disabled {
		return nil
	}
	for _, t := range existing {
		if t.ID == candidate.ID || t.Disabled || t.TunnelPort == 0 {
			continue
		}
		if t.SourceServerID == candidate.SourceServerID && t.TunnelPort == candidate.TunnelPort {
			return fmt.Errorf("tunnel_port %d is already used by tunnel %s on server %s (use a different transport port; shared config ports are allowed)",
				candidate.TunnelPort, t.Name, t.SourceServerID)
		}
	}
	return nil
}

// SelectStandbyForTunnel picks the best healthy backup tunnel sharing the same FailoverGroup
// or identical config Ports on the same source server. Lower Priority wins, then higher ScorePath.
func SelectStandbyForTunnel(failed *models.Tunnel, all []*models.Tunnel) *models.Tunnel {
	var candidates []*models.Tunnel
	failedGroup := strings.TrimSpace(strings.ToLower(failed.FailoverGroup))
	failedPorts := strings.TrimSpace(failed.Ports)

	for _, t := range all {
		if t.ID == failed.ID || t.Disabled || t.Discovered || t.Status != models.TunnelHealthy {
			continue
		}
		if t.SourceServerID != failed.SourceServerID {
			continue
		}
		tGroup := strings.TrimSpace(strings.ToLower(t.FailoverGroup))
		tPorts := strings.TrimSpace(t.Ports)

		matchGroup := failedGroup != "" && tGroup == failedGroup
		matchPorts := failedGroup == "" && failedPorts != "" && tPorts == failedPorts
		if matchGroup || matchPorts {
			candidates = append(candidates, t)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Priority != candidates[j].Priority {
			return candidates[i].Priority < candidates[j].Priority
		}
		return ScorePath(candidates[i]) > ScorePath(candidates[j])
	})
	return candidates[0]
}

// ComputeSplitShares computes normalized traffic share percentages across healthy tunnels
// when optional multi-tunnel traffic splitting is enabled. Remains empty when disabled.
func ComputeSplitShares(cfg models.TrafficSplitConfig, tunnels []*models.Tunnel) models.TrafficSplitConfig {
	out := cfg
	out.ActiveShares = make(map[string]float64)
	if !out.Enabled {
		return out
	}
	tunByID := make(map[string]*models.Tunnel, len(tunnels))
	for _, t := range tunnels {
		tunByID[t.ID] = t
	}

	weights := make(map[string]int)
	total := 0
	for _, r := range out.Rules {
		if !r.Enabled || r.TunnelID == "" {
			continue
		}
		t, ok := tunByID[r.TunnelID]
		if !ok || t.Disabled {
			continue
		}
		if out.AutoExcludeDown && t.Status == models.TunnelDown {
			continue
		}
		w := r.Weight
		if w <= 0 {
			w = 1
		}
		weights[r.TunnelID] += w
		total += w
	}
	if total == 0 {
		return out
	}
	for tid, w := range weights {
		pct := (float64(w) / float64(total)) * 100.0
		out.ActiveShares[tid] = math.Round(pct*10) / 10
	}
	return out
}

// PickTunnelForFlow selects a tunnel deterministically for a given flow/user key using FNV-1a
// consistent hashing so an established session always stays on the same path.
func PickTunnelForFlow(cfg models.TrafficSplitConfig, flowKey string, tunnels []*models.Tunnel) string {
	if !cfg.Enabled || len(cfg.Rules) == 0 {
		return ""
	}
	computed := ComputeSplitShares(cfg, tunnels)
	if len(computed.ActiveShares) == 0 {
		return ""
	}
	type bucket struct {
		id  string
		pct float64
	}
	buckets := make([]bucket, 0, len(computed.ActiveShares))
	for id, pct := range computed.ActiveShares {
		buckets = append(buckets, bucket{id: id, pct: pct})
	}
	sort.Slice(buckets, func(i, j int) bool { return buckets[i].id < buckets[j].id })

	h := fnv.New32a()
	_, _ = h.Write([]byte(flowKey))
	pos := float64(h.Sum32()%10000) / 100.0 // 0.00 .. 99.99

	acc := 0.0
	for _, b := range buckets {
		acc += b.pct
		if pos < acc {
			return b.id
		}
	}
	return buckets[len(buckets)-1].id
}
