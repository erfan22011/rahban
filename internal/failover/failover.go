package failover

import (
	"sort"
	"time"

	"sentinel/internal/models"
)

// Decision represents an actionable failover decision produced after multi-check verification.
type Decision struct {
	ShouldFailover bool
	FailedServerID string
	TargetServerID string
	Reason         string
}

// Engine implements intelligent failover with multi-check verification,
// hysteresis, cooldown periods, and recovery thresholds to avoid flapping.
type Engine struct{}

func NewEngine() *Engine {
	return &Engine{}
}

// EvaluateServerHealth strictly avoids trusting ICMP alone.
// A server is only considered healthy when heartbeat, service, and tunnel checks pass
// within latency and packet-loss thresholds.
func (e *Engine) EvaluateServerHealth(s *models.Server, policy models.FailoverPolicy) bool {
	if !s.LastHeartbeat.IsZero() && time.Since(s.LastHeartbeat) > 90*time.Second {
		return false
	}
	if s.Metrics.RecordedAt.IsZero() {
		// UNKNOWN / missing metrics must NEVER be treated as healthy.
		return false
	}
	if !s.Metrics.ServiceHealthy {
		return false
	}
	if !s.Metrics.TunnelHealthy && s.Role != models.RoleStandby {
		return false
	}
	if policy.MaxLatencyMs > 0 && s.Metrics.LatencyMs > policy.MaxLatencyMs {
		return false
	}
	if policy.MaxPacketLossPct > 0 && s.Metrics.PacketLossPercent > policy.MaxPacketLossPct {
		return false
	}
	return true
}

// Step updates the server state machine and returns a failover Decision if triggered.
func (e *Engine) Step(s *models.Server, candidates []*models.Server, policy models.FailoverPolicy) Decision {
	if !policy.Enabled {
		return Decision{}
	}
	// Newly registered/enrolled servers with no Agent heartbeat yet must remain StatusUnknown,
	// NEVER flip to StatusFailed or trigger failover against healthy nodes.
	// Servers that HAVE previously sent a heartbeat (!s.LastHeartbeat.IsZero()) MUST failover when they go offline.
	if s.Status == models.StatusUnknown && s.LastHeartbeat.IsZero() && s.Metrics.RecordedAt.IsZero() {
		return Decision{}
	}
	now := time.Now().UTC()
	healthy := e.EvaluateServerHealth(s, policy)

	minChecks := policy.MinIndependentChecks
	if minChecks < 2 {
		minChecks = 2
	}
	recoveryThr := policy.RecoveryThreshold
	if recoveryThr < 2 {
		recoveryThr = 2
	}
	cooldown := time.Duration(policy.CooldownSec) * time.Second

	if !healthy {
		s.SuccessCount = 0
		s.FailCount++
		if s.Status == models.StatusHealthy || s.Status == models.StatusFailoverActive {
			s.Status = models.StatusSuspect
			s.LastStateChange = now
		}
		if s.FailCount >= minChecks {
			wasActive := s.Role == models.RolePrimary || s.Role == models.RoleEdge || s.Status == models.StatusFailoverActive || s.Status == models.StatusSuspect
			s.Status = models.StatusFailed
			s.LastStateChange = now
			// Respect cooldown to avoid flapping between servers.
			if !s.LastFailoverAt.IsZero() && now.Sub(s.LastFailoverAt) < cooldown {
				return Decision{}
			}
			// Trigger replacement failover for primary, edge, or promoted failover_active nodes.
			if wasActive {
				target := e.SelectReplacement(s.ID, candidates)
				if target != nil {
					s.LastFailoverAt = now
					return Decision{
						ShouldFailover: true,
						FailedServerID: s.ID,
						TargetServerID: target.ID,
						Reason:         "verified multi-check failure exceeded threshold",
					}
				}
			}
		}
		return Decision{}
	}

	// Healthy check path: recovered servers return to standby FIRST before production traffic.
	s.FailCount = 0
	s.SuccessCount++
	switch s.Status {
	case models.StatusSuspect:
		s.Status = models.StatusHealthy
		s.LastStateChange = now
	case models.StatusFailed, models.StatusRecovering:
		if s.SuccessCount >= recoveryThr {
			s.Status = models.StatusStandby
			s.LastStateChange = now
		}
	case models.StatusStandby:
		if s.SuccessCount >= recoveryThr*2 && s.Role == models.RolePrimary {
			s.Status = models.StatusHealthy
			s.LastStateChange = now
		}
	}
	return Decision{}
}

// SelectReplacement chooses the best healthy standby/edge replacement based on capacity and latency.
func (e *Engine) SelectReplacement(excludeID string, servers []*models.Server) *models.Server {
	var pool []*models.Server
	for _, s := range servers {
		if s.ID == excludeID {
			continue
		}
		if s.Status == models.StatusHealthy || s.Status == models.StatusStandby {
			if s.Metrics.ServiceHealthy {
				pool = append(pool, s)
			}
		}
	}
	if len(pool) == 0 {
		return nil
	}
	sort.Slice(pool, func(i, j int) bool {
		scoreI := (100 - pool[i].Metrics.CPUPercent)*0.4 + (100 - pool[i].Metrics.RAMPercent)*0.3 - pool[i].Metrics.LatencyMs*0.3
		scoreJ := (100 - pool[j].Metrics.CPUPercent)*0.4 + (100 - pool[j].Metrics.RAMPercent)*0.3 - pool[j].Metrics.LatencyMs*0.3
		return scoreI > scoreJ
	})
	return pool[0]
}
