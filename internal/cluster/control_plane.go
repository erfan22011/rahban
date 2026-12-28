package cluster

import (
	"fmt"
	"sync"
	"time"

	"sentinel/internal/models"
)

const DefaultMaxHeartbeatAge = 90 * time.Second

// validTransitions constrains shared node state transitions so invalid jumps cannot occur.
var validTransitions = map[models.ClusterNodeState]map[models.ClusterNodeState]bool{
	models.NodeUnknown: {
		models.NodePending: true, models.NodeJoining: true, models.NodeHealthy: true,
		models.NodeDegraded: true, models.NodeUnreachable: true, models.NodeIsolated: true,
		models.NodeRecovering: true, models.NodeMaintenance: true, models.NodeRemoved: true,
	},
	models.NodePending: {
		models.NodeJoining: true, models.NodeHealthy: true, models.NodeIsolated: true,
		models.NodeMaintenance: true, models.NodeRemoved: true, models.NodeUnknown: true,
	},
	models.NodeJoining: {
		models.NodeHealthy: true, models.NodeDegraded: true, models.NodeUnreachable: true,
		models.NodeIsolated: true, models.NodeMaintenance: true, models.NodeRemoved: true, models.NodeUnknown: true,
	},
	models.NodeHealthy: {
		models.NodeDegraded: true, models.NodeUnreachable: true, models.NodeIsolated: true,
		models.NodeRecovering: true, models.NodeMaintenance: true, models.NodeRemoved: true, models.NodeUnknown: true,
	},
	models.NodeDegraded: {
		models.NodeHealthy: true, models.NodeUnreachable: true, models.NodeIsolated: true,
		models.NodeRecovering: true, models.NodeMaintenance: true, models.NodeRemoved: true, models.NodeUnknown: true,
	},
	models.NodeUnreachable: {
		models.NodeRecovering: true, models.NodeHealthy: true, models.NodeDegraded: true,
		models.NodeIsolated: true, models.NodeMaintenance: true, models.NodeRemoved: true, models.NodeUnknown: true,
	},
	models.NodeIsolated: {
		models.NodeRecovering: true, models.NodeMaintenance: true, models.NodeRemoved: true, models.NodeUnknown: true,
	},
	models.NodeRecovering: {
		models.NodeHealthy: true, models.NodeDegraded: true, models.NodeUnreachable: true,
		models.NodeIsolated: true, models.NodeMaintenance: true, models.NodeRemoved: true, models.NodeUnknown: true,
	},
	models.NodeMaintenance: {
		models.NodeUnknown: true, models.NodeRecovering: true, models.NodeHealthy: true,
		models.NodeIsolated: true, models.NodeRemoved: true,
	},
	models.NodeRemoved: {}, // Terminal state; requires explicit re-enrollment.
}

// ValidateNodeTransition verifies whether moving a node from one shared state to another is legal.
func ValidateNodeTransition(from, to models.ClusterNodeState) error {
	if from == "" {
		from = models.NodeUnknown
	}
	if to == "" {
		return fmt.Errorf("target node state cannot be empty")
	}
	if from == to {
		return nil
	}
	allowed, ok := validTransitions[from]
	if !ok || !allowed[to] {
		return fmt.Errorf("invalid node state transition: %s -> %s", from, to)
	}
	return nil
}

// SyncNodeState derives the authoritative ClusterNodeState from a Server's current status and flags.
// Unknown is never mapped to Healthy.
func SyncNodeState(s *models.Server, now time.Time, maxAge time.Duration) models.ClusterNodeState {
	if s == nil {
		return models.NodeUnknown
	}
	if maxAge <= 0 {
		maxAge = DefaultMaxHeartbeatAge
	}
	if s.MembershipState == models.MembershipRemoved {
		return models.NodeRemoved
	}
	if s.MembershipState == models.MembershipPending {
		return models.NodePending
	}
	if s.MembershipState == models.MembershipJoining {
		return models.NodeJoining
	}
	if s.MembershipState == models.MembershipRevoked || s.Isolated {
		return models.NodeIsolated
	}
	if s.Maintenance {
		return models.NodeMaintenance
	}
	if !s.Simulated && (s.LastHeartbeat.IsZero() || now.Sub(s.LastHeartbeat) > maxAge) {
		return models.NodeUnreachable
	}
	switch s.Status {
	case models.StatusHealthy, models.StatusStandby, models.StatusFailoverActive:
		return models.NodeHealthy
	case models.StatusDegraded, models.StatusSuspect:
		return models.NodeDegraded
	case models.StatusRecovering:
		return models.NodeRecovering
	case models.StatusFailed:
		return models.NodeUnreachable
	default:
		return models.NodeUnknown
	}
}

// EvaluateEligibility is the single authoritative check determining whether a node may receive
// NEW Load Balancer or failover traffic.
func EvaluateEligibility(s *models.Server, tunnels []*models.Tunnel, now time.Time, maxAge time.Duration) models.EligibilityResult {
	res := models.EligibilityResult{Eligible: true}
	deny := func(reason string) {
		res.Eligible = false
		res.Reasons = append(res.Reasons, reason)
	}
	if s == nil {
		deny("node_nil")
		return res
	}
	if maxAge <= 0 {
		maxAge = DefaultMaxHeartbeatAge
	}
	// Backwards-compatible: empty MembershipState on legacy single-controller nodes defaults to approved.
	switch s.MembershipState {
	case "", models.MembershipApproved:
	case models.MembershipPending:
		deny("membership_pending")
	case models.MembershipJoining:
		deny("membership_joining")
	case models.MembershipRevoked:
		deny("membership_revoked")
	case models.MembershipRemoved:
		deny("membership_removed")
	default:
		deny("membership_invalid")
	}
	if s.Isolated {
		deny("node_isolated")
	}
	if s.Maintenance {
		deny("node_maintenance")
	}
	if !s.Simulated {
		if s.LastHeartbeat.IsZero() {
			deny("heartbeat_missing")
		} else if now.Sub(s.LastHeartbeat) > maxAge {
			deny("heartbeat_stale")
		}
	}
	switch s.Status {
	case models.StatusHealthy, models.StatusStandby, models.StatusFailoverActive:
	case models.StatusUnknown:
		deny("health_unknown")
	default:
		deny("status_" + string(s.Status))
	}
	if !s.Simulated && s.Metrics.RecordedAt.IsZero() {
		deny("health_unverified")
	} else if !s.Simulated && now.Sub(s.Metrics.RecordedAt) > maxAge*2 {
		deny("metrics_stale")
	}
	if !s.Simulated && !s.Metrics.RecordedAt.IsZero() && !s.Metrics.ServiceHealthy {
		deny("service_unhealthy")
	}
	// If this node has managed non-disabled tunnels, at least one must NOT be down.
	if len(tunnels) > 0 {
		managedCount := 0
		upCount := 0
		for _, t := range tunnels {
			if t.Discovered || t.Disabled {
				continue
			}
			if t.SourceServerID == s.ID || t.TargetServerID == s.ID {
				managedCount++
				if t.Status == models.TunnelHealthy || t.Status == models.TunnelDegraded {
					upCount++
				}
			}
		}
		if managedCount > 0 && upCount == 0 {
			deny("required_tunnels_down")
		}
	}
	return res
}

// CanAutoHeal enforces that Self-Healing never repairs maintenance, isolated, removed,
// revoked, manually paused, or stale-heartbeat nodes.
func CanAutoHeal(s *models.Server, now time.Time, maxAge time.Duration) (bool, string) {
	if s == nil {
		return false, "node_nil"
	}
	if maxAge <= 0 {
		maxAge = DefaultMaxHeartbeatAge
	}
	if s.AutoHealDisabled {
		return false, "auto_heal_disabled"
	}
	if s.Maintenance {
		return false, "node_maintenance"
	}
	if s.Isolated {
		return false, "node_isolated"
	}
	if s.MembershipState == models.MembershipRemoved {
		return false, "membership_removed"
	}
	if s.MembershipState == models.MembershipRevoked {
		return false, "membership_revoked"
	}
	if !s.Simulated && (s.LastHeartbeat.IsZero() || now.Sub(s.LastHeartbeat) > maxAge) {
		return false, "heartbeat_stale"
	}
	return true, ""
}

// EventDeduplicator is a bounded, concurrency-safe idempotency filter for shared infrastructure events.
type EventDeduplicator struct {
	mu      sync.Mutex
	maxSize int
	seen    map[string]struct{}
	order   []string
}

func NewEventDeduplicator(maxSize int) *EventDeduplicator {
	if maxSize <= 0 {
		maxSize = 512
	}
	return &EventDeduplicator{
		maxSize: maxSize,
		seen:    make(map[string]struct{}, maxSize),
		order:   make([]string, 0, maxSize),
	}
}

// MarkAndCheck returns true if key was newly accepted, false if it is a duplicate.
func (d *EventDeduplicator) MarkAndCheck(key string) bool {
	if key == "" {
		return true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, dup := d.seen[key]; dup {
		return false
	}
	if len(d.order) >= d.maxSize {
		oldest := d.order[0]
		d.order = d.order[1:]
		delete(d.seen, oldest)
	}
	d.seen[key] = struct{}{}
	d.order = append(d.order, key)
	return true
}
