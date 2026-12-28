package cluster

import (
	"testing"
	"time"

	"sentinel/internal/models"
)

func TestEvaluateEligibilityBlocksWhenAllManagedTunnelsDown(t *testing.T) {
	now := time.Now().UTC()
	s := &models.Server{
		ID:              "srv-a",
		Status:          models.StatusHealthy,
		MembershipState: models.MembershipApproved,
		LastHeartbeat:   now.Add(-5 * time.Second),
		Metrics: models.ServerMetrics{
			ServiceHealthy: true,
			RecordedAt:     now.Add(-5 * time.Second),
		},
	}
	// With nil tunnels, node looks eligible.
	if !EvaluateEligibility(s, nil, now, DefaultMaxHeartbeatAge).Eligible {
		t.Fatalf("expected node eligible when tunnels list is nil")
	}
	// With real managed tunnels all down, node MUST be blocked.
	tuns := []*models.Tunnel{
		{ID: "t1", SourceServerID: "srv-a", Status: models.TunnelDown, Discovered: false, Disabled: false},
	}
	res := EvaluateEligibility(s, tuns, now, DefaultMaxHeartbeatAge)
	if res.Eligible {
		t.Fatalf("expected node blocked when all managed tunnels are down")
	}
	found := false
	for _, r := range res.Reasons {
		if r == "required_tunnels_down" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected reason required_tunnels_down, got %v", res.Reasons)
	}
}

func TestEvaluateEligibilityAllowsHealthyTunnelAlongsideDownTunnel(t *testing.T) {
	now := time.Now().UTC()
	s := &models.Server{
		ID:              "srv-b",
		Status:          models.StatusHealthy,
		MembershipState: models.MembershipApproved,
		LastHeartbeat:   now.Add(-5 * time.Second),
		Metrics: models.ServerMetrics{
			ServiceHealthy: true,
			RecordedAt:     now.Add(-5 * time.Second),
		},
	}
	tuns := []*models.Tunnel{
		{ID: "t1", SourceServerID: "srv-b", Status: models.TunnelDown},
		{ID: "t2", SourceServerID: "srv-b", Status: models.TunnelHealthy},
	}
	if res := EvaluateEligibility(s, tuns, now, DefaultMaxHeartbeatAge); !res.Eligible {
		t.Fatalf("expected node eligible with one healthy managed tunnel, got %v", res.Reasons)
	}
}
