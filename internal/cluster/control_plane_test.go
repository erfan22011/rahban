package cluster

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"sentinel/internal/models"
)

func TestValidateNodeTransition(t *testing.T) {
	if err := ValidateNodeTransition(models.NodePending, models.NodeJoining); err != nil {
		t.Fatalf("expected pending->joining valid, got %v", err)
	}
	if err := ValidateNodeTransition(models.NodeJoining, models.NodeHealthy); err != nil {
		t.Fatalf("expected joining->healthy valid, got %v", err)
	}
	if err := ValidateNodeTransition(models.NodeHealthy, models.NodeMaintenance); err != nil {
		t.Fatalf("expected healthy->maintenance valid, got %v", err)
	}
	if err := ValidateNodeTransition(models.NodeRemoved, models.NodeHealthy); err == nil {
		t.Fatalf("expected removed->healthy to be rejected")
	}
	if err := ValidateNodeTransition(models.NodeIsolated, models.NodeHealthy); err == nil {
		t.Fatalf("expected isolated->healthy direct jump to be rejected")
	}
	if err := ValidateNodeTransition(models.NodeHealthy, ""); err == nil {
		t.Fatalf("expected empty target state to be rejected")
	}
}

func TestSyncNodeStateUnknownNeverHealthy(t *testing.T) {
	now := time.Now().UTC()
	s := &models.Server{
		ID:            "s1",
		Status:        models.StatusUnknown,
		LastHeartbeat: now,
	}
	if got := SyncNodeState(s, now, DefaultMaxHeartbeatAge); got != models.NodeUnknown {
		t.Fatalf("expected unknown, got %s", got)
	}
	s.Status = models.StatusHealthy
	s.LastHeartbeat = now.Add(-2 * time.Minute)
	if got := SyncNodeState(s, now, DefaultMaxHeartbeatAge); got != models.NodeUnreachable {
		t.Fatalf("expected unreachable on stale heartbeat, got %s", got)
	}
	s.MembershipState = models.MembershipRevoked
	if got := SyncNodeState(s, now, DefaultMaxHeartbeatAge); got != models.NodeIsolated {
		t.Fatalf("expected isolated on revoked membership, got %s", got)
	}
}

func TestEvaluateEligibility(t *testing.T) {
	now := time.Now().UTC()
	healthySrv := func() *models.Server {
		return &models.Server{
			ID:              "srv1",
			Status:          models.StatusHealthy,
			MembershipState: models.MembershipApproved,
			LastHeartbeat:   now.Add(-10 * time.Second),
			Metrics: models.ServerMetrics{
				ServiceHealthy: true,
				RecordedAt:     now.Add(-10 * time.Second),
			},
		}
	}

	if res := EvaluateEligibility(healthySrv(), nil, now, DefaultMaxHeartbeatAge); !res.Eligible {
		t.Fatalf("expected healthy approved node eligible, got reasons=%v", res.Reasons)
	}

	// Stale heartbeat
	s := healthySrv()
	s.LastHeartbeat = now.Add(-120 * time.Second)
	if res := EvaluateEligibility(s, nil, now, DefaultMaxHeartbeatAge); res.Eligible {
		t.Fatalf("stale heartbeat node must NOT be eligible")
	}

	// Maintenance
	s = healthySrv()
	s.Maintenance = true
	if res := EvaluateEligibility(s, nil, now, DefaultMaxHeartbeatAge); res.Eligible {
		t.Fatalf("maintenance node must NOT be eligible")
	}

	// Isolated
	s = healthySrv()
	s.Isolated = true
	if res := EvaluateEligibility(s, nil, now, DefaultMaxHeartbeatAge); res.Eligible {
		t.Fatalf("isolated node must NOT be eligible")
	}

	// Revoked membership
	s = healthySrv()
	s.MembershipState = models.MembershipRevoked
	if res := EvaluateEligibility(s, nil, now, DefaultMaxHeartbeatAge); res.Eligible {
		t.Fatalf("revoked node must NOT be eligible")
	}

	// All managed tunnels down
	tuns := []*models.Tunnel{{
		ID: "t1", SourceServerID: "srv1", Status: models.TunnelDown,
	}}
	if res := EvaluateEligibility(healthySrv(), tuns, now, DefaultMaxHeartbeatAge); res.Eligible {
		t.Fatalf("node with all required managed tunnels down must NOT be eligible")
	}

	// Discovered tunnel down should NOT block eligibility
	discTuns := []*models.Tunnel{{
		ID: "t2", SourceServerID: "srv1", Status: models.TunnelDown, Discovered: true,
	}}
	if res := EvaluateEligibility(healthySrv(), discTuns, now, DefaultMaxHeartbeatAge); !res.Eligible {
		t.Fatalf("discovered down tunnel must NOT block node eligibility, got %v", res.Reasons)
	}
}

func TestCanAutoHeal(t *testing.T) {
	now := time.Now().UTC()
	s := &models.Server{
		ID:              "srv1",
		MembershipState: models.MembershipApproved,
		LastHeartbeat:   now,
	}
	if ok, r := CanAutoHeal(s, now, DefaultMaxHeartbeatAge); !ok {
		t.Fatalf("expected heal allowed, got %s", r)
	}
	s.Maintenance = true
	if ok, _ := CanAutoHeal(s, now, DefaultMaxHeartbeatAge); ok {
		t.Fatalf("maintenance node must NOT be auto-healed")
	}
	s.Maintenance = false
	s.Isolated = true
	if ok, _ := CanAutoHeal(s, now, DefaultMaxHeartbeatAge); ok {
		t.Fatalf("isolated node must NOT be auto-healed")
	}
}

func TestEventDeduplicatorBoundedAndConcurrent(t *testing.T) {
	d := NewEventDeduplicator(5)
	if !d.MarkAndCheck("e1") {
		t.Fatalf("first e1 should be accepted")
	}
	if d.MarkAndCheck("e1") {
		t.Fatalf("duplicate e1 should be rejected")
	}
	for i := 2; i <= 7; i++ {
		d.MarkAndCheck(fmt.Sprintf("e%d", i))
	}
	// e1 evicted after ring capacity 5
	if !d.MarkAndCheck("e1") {
		t.Fatalf("evicted e1 should be accepted again")
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				d.MarkAndCheck(fmt.Sprintf("g%d-e%d", id, i%10))
			}
		}(g)
	}
	wg.Wait()
}
