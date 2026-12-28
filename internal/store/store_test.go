package store

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"sentinel/internal/models"
)

func TestStoreDeepCopyImmutability(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	srv := &models.Server{
		ID:         "srv1",
		Name:       "Node-1",
		Interfaces: []models.NetInterface{{Name: "eth0", IPs: []string{"1.2.3.4"}}},
		Tags:       []string{"prod"},
	}
	if err := st.UpsertServer(srv); err != nil {
		t.Fatalf("UpsertServer: %v", err)
	}
	srv.Interfaces[0].IPs[0] = "MUTATED"
	srv.Tags[0] = "MUTATED"
	got, _ := st.GetServer("srv1")
	if got.Interfaces[0].IPs[0] != "1.2.3.4" || got.Tags[0] != "prod" {
		t.Fatalf("server internal slices were mutated via caller alias: %+v", got)
	}

	// TrafficSplit write/read isolation
	inSplit := models.TrafficSplitConfig{
		Enabled:      true,
		AffinityMode: "flow_hash",
		Rules:        []models.TrafficSplitRule{{ID: "r1", Name: "G1", TunnelID: "t1", Weight: 50, Enabled: true}},
		ActiveShares: map[string]float64{"t1": 100},
	}
	if err := st.SaveTrafficSplit(inSplit); err != nil {
		t.Fatalf("SaveTrafficSplit: %v", err)
	}
	inSplit.ActiveShares["t1"] = 0
	inSplit.Rules[0].Weight = 1
	gotSplit := st.GetTrafficSplit()
	if gotSplit.ActiveShares["t1"] != 100 || gotSplit.Rules[0].Weight != 50 {
		t.Fatalf("traffic split mutated via caller alias: %+v", gotSplit)
	}
}

func TestStoreCancelPendingCommandsAndPruning(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	now := time.Now().UTC()
	_ = st.UpsertCommand(&models.AgentCommand{ID: "c1", ServerID: "srv-rev", Action: "tunnel_create", Status: "pending", CreatedAt: now, UpdatedAt: now})
	_ = st.UpsertCommand(&models.AgentCommand{ID: "c2", ServerID: "srv-rev", Action: "tunnel_update", Status: "dispatched", CreatedAt: now, UpdatedAt: now})
	_ = st.UpsertCommand(&models.AgentCommand{ID: "c3", ServerID: "srv-ok", Action: "tunnel_create", Status: "pending", CreatedAt: now, UpdatedAt: now})

	cancelled := st.CancelPendingCommandsForServer("srv-rev", "cancelled: node revoked")
	if cancelled != 2 {
		t.Fatalf("expected 2 cancelled commands, got %d", cancelled)
	}
	if c3, ok := st.GetCommand("c3"); !ok || c3.Status != "pending" {
		t.Fatalf("unrelated server command should stay pending")
	}

	// Verify terminal command pruning keeps map bounded.
	for i := 0; i < 270; i++ {
		_ = st.UpsertCommand(&models.AgentCommand{
			ID:        fmt.Sprintf("done_%d", i),
			ServerID:  "srv-ok",
			Action:    "verify_health",
			Status:    "succeeded",
			CreatedAt: now.Add(time.Duration(i) * time.Second),
			UpdatedAt: now.Add(time.Duration(i) * time.Second),
		})
	}
	all := st.ListCommands(500)
	if len(all) > 250 {
		t.Fatalf("expected commands pruned to <= 250, got %d", len(all))
	}
}

func TestStoreClusterPersistenceAcrossReload(t *testing.T) {
	dir := t.TempDir()
	st1, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore 1: %v", err)
	}
	cl := models.ClusterState{ID: "default", Name: "prod-cl", LeaderID: "ctrl-1", Epoch: 7, Scope: "single_controller"}
	if err := st1.SaveCluster(cl); err != nil {
		t.Fatalf("SaveCluster: %v", err)
	}
	st2, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore 2: %v", err)
	}
	got := st2.GetCluster()
	if got.Epoch != 7 || got.Name != "prod-cl" || got.Scope != "single_controller" {
		t.Fatalf("unexpected cluster after reload: %+v", got)
	}
}

func TestStorePrunesOrphanedSecretsWhenFinalEntityDeleted(t *testing.T) {
	dir := t.TempDir()
	st, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := st.UpsertServer(&models.Server{ID: "srv_only", Name: "Only", AuthSecretEnc: "enc-srv-secret"}); err != nil {
		t.Fatalf("UpsertServer: %v", err)
	}
	if err := st.UpsertCloudflareAccount(&models.CloudflareAccount{ID: "cf_only", Name: "OnlyCF", TokenEncrypted: "enc-cf-secret"}); err != nil {
		t.Fatalf("UpsertCloudflareAccount: %v", err)
	}

	st.mu.RLock()
	if st.state.ServerSecrets["srv_only"] == "" || st.state.CloudflareSecrets["cf_only"] == "" {
		st.mu.RUnlock()
		t.Fatalf("expected encrypted secrets to be synced on save")
	}
	st.mu.RUnlock()

	if err := st.DeleteServer("srv_only"); err != nil {
		t.Fatalf("DeleteServer: %v", err)
	}
	if err := st.DeleteCloudflareAccount("cf_only"); err != nil {
		t.Fatalf("DeleteCloudflareAccount: %v", err)
	}

	// Reload from disk and verify no orphaned secrets remain.
	st2, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore reload: %v", err)
	}
	st2.mu.RLock()
	defer st2.mu.RUnlock()
	if len(st2.state.ServerSecrets) != 0 {
		t.Fatalf("expected orphaned server secrets cleaned, got %+v", st2.state.ServerSecrets)
	}
	if len(st2.state.CloudflareSecrets) != 0 {
		t.Fatalf("expected orphaned cloudflare secrets cleaned, got %+v", st2.state.CloudflareSecrets)
	}
}

func TestStoreApplyRestoreSnapshotAndCancelCommandsAtomicity(t *testing.T) {
	dir := t.TempDir()
	st, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	now := time.Now().UTC()
	if err := st.UpsertServer(&models.Server{ID: "srv_orig", Name: "Orig"}); err != nil {
		t.Fatalf("UpsertServer: %v", err)
	}
	if err := st.UpsertCommand(&models.AgentCommand{ID: "cmd_term", ServerID: "srv_orig", Action: "verify", Status: "succeeded", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("UpsertCommand term: %v", err)
	}
	if err := st.UpsertCommand(&models.AgentCommand{ID: "cmd_pend", ServerID: "srv_orig", Action: "apply", Status: "pending", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("UpsertCommand pend: %v", err)
	}

	// CancelPendingCommandsForServer must preserve terminal states and cancel only pending/dispatched.
	if n := st.CancelPendingCommandsForServer("srv_orig", "revoked"); n != 1 {
		t.Fatalf("expected 1 cancelled command, got %d", n)
	}
	if c, ok := st.GetCommand("cmd_term"); !ok || c.Status != "succeeded" {
		t.Fatalf("terminal command state must be preserved, got %+v", c)
	}
	// Repeated cancellation is idempotent (0 cancelled).
	if n := st.CancelPendingCommandsForServer("srv_orig", "revoked again"); n != 0 {
		t.Fatalf("expected 0 on repeated cancel, got %d", n)
	}

	// Force saveLocked failure by pointing filePath at an existing directory (cross-platform failure injection).
	origPath := st.filePath
	st.filePath = t.TempDir()
	if err := st.ApplyRestoreSnapshot(
		[]*models.Server{{ID: "srv_new", Name: "ShouldRollback"}, {ID: "srv_orig", Name: "Mutated"}},
		[]*models.Tunnel{{ID: "tun_new", Name: "GhostTunnel"}},
		nil,
		&models.Settings{MonitorNormalSec: 999},
	); err == nil {
		t.Fatalf("expected ApplyRestoreSnapshot failure when persistence path is unwritable")
	}
	// Verify zero partial-insert residue and original server untouched in memory.
	if _, ok := st.GetServer("srv_new"); ok {
		t.Fatalf("newly inserted srv_new must be rolled back on persistence failure")
	}
	if _, ok := st.GetTunnel("tun_new"); ok {
		t.Fatalf("newly inserted tun_new must be rolled back on persistence failure")
	}
	if s, ok := st.GetServer("srv_orig"); !ok || s.Name != "Orig" {
		t.Fatalf("srv_orig must remain intact after rollback, got %+v", s)
	}

	// Persistence failure in CancelPendingCommandsForServer must roll back in-memory status.
	st.filePath = origPath
	_ = st.UpsertCommand(&models.AgentCommand{ID: "cmd_rb", ServerID: "srv_orig", Action: "apply", Status: "pending", CreatedAt: now, UpdatedAt: now})
	st.filePath = t.TempDir()
	if n := st.CancelPendingCommandsForServer("srv_orig", "should-rollback"); n != 0 {
		t.Fatalf("expected 0 returned when persistence fails, got %d", n)
	}
	if c, ok := st.GetCommand("cmd_rb"); !ok || c.Status != "pending" {
		t.Fatalf("cmd_rb must remain pending after saveLocked failure, got %+v", c)
	}
	st.filePath = origPath
}

func TestStoreCancelPendingCommandsForServerWithError(t *testing.T) {
	dir := t.TempDir()
	st, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	now := time.Now().UTC()

	// 2. No pending commands returns (0, nil).
	if n, err := st.CancelPendingCommandsForServerWithError("srv_none", "revoked"); err != nil || n != 0 {
		t.Fatalf("expected (0, nil) for no pending commands, got (%d, %v)", n, err)
	}

	// Setup pending, dispatched, and terminal commands.
	_ = st.UpsertCommand(&models.AgentCommand{ID: "c_pend", ServerID: "srv_x", Action: "apply", Status: "pending", CreatedAt: now, UpdatedAt: now})
	_ = st.UpsertCommand(&models.AgentCommand{ID: "c_disp", ServerID: "srv_x", Action: "verify", Status: "dispatched", CreatedAt: now, UpdatedAt: now})
	_ = st.UpsertCommand(&models.AgentCommand{ID: "c_done", ServerID: "srv_x", Action: "verify", Status: "succeeded", CreatedAt: now, UpdatedAt: now})

	// 1 & 8. Successful cancellation returns (2, nil) and preserves terminal state.
	if n, err := st.CancelPendingCommandsForServerWithError("srv_x", "node revoked"); err != nil || n != 2 {
		t.Fatalf("expected (2, nil), got (%d, %v)", n, err)
	}
	if c, ok := st.GetCommand("c_done"); !ok || c.Status != "succeeded" {
		t.Fatalf("terminal command must remain succeeded, got %+v", c)
	}

	// 5. Repeated cancellation returns (0, nil).
	if n, err := st.CancelPendingCommandsForServerWithError("srv_x", "node revoked"); err != nil || n != 0 {
		t.Fatalf("expected (0, nil) on repeated cancel, got (%d, %v)", n, err)
	}

	// 3 & 4. Persistence failure returns (0, non-nil err) and rolls back memory completely (including UpdatedAt).
	_ = st.UpsertCommand(&models.AgentCommand{ID: "c_fail", ServerID: "srv_x", Action: "apply", Status: "pending", Result: "orig", CreatedAt: now, UpdatedAt: now})
	origPath := st.filePath
	st.filePath = t.TempDir()
	n, err := st.CancelPendingCommandsForServerWithError("srv_x", "should-fail")
	if err == nil || n != 0 {
		t.Fatalf("expected (0, error) on persistence failure, got (%d, %v)", n, err)
	}
	if c, ok := st.GetCommand("c_fail"); !ok || c.Status != "pending" || c.Result != "orig" || !c.UpdatedAt.Equal(now) {
		t.Fatalf("expected full in-memory rollback for c_fail, got %+v", c)
	}
	st.filePath = origPath

	// Verify ApplyRestoreSnapshot preserves existing encrypted server secrets when omitted from backup JSON.
	if err := st.UpsertServer(&models.Server{ID: "srv_sec", Name: "Before", AuthSecretEnc: "enc-keep-me", HasSecret: true}); err != nil {
		t.Fatalf("UpsertServer srv_sec: %v", err)
	}
	if err := st.ApplyRestoreSnapshot([]*models.Server{{ID: "srv_sec", Name: "After"}}, nil, nil, nil); err != nil {
		t.Fatalf("ApplyRestoreSnapshot srv_sec: %v", err)
	}
	stReload, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore reload: %v", err)
	}
	gotSec, ok := stReload.GetServer("srv_sec")
	if !ok || gotSec.Name != "After" || gotSec.AuthSecretEnc != "enc-keep-me" || !gotSec.HasSecret {
		t.Fatalf("expected ApplyRestoreSnapshot to preserve AuthSecretEnc, got %+v", gotSec)
	}

	// 6 & 7. Concurrent cancellation + concurrent command result reporting.
	for i := 0; i < 10; i++ {
		_ = st.UpsertCommand(&models.AgentCommand{
			ID:        fmt.Sprintf("c_conc_%d", i),
			ServerID:  "srv_conc",
			Action:    "apply",
			Status:    "pending",
			CreatedAt: now,
			UpdatedAt: now,
		})
	}
	var wg sync.WaitGroup
	totalCancelled := 0
	var cmu sync.Mutex
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cn, cerr := st.CancelPendingCommandsForServerWithError("srv_conc", "conc-revoke")
			if cerr != nil {
				t.Errorf("concurrent cancel error: %v", cerr)
			}
			cmu.Lock()
			totalCancelled += cn
			cmu.Unlock()
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = st.UpsertCommand(&models.AgentCommand{
			ID:        "c_conc_0",
			ServerID:  "srv_conc",
			Action:    "apply",
			Status:    "succeeded",
			Result:    "done",
			CreatedAt: now,
			UpdatedAt: now.Add(time.Second),
		})
	}()
	wg.Wait()
	if totalCancelled < 9 || totalCancelled > 10 {
		t.Fatalf("expected 9 or 10 total cancelled across concurrent goroutines, got %d", totalCancelled)
	}
}
