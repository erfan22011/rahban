package healing

import (
	"testing"

	"sentinel/internal/models"
)

func TestDiagnoseCommandErrorSignatures(t *testing.T) {
	cases := []struct {
		name      string
		errText   string
		wantSig   string
		wantRetry bool
		wantAct   string
	}{
		{"gre collision", `add tunnel "gre0" failed: File exists | exit status 1`, "gre_key_collision", true, "retry_with_gre_key"},
		{"port busy", "listen tcp :3092: bind: address already in use", "port_in_use", false, "escalate_admin"},
		{"missing dev", `delete tunnel "gre4" failed: No such device`, "missing_device", true, "recreate_tunnel"},
		{"unit missing", "Unit rahban-bh-x.service not found", "service_not_loaded", true, "redeploy_unit"},
		{"invalid cidr", "invalid tunnel_cidr: 10.0.0.999/30", "invalid_config", false, "escalate_admin"},
		{"missing binary", "wireguard-tools (wg) is not installed on this server", "missing_dependency", false, "escalate_admin"},
		{"permission", "root privileges required to configure OS tunnel interfaces", "permission_denied", false, "escalate_admin"},
		{"schema", "unknown configuration field: server", "config_schema_mismatch", false, "escalate_admin"},
		{"network", "dial tcp 1.2.3.4:3080: i/o timeout", "network_unreachable", true, "verify_and_reroute"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := DiagnoseCommandError(tc.errText)
			if d.Signature != tc.wantSig {
				t.Fatalf("sig=%q want=%q", d.Signature, tc.wantSig)
			}
			if d.SafeToRetry != tc.wantRetry {
				t.Fatalf("safe_to_retry=%v want=%v", d.SafeToRetry, tc.wantRetry)
			}
			if d.RecommendedAction != tc.wantAct {
				t.Fatalf("action=%q want=%q", d.RecommendedAction, tc.wantAct)
			}
		})
	}
}

func TestExponentialBackoffAndLearning(t *testing.T) {
	eng := NewEngine()
	pol := models.RecoveryPolicy{Enabled: true, MaxAttemptsPerWindow: 5, WindowSec: 300}

	eng.RecordOutcome("tun_1", "gre_key_collision", false)
	inBackoff, _ := eng.InBackoff("tun_1")
	if !inBackoff {
		t.Fatal("expected backoff after failure")
	}
	plan := eng.Plan("tun_1", models.FailTunnel, false, pol)
	if plan.AllowedByCircuit {
		t.Fatal("expected plan blocked during exponential backoff")
	}

	eng.RecordOutcome("tun_1", "gre_key_collision", true)
	inBackoff, _ = eng.InBackoff("tun_1")
	if inBackoff {
		t.Fatal("expected backoff cleared after successful recovery")
	}
	st := eng.Stats()
	if st.TotalSucceeded != 1 || st.TotalFailed != 1 || st.LearnedPatterns != 1 {
		t.Fatalf("unexpected stats: %+v", st)
	}
}

func TestDeterministicGREKey(t *testing.T) {
	k1 := DeterministicGREKey("gre4")
	k2 := DeterministicGREKey("gre4")
	k3 := DeterministicGREKey("gre5")
	if k1 == "" || k1 == "0" || k1 != k2 || k1 == k3 {
		t.Fatalf("unexpected keys: k1=%q k2=%q k3=%q", k1, k2, k3)
	}
}
