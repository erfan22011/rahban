package agent

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"

	"sentinel/internal/backhaul"
	"sentinel/internal/models"
	"sentinel/internal/optimize"
)

var safeSvcRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9@_.-]*$`)

// ProbeEndpoint verifies actual TCP reachability and measures latency instead of trusting interface existence.
func ProbeEndpoint(addr string, timeout time.Duration) (ok bool, latencyMs float64) {
	if addr == "" {
		return false, 0
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false, 0
	}
	_ = conn.Close()
	return true, float64(time.Since(start).Microseconds()) / 1000.0
}

// ExecuteCommandStructured runs strictly allowlisted operations and returns a real,
// verifiable execution status (never ack-only).
func ExecuteCommandStructured(ctx context.Context, cmd models.AgentCommand) CommandResult {
	svc := cmd.Params["service"]
	if (cmd.Action == "restart_service" || cmd.Action == "restart_tunnel") && (svc == "" || !safeSvcRe.MatchString(svc)) {
		return CommandResult{Status: "failed", ErrText: "rejected: invalid or empty service identifier"}
	}
	if svc != "" && !safeSvcRe.MatchString(svc) {
		return CommandResult{Status: "failed", ErrText: "rejected: invalid service identifier"}
	}
	switch cmd.Action {
	case "verify_health":
		addr := strings.TrimSpace(cmd.Params["endpoint"])
		if addr == "" {
			rem := strings.TrimSpace(cmd.Params["remote_endpoint"])
			port := strings.TrimSpace(cmd.Params["tunnel_port"])
			if rem != "" {
				if strings.Contains(rem, ":") {
					addr = rem
				} else if port != "" && port != "0" {
					addr = net.JoinHostPort(rem, port)
				} else {
					addr = net.JoinHostPort(rem, "22")
				}
			}
		}
		if addr != "" {
			ok, lat := ProbeEndpoint(addr, 3*time.Second)
			if !ok {
				return CommandResult{Status: "failed", Output: "endpoint unreachable: " + addr, ErrText: "endpoint unreachable"}
			}
			return CommandResult{OK: true, Status: "succeeded", Output: fmt.Sprintf("endpoint %s reachable (%.2fms)", addr, lat)}
		}
		return CommandResult{Status: "failed", ErrText: "health probe failed: no endpoint provided"}

	case "restart_service", "restart_tunnel":
		if runtime.GOOS != "linux" {
			return CommandResult{Status: "failed", ErrText: "systemd restart supported on linux only"}
		}
		systemctl, err := exec.LookPath("systemctl")
		if err != nil {
			return CommandResult{Status: "failed", ErrText: err.Error()}
		}
		runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		out, err := exec.CommandContext(runCtx, systemctl, "restart", "--", svc).CombinedOutput()
		if err != nil {
			return CommandResult{Status: "failed", Output: strings.TrimSpace(string(out)), ErrText: err.Error()}
		}
		return CommandResult{OK: true, Status: "succeeded", Output: "restarted " + svc}

	case "discover":
		return execDiscover()

	case "backhaul_deploy":
		return execBackhaulDeploy(ctx, cmd.Params)

	case "backhaul_stop", "backhaul_delete":
		return execBackhaulAction(ctx, cmd.Action, cmd.Params)

	case "tunnel_create", "tunnel_update":
		return execOSTunnelCreateOrUpdate(ctx, cmd.Params)

	case "tunnel_delete":
		return execOSTunnelDelete(ctx, cmd.Params)

	case "apply_route":
		if cmd.Params["engine"] == "backhaul-ir_spoof" || backhaul.MapTunnelType(cmd.Params["tunnel_type"]) != "" {
			return execBackhaulDeploy(ctx, cmd.Params)
		}
		if cmd.Params["tunnel_type"] != "" && cmd.Params["interface_name"] != "" {
			return execOSTunnelCreateOrUpdate(ctx, cmd.Params)
		}
		return CommandResult{Status: "failed", ErrText: "apply_route requires tunnel_type/interface_name or backhaul engine parameters"}

	case "restore_conflicts":
		return execRestoreConflicts(ctx)

	case "backup_collect":
		return execBackupCollect(ctx)

	case "lb_apply", "lb_disable":
		return execLBDataPlane(ctx, cmd.Action, cmd.Params)

	case "split_apply", "split_disable":
		return execSplitDataPlane(ctx, cmd.Action, cmd.Params)

	case "dns_relay_request":
		return execDNSRelay(ctx, cmd.Params)

	case "optimize_apply":
		res := optimize.NewManager().Apply(ctx, cmd.Params["profile"])
		return CommandResult{OK: res.Applied, Status: map[bool]string{true: "succeeded", false: "failed"}[res.Applied], Output: res.Message, ErrText: map[bool]string{true: "", false: res.Message}[res.Applied]}

	case "optimize_rollback":
		res := optimize.NewManager().Rollback(ctx)
		return CommandResult{OK: res.Applied, Status: map[bool]string{true: "succeeded", false: "failed"}[res.Applied], Output: res.Message, ErrText: map[bool]string{true: "", false: res.Message}[res.Applied]}

	default:
		return CommandResult{Status: "failed", ErrText: "rejected: action not in allowlist: " + cmd.Action}
	}
}

// ExecuteAllowlistedCommand wraps ExecuteCommandStructured for backwards compatibility.
func ExecuteAllowlistedCommand(ctx context.Context, cmd models.AgentCommand) (string, error) {
	res := ExecuteCommandStructured(ctx, cmd)
	if !res.OK {
		msg := res.ErrText
		if msg == "" {
			msg = res.Output
		}
		return res.Output, fmt.Errorf("%s", msg)
	}
	return res.Output, nil
}
