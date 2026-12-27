package agent

import (
	"context"
	"net"
	"os/exec"
	"regexp"
	"runtime"
	"time"

	"sentinel/internal/models"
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

// ExecuteAllowlistedCommand executes ONLY strictly allowlisted commands received from the mTLS-authenticated Core.
func ExecuteAllowlistedCommand(ctx context.Context, cmd models.AgentCommand) (string, error) {
	svc := cmd.Params["service"]
	if (cmd.Action == "restart_service" || cmd.Action == "restart_tunnel") && (svc == "" || !safeSvcRe.MatchString(svc)) {
		return "rejected: invalid or empty service identifier", nil
	}
	if svc != "" && !safeSvcRe.MatchString(svc) {
		return "rejected: invalid service identifier", nil
	}
	switch cmd.Action {
	case "verify_health":
		if addr := cmd.Params["endpoint"]; addr != "" {
			ok, lat := ProbeEndpoint(addr, 3*time.Second)
			if !ok {
				return "endpoint unreachable", nil
			}
			return "endpoint reachable (" + time.Duration(lat*float64(time.Millisecond)).String() + ")", nil
		}
		return "health probe skipped (no endpoint)", nil
	case "restart_service", "restart_tunnel":
		if runtime.GOOS != "linux" {
			return "skipped: systemd restart supported on linux only", nil
		}
		systemctl, err := exec.LookPath("systemctl")
		if err != nil {
			return "", err
		}
		runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		out, err := exec.CommandContext(runCtx, systemctl, "restart", "--", svc).CombinedOutput()
		if err != nil {
			return string(out), err
		}
		return "restarted " + svc, nil
	case "discover", "apply_route", "restore_conflicts":
		return "acknowledged: " + cmd.Action, nil
	default:
		return "rejected: action not in allowlist", nil
	}
}
