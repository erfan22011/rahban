package monitor

import (
	"time"

	"sentinel/internal/models"
)

// Engine implements adaptive monitoring intervals:
// lightweight checks during normal operation and faster diagnostics when anomalies appear.
type Engine struct{}

func NewEngine() *Engine {
	return &Engine{}
}

// NextInterval returns the recommended monitoring interval based on current cluster health.
func (e *Engine) NextInterval(servers []*models.Server, tunnels []*models.Tunnel, settings models.Settings) time.Duration {
	normal := time.Duration(settings.MonitorNormalSec) * time.Second
	if normal < 3*time.Second {
		normal = 15 * time.Second
	}
	fast := time.Duration(settings.MonitorFastSec) * time.Second
	if fast < 2*time.Second {
		fast = 5 * time.Second
	}
	for _, s := range servers {
		if s.Status == models.StatusSuspect || s.Status == models.StatusFailed || s.Status == models.StatusDegraded || s.Status == models.StatusRecovering {
			return fast
		}
		if s.Metrics.CPUPercent >= 85 || s.Metrics.RAMPercent >= 85 || s.Metrics.PacketLossPercent >= 10 {
			return fast
		}
	}
	for _, t := range tunnels {
		if t.Status == models.TunnelDown || t.Status == models.TunnelDegraded {
			return fast
		}
	}
	return normal
}
