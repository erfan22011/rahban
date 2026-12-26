package healing

import (
	"sync"
	"time"

	"sentinel/internal/models"
)

// RecoveryPlan describes the safe, verified recovery action for a classified failure.
type RecoveryPlan struct {
	Category         models.FailureCategory
	Action           string
	RequiresOOB      bool
	Description      string
	SafeToAutomate   bool
	AllowedByCircuit bool
}

// Engine classifies failures into the 7-category taxonomy and enforces a circuit breaker
// so runaway recovery loops can never destabilize infrastructure.
type Engine struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
}

func NewEngine() *Engine {
	return &Engine{
		attempts: make(map[string][]time.Time),
	}
}

// ClassifyFailure maps observed server and tunnel symptoms into the 7-category failure taxonomy.
func (e *Engine) ClassifyFailure(s *models.Server, t *models.Tunnel) models.FailureCategory {
	if s == nil {
		return models.FailServerUnavailable
	}
	if s.Metrics.CPUPercent >= 95 || s.Metrics.RAMPercent >= 95 || s.Metrics.DiskPercent >= 96 {
		return models.FailResourceExhaustion
	}
	if !s.Metrics.ICMPReachable && !s.Metrics.ServiceHealthy {
		if s.HasOOB {
			return models.FailProvider
		}
		return models.FailServerUnavailable
	}
	if s.Metrics.PacketLossPercent >= 40 {
		return models.FailNetworkConnectivity
	}
	if t != nil && t.Status == models.TunnelDown {
		return models.FailTunnel
	}
	if !s.Metrics.TunnelHealthy {
		return models.FailRouting
	}
	if !s.Metrics.ServiceHealthy {
		return models.FailService
	}
	return models.FailNetworkConnectivity
}

// Plan builds a safe recovery plan while enforcing circuit breaker limits.
func (e *Engine) Plan(targetID string, cat models.FailureCategory, hasOOB bool, policy models.RecoveryPolicy) RecoveryPlan {
	allowed := policy.Enabled && e.checkCircuit(targetID, policy)
	switch cat {
	case models.FailTunnel:
		return RecoveryPlan{
			Category:         cat,
			Action:           "restart_tunnel",
			Description:      "پشتیبان‌گیری، راه‌اندازی مجدد تانل و راستی‌آزمایی اتصال انتهابه‌انتها",
			SafeToAutomate:   true,
			AllowedByCircuit: allowed,
		}
	case models.FailRouting:
		return RecoveryPlan{
			Category:         cat,
			Action:           "apply_route",
			Description:      "بازنشانی مسیر تأییدشده قبلی و اعتبارسنجی جدول مسیریابی",
			SafeToAutomate:   true,
			AllowedByCircuit: allowed,
		}
	case models.FailService:
		return RecoveryPlan{
			Category:         cat,
			Action:           "restart_service",
			Description:      "راه‌اندازی مجدد کنترل‌شده سرویس و بررسی سلامت پس از اجرا",
			SafeToAutomate:   true,
			AllowedByCircuit: allowed,
		}
	case models.FailResourceExhaustion:
		return RecoveryPlan{
			Category:         cat,
			Action:           "shift_traffic",
			Description:      "کاهش فشار با انتقال ترافیک به سرور پشتیبان و ثبت هشدار منابع",
			SafeToAutomate:   true,
			AllowedByCircuit: allowed,
		}
	case models.FailProvider, models.FailServerUnavailable:
		return RecoveryPlan{
			Category:         cat,
			Action:           "failover_and_keep_inventory",
			RequiresOOB:      true,
			Description:      "انتقال ترافیک به سرور پشتیبان؛ روشن‌کردن سرور خاموش فقط با OOB/Provider API امکان‌پذیر است",
			SafeToAutomate:   hasOOB,
			AllowedByCircuit: allowed,
		}
	default:
		return RecoveryPlan{
			Category:         cat,
			Action:           "verify_and_reroute",
			Description:      "بررسی عمیق شبکه و سوییچ به مسیر پشتیبان در صورت تأیید خطا",
			SafeToAutomate:   true,
			AllowedByCircuit: allowed,
		}
	}
}

func (e *Engine) checkCircuit(targetID string, policy models.RecoveryPolicy) bool {
	e.mu.Lock()
	defer e.mu.Unlock()

	maxAttempts := policy.MaxAttemptsPerWindow
	if maxAttempts <= 0 {
		maxAttempts = 3
	}
	window := time.Duration(policy.WindowSec) * time.Second
	if window <= 0 {
		window = 5 * time.Minute
	}
	now := time.Now()
	cutoff := now.Add(-window)
	list := e.attempts[targetID]
	kept := list[:0]
	for _, ts := range list {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= maxAttempts {
		e.attempts[targetID] = kept
		return false
	}
	e.attempts[targetID] = append(kept, now)
	return true
}
