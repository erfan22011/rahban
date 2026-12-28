package healing

import (
	"fmt"
	"strings"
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
	Signature        string
	AutoParams       map[string]string
}

// ErrorDiagnosis represents a classified real-world Linux / tunnel execution error
// paired with the safest known remediation strategy.
type ErrorDiagnosis struct {
	Signature         string            `json:"signature"`
	SafeToRetry       bool              `json:"safe_to_retry"`
	RecommendedAction string            `json:"recommended_action"`
	AutoParams        map[string]string `json:"auto_params,omitempty"`
	Summary           string            `json:"summary"`
}

// TargetExperience tracks historical recovery outcomes and adaptive backoff per target.
type TargetExperience struct {
	TargetID         string         `json:"target_id"`
	ConsecutiveFails int            `json:"consecutive_fails"`
	TotalSucceeded   int            `json:"total_succeeded"`
	TotalFailed      int            `json:"total_failed"`
	LastSignature    string         `json:"last_signature,omitempty"`
	LastAttempt      time.Time      `json:"last_attempt,omitempty"`
	BackoffUntil     time.Time      `json:"backoff_until,omitempty"`
	LearnedFixes     map[string]int `json:"learned_fixes,omitempty"`
}

// HealingStats summarizes overall self-healing experience across the cluster.
type HealingStats struct {
	TrackedTargets  int `json:"tracked_targets"`
	TotalSucceeded  int `json:"total_succeeded"`
	TotalFailed     int `json:"total_failed"`
	ActiveBackoffs  int `json:"active_backoffs"`
	LearnedPatterns int `json:"learned_patterns"`
}

// Engine classifies failures into the 7-category taxonomy, diagnoses concrete OS/tunnel
// error signatures, enforces exponential backoff + circuit breaker limits, and learns
// which remediations succeed without touching unrelated or discovered tunnels.
type Engine struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
	exp      map[string]*TargetExperience
}

func NewEngine() *Engine {
	return &Engine{
		attempts: make(map[string][]time.Time),
		exp:      make(map[string]*TargetExperience),
	}
}

// DeterministicGREKey returns a stable non-zero uint32 FNV-1a key for an interface name
// so concurrent managed GRE tunnels can coexist between the same IP pair on Linux.
func DeterministicGREKey(iface string) string {
	var h uint32 = 2166136261
	for i := 0; i < len(iface); i++ {
		h ^= uint32(iface[i])
		h *= 16777619
	}
	if h == 0 {
		h = 1001
	}
	return fmt.Sprintf("%d", h)
}

// DiagnoseCommandError classifies real Linux / Backhaul / kernel tunnel error messages
// into concrete remediation strategies so the engine fixes recoverable bugs automatically
// and escalates unrecoverable conditions instead of looping.
func DiagnoseCommandError(errText string) ErrorDiagnosis {
	low := strings.ToLower(strings.TrimSpace(errText))
	if low == "" {
		return ErrorDiagnosis{
			Signature:         "unknown",
			SafeToRetry:       true,
			RecommendedAction: "verify_and_reroute",
			Summary:           "علت خطا ثبت نشده؛ بررسی مجدد سلامت و مسیر انجام می‌شود.",
		}
	}

	switch {
	case strings.Contains(low, "file exists") && strings.Contains(low, "tunnel") && strings.Contains(low, "gre"):
		return ErrorDiagnosis{
			Signature:         "gre_key_collision",
			SafeToRetry:       true,
			RecommendedAction: "retry_with_gre_key",
			AutoParams:        map[string]string{"needs_gre_key": "true"},
			Summary:           "تداخل اینترفیس GRE روی زوج IP تکراری تشخیص داده شد؛ تلاش مجدد ایمن با کلید یکتای GRE (بدون دست‌زدن به تانل قبلی).",
		}

	case strings.Contains(low, "address already in use") || (strings.Contains(low, "bind:") && strings.Contains(low, "in use")):
		return ErrorDiagnosis{
			Signature:         "port_in_use",
			SafeToRetry:       false,
			RecommendedAction: "escalate_admin",
			Summary:           "پورت هدف اشغال است؛ برای جلوگیری از اختلال در سرویس‌های موجود یا تانل‌های شناسایی‌شده، تلاش مجدد خودکار متوقف شد.",
		}

	case strings.Contains(low, "no such device") || strings.Contains(low, "cannot find device"):
		return ErrorDiagnosis{
			Signature:         "missing_device",
			SafeToRetry:       true,
			RecommendedAction: "recreate_tunnel",
			Summary:           "اینترفیس تانل در سیستم‌عامل وجود ندارد؛ بازسازی فقط روی همان تانل مدیریت‌شده انجام می‌شود.",
		}

	case strings.Contains(low, "unit") && (strings.Contains(low, "not found") || strings.Contains(low, "not loaded")):
		return ErrorDiagnosis{
			Signature:         "service_not_loaded",
			SafeToRetry:       true,
			RecommendedAction: "redeploy_unit",
			Summary:           "سرویس systemd تانل بارگذاری نشده؛ استقرار مجدد سرویس مدیریت‌شده پیشنهاد می‌شود.",
		}

	case strings.Contains(low, "invalid tunnel_cidr") || strings.Contains(low, "invalid local_ip") ||
		strings.Contains(low, "invalid remote_ip") || strings.Contains(low, "invalid tunnel_port") ||
		strings.Contains(low, "invalid mtu") || strings.Contains(low, "invalid vni") ||
		strings.Contains(low, "invalid interface_name") || strings.Contains(low, "invalid vxlan dstport") ||
		strings.Contains(low, "invalid token") || strings.Contains(low, "invalid server_ip") ||
		strings.Contains(low, "invalid service name") || strings.Contains(low, "invalid gre_key") ||
		strings.Contains(low, "unsupported backhaul transport") || strings.Contains(low, "requires valid local_ip") ||
		strings.Contains(low, "wireguard config not staged"):
		return ErrorDiagnosis{
			Signature:         "invalid_config",
			SafeToRetry:       false,
			RecommendedAction: "escalate_admin",
			Summary:           "خطای پیکربندی/ورودی نامعتبر است؛ تلاش مجدد خودکار متوقف شد تا هیچ تانل دیگری آسیب نبیند.",
		}

	case strings.Contains(low, "not installed") || strings.Contains(low, "executable file not found") ||
		strings.Contains(low, "does not have an automated os builder") || strings.Contains(low, "supported on linux only"):
		return ErrorDiagnosis{
			Signature:         "missing_dependency",
			SafeToRetry:       false,
			RecommendedAction: "escalate_admin",
			Summary:           "ابزار یا باینری موردنیاز روی سرور نصب نیست یا ساخت خودکار ندارد؛ نیاز به بررسی ادمین.",
		}

	case strings.Contains(low, "permission denied") || strings.Contains(low, "root privileges required") ||
		strings.Contains(low, "a password is required"):
		return ErrorDiagnosis{
			Signature:         "permission_denied",
			SafeToRetry:       false,
			RecommendedAction: "escalate_admin",
			Summary:           "عدم دسترسی root/sudo برای اجرای عملیات شبکه؛ نیاز به بررسی دسترسی ادمین.",
		}

	case strings.Contains(low, "unknown configuration field") || strings.Contains(low, "config check failed"):
		return ErrorDiagnosis{
			Signature:         "config_schema_mismatch",
			SafeToRetry:       false,
			RecommendedAction: "escalate_admin",
			Summary:           "ناسازگاری اسکیمای فایل پیکربندی با نسخه باینری تانل؛ برای جلوگیری از خطای تکراری متوقف شد.",
		}

	case strings.Contains(low, "connection refused") || strings.Contains(low, "i/o timeout") ||
		strings.Contains(low, "deadline exceeded") || strings.Contains(low, "network is unreachable") ||
		strings.Contains(low, "destination host unreachable") || strings.Contains(low, "100% packet loss"):
		return ErrorDiagnosis{
			Signature:         "network_unreachable",
			SafeToRetry:       true,
			RecommendedAction: "verify_and_reroute",
			Summary:           "عدم دسترسی شبکه به مقصد؛ بررسی سلامت با backoff و سوییچ به مسیر پشتیبان در صورت تأیید.",
		}

	default:
		return ErrorDiagnosis{
			Signature:         "unknown",
			SafeToRetry:       true,
			RecommendedAction: "verify_and_reroute",
			Summary:           "خطای عمومی در اجرای عملیات تانل؛ تلاش مجدد کنترل‌شده با backoff انجام می‌شود.",
		}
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

// RecordOutcome records whether a recovery attempt succeeded or failed for a target + error signature,
// updating adaptive exponential backoff and learned fix statistics.
func (e *Engine) RecordOutcome(targetID, signature string, succeeded bool) {
	if targetID == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	now := time.Now().UTC()
	te := e.getOrCreateExpLocked(targetID)
	te.LastAttempt = now
	if signature != "" {
		te.LastSignature = signature
	}
	if succeeded {
		te.ConsecutiveFails = 0
		te.BackoffUntil = time.Time{}
		te.TotalSucceeded++
		if signature != "" {
			if te.LearnedFixes == nil {
				te.LearnedFixes = make(map[string]int)
			}
			te.LearnedFixes[signature]++
		}
		return
	}

	te.ConsecutiveFails++
	te.TotalFailed++
	// Exponential backoff: 15s, 30s, 60s, 120s, capped at 5m.
	wait := 15 * time.Second
	for i := 1; i < te.ConsecutiveFails && wait < 5*time.Minute; i++ {
		wait *= 2
	}
	if wait > 5*time.Minute {
		wait = 5 * time.Minute
	}
	te.BackoffUntil = now.Add(wait)
}

// InBackoff reports whether the target is currently cooling down after repeated failures.
func (e *Engine) InBackoff(targetID string) (bool, time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	te, ok := e.exp[targetID]
	if !ok || te.BackoffUntil.IsZero() {
		return false, time.Time{}
	}
	if time.Now().UTC().Before(te.BackoffUntil) {
		return true, te.BackoffUntil
	}
	return false, time.Time{}
}

// Stats returns a snapshot of the self-healing engine's accumulated experience.
func (e *Engine) Stats() HealingStats {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now().UTC()
	st := HealingStats{TrackedTargets: len(e.exp)}
	for _, te := range e.exp {
		st.TotalSucceeded += te.TotalSucceeded
		st.TotalFailed += te.TotalFailed
		st.LearnedPatterns += len(te.LearnedFixes)
		if !te.BackoffUntil.IsZero() && now.Before(te.BackoffUntil) {
			st.ActiveBackoffs++
		}
	}
	return st
}

// Plan builds a safe recovery plan while enforcing circuit breaker limits and exponential backoff.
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

func (e *Engine) getOrCreateExpLocked(targetID string) *TargetExperience {
	te, ok := e.exp[targetID]
	if !ok {
		te = &TargetExperience{TargetID: targetID}
		e.exp[targetID] = te
	}
	return te
}

func (e *Engine) checkCircuit(targetID string, policy models.RecoveryPolicy) bool {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := time.Now().UTC()
	if te, ok := e.exp[targetID]; ok && !te.BackoffUntil.IsZero() && now.Before(te.BackoffUntil) {
		return false
	}

	maxAttempts := policy.MaxAttemptsPerWindow
	if maxAttempts <= 0 {
		maxAttempts = 3
	}
	window := time.Duration(policy.WindowSec) * time.Second
	if window <= 0 {
		window = 5 * time.Minute
	}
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
