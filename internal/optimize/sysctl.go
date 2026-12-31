package optimize

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

const SysctlDropInPath = "/etc/sysctl.d/99-rahban-tunnel.conf"

// Profile describes a safe, reversible Linux kernel packet/BBR tuning preset.
type Profile string

const (
	ProfileBalanced         Profile = "balanced"
	ProfileLowLatencyGaming Profile = "low_latency_gaming"
	ProfileHighThroughput   Profile = "high_throughput"
)

// Status reports live kernel network tuning values and BBR availability.
type Status struct {
	Supported            bool     `json:"supported"`
	OS                   string   `json:"os"`
	BBRAvailable         bool     `json:"bbr_available"`
	AvailableCC          []string `json:"available_cc,omitempty"`
	CurrentCC            string   `json:"current_cc"`
	CurrentQdisc         string   `json:"current_qdisc"`
	CurrentMTUProbing    string   `json:"current_mtu_probing"`
	CurrentFastOpen      string   `json:"current_fast_open"`
	CurrentIPForward     string   `json:"current_ip_forward"`
	CurrentRMemMax       string   `json:"current_rmem_max"`
	CurrentWMemMax       string   `json:"current_wmem_max"`
	DropInExists         bool     `json:"drop_in_exists"`
	DropInPath           string   `json:"drop_in_path"`
	RecommendedProfile   Profile  `json:"recommended_profile"`
	RecommendedConfig    string   `json:"recommended_config"`
	CanWriteSysctl       bool     `json:"can_write_sysctl"`
}

// ApplyResult is returned by Apply and Rollback without ever faking root execution.
type ApplyResult struct {
	Applied       bool    `json:"applied"`
	RequiresRoot  bool    `json:"requires_root"`
	Profile       Profile `json:"profile,omitempty"`
	ConfigPath    string  `json:"config_path"`
	ConfigContent string  `json:"config_content,omitempty"`
	ManualCommand string  `json:"manual_command,omitempty"`
	Message       string  `json:"message"`
}

// Manager provides safe, read-only inspection and reversible sysctl optimization.
type Manager struct{}

func NewManager() *Manager { return &Manager{} }

func NormalizeProfile(p string) Profile {
	switch Profile(strings.ToLower(strings.TrimSpace(p))) {
	case ProfileLowLatencyGaming:
		return ProfileLowLatencyGaming
	case ProfileHighThroughput:
		return ProfileHighThroughput
	default:
		return ProfileBalanced
	}
}

// RenderConfig produces a safe, minimal, allowlisted sysctl drop-in configuration.
func RenderConfig(p Profile) string {
	switch NormalizeProfile(string(p)) {
	case ProfileLowLatencyGaming:
		return `# Managed by Rahban (profile: low_latency_gaming) - safe reversible tuning
net.core.default_qdisc = fq_codel
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_fastopen = 3
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.core.netdev_max_backlog = 8192
net.core.somaxconn = 4096
`
	case ProfileHighThroughput:
		return `# Managed by Rahban (profile: high_throughput) - safe reversible tuning
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_fastopen = 3
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.ipv4.tcp_rmem = 4096 131072 33554432
net.ipv4.tcp_wmem = 4096 131072 33554432
net.core.netdev_max_backlog = 16384
net.core.somaxconn = 8192
`
	default:
		return `# Managed by Rahban (profile: balanced) - safe reversible tuning
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_fastopen = 3
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.core.netdev_max_backlog = 8192
net.core.somaxconn = 4096
`
	}
}

func readSysctlFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (m *Manager) Inspect(profile string) Status {
	prof := NormalizeProfile(profile)
	st := Status{
		Supported:          runtime.GOOS == "linux",
		OS:                 runtime.GOOS,
		DropInPath:         SysctlDropInPath,
		RecommendedProfile: prof,
		RecommendedConfig:  RenderConfig(prof),
		CanWriteSysctl:     runtime.GOOS == "linux" && os.Geteuid() == 0,
	}
	if runtime.GOOS != "linux" {
		return st
	}
	ccAvail := readSysctlFile("/proc/sys/net/ipv4/tcp_available_congestion_control")
	if ccAvail != "" {
		st.AvailableCC = strings.Fields(ccAvail)
		for _, cc := range st.AvailableCC {
			if cc == "bbr" {
				st.BBRAvailable = true
				break
			}
		}
	}
	st.CurrentCC = readSysctlFile("/proc/sys/net/ipv4/tcp_congestion_control")
	st.CurrentQdisc = readSysctlFile("/proc/sys/net/core/default_qdisc")
	st.CurrentMTUProbing = readSysctlFile("/proc/sys/net/ipv4/tcp_mtu_probing")
	st.CurrentFastOpen = readSysctlFile("/proc/sys/net/ipv4/tcp_fastopen")
	st.CurrentIPForward = readSysctlFile("/proc/sys/net/ipv4/ip_forward")
	st.CurrentRMemMax = readSysctlFile("/proc/sys/net/core/rmem_max")
	st.CurrentWMemMax = readSysctlFile("/proc/sys/net/core/wmem_max")
	if _, err := os.Stat(SysctlDropInPath); err == nil {
		st.DropInExists = true
	}
	return st
}

// Apply writes the allowlisted sysctl drop-in and reloads kernel parameters when running as root.
// When running unprivileged (e.g., systemd ProtectSystem=strict), it honestly reports RequiresRoot=true
// and returns the exact manual command so the operator can apply it safely.
func (m *Manager) Apply(ctx context.Context, profile string) ApplyResult {
	prof := NormalizeProfile(profile)
	cfg := RenderConfig(prof)
	manual := fmt.Sprintf("sudo tee %s > /dev/null <<'EOF'\n%sEOF\nsudo sysctl -p %s", SysctlDropInPath, cfg, SysctlDropInPath)

	if runtime.GOOS != "linux" {
		return ApplyResult{
			Applied:       false,
			RequiresRoot:  true,
			Profile:       prof,
			ConfigPath:    SysctlDropInPath,
			ConfigContent: cfg,
			ManualCommand: manual,
			Message:       "بهینه‌سازی sysctl/BBR فقط روی سیستم‌عامل لینوکس قابل اعمال است.",
		}
	}
	if os.Geteuid() != 0 {
		return ApplyResult{
			Applied:       false,
			RequiresRoot:  true,
			Profile:       prof,
			ConfigPath:    SysctlDropInPath,
			ConfigContent: cfg,
			ManualCommand: manual,
			Message:       "سرویس پنل با کاربر محدود (non-root) اجرا می‌شود. برای امنیت بیشتر، دستور آمادهٔ زیر را با sudo روی سرور اجرا کنید.",
		}
	}

	tmp := SysctlDropInPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(cfg), 0o644); err != nil {
		return ApplyResult{
			Applied: false, Profile: prof, ConfigPath: SysctlDropInPath,
			ConfigContent: cfg, ManualCommand: manual,
			Message: "خطا در نوشتن فایل تنظیمات sysctl: " + err.Error(),
		}
	}
	if err := os.Rename(tmp, SysctlDropInPath); err != nil {
		_ = os.Remove(tmp)
		return ApplyResult{
			Applied: false, Profile: prof, ConfigPath: SysctlDropInPath,
			ConfigContent: cfg, ManualCommand: manual,
			Message: "خطا در جایگزینی اتمیک فایل sysctl: " + err.Error(),
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(runCtx, "sysctl", "-e", "-p", SysctlDropInPath).CombinedOutput()
	if err != nil {
		return ApplyResult{
			Applied: false, Profile: prof, ConfigPath: SysctlDropInPath,
			ConfigContent: cfg, ManualCommand: manual,
			Message: fmt.Sprintf("فایل نوشته شد اما اجرای sysctl ناموفق بود: %v (%s)", err, strings.TrimSpace(string(out))),
		}
	}
	return ApplyResult{
		Applied: true, Profile: prof, ConfigPath: SysctlDropInPath,
		ConfigContent: cfg,
		Message:       fmt.Sprintf("پروفایل بهینه‌سازی %s (شامل BBR و تنظیم امن پکت‌ها) با موفقیت اعمال شد.", prof),
	}
}

// Rollback removes Rahban's sysctl drop-in and resets congestion control to cubic safely.
func (m *Manager) Rollback(ctx context.Context) ApplyResult {
	manual := fmt.Sprintf("sudo rm -f %s && sudo sysctl -w net.ipv4.tcp_congestion_control=cubic && sudo sysctl --system", SysctlDropInPath)
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return ApplyResult{
			Applied:       false,
			RequiresRoot:  true,
			ConfigPath:    SysctlDropInPath,
			ManualCommand: manual,
			Message:       "برای بازگردانی تنظیمات هسته به حالت پیش‌فرض، دستور زیر را با sudo اجرا کنید.",
		}
	}
	if err := os.Remove(SysctlDropInPath); err != nil && !os.IsNotExist(err) {
		return ApplyResult{
			Applied:       false,
			ConfigPath:    SysctlDropInPath,
			ManualCommand: manual,
			Message:       "خطا در حذف فایل تنظیمات sysctl: " + err.Error(),
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(runCtx, "sysctl", "-w", "net.ipv4.tcp_congestion_control=cubic").CombinedOutput(); err != nil {
		return ApplyResult{
			Applied:       false,
			ConfigPath:    SysctlDropInPath,
			ManualCommand: manual,
			Message:       fmt.Sprintf("فایل حذف شد اما بازگردانی tcp_congestion_control ناموفق بود: %v (%s)", err, strings.TrimSpace(string(out))),
		}
	}
	if out, err := exec.CommandContext(runCtx, "sysctl", "--system").CombinedOutput(); err != nil {
		return ApplyResult{
			Applied:       false,
			ConfigPath:    SysctlDropInPath,
			ManualCommand: manual,
			Message:       fmt.Sprintf("بازگردانی sysctl --system با خطا مواجه شد: %v (%s)", err, strings.TrimSpace(string(out))),
		}
	}
	return ApplyResult{
		Applied:    true,
		ConfigPath: SysctlDropInPath,
		Message:    "تنظیمات بهینه‌سازی راهبان حذف و هسته به حالت پیش‌فرض بازگردانده شد.",
	}
}
