package agent

import (
	"bufio"
	"context"
	"math"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"sentinel/internal/models"
)

type cpuSample struct {
	idle  uint64
	total uint64
	at    time.Time
}

type netSample struct {
	rxBytes uint64
	txBytes uint64
	at      time.Time
}

var (
	metricsMu   sync.Mutex
	lastCPU     cpuSample
	lastNet     netSample
	haveLastCPU bool
	haveLastNet bool
)

// CollectHostMetrics reads real OS counters from Linux /proc and syscall.Statfs.
// On non-Linux hosts or when probes cannot run, health booleans default to false (never fabricated true).
func CollectHostMetrics(ctx context.Context, probeAddr string, netIfs []models.NetInterface, tunServices []models.Tunnel) models.ServerMetrics {
	now := time.Now().UTC()
	m := models.ServerMetrics{
		RecordedAt:     now,
		ICMPReachable:  false,
		ServiceHealthy: false,
		TunnelHealthy:  false,
	}

	if runtime.GOOS == "linux" {
		m.CPUPercent = round1(readCPUUsage())
		m.RAMPercent = round1(readRAMUsage())
		m.DiskPercent = round1(diskUsagePercent("/"))
		rxMbps, txMbps := readNetThroughputMbps()
		m.RxMbps = round1(rxMbps)
		m.TxMbps = round1(txMbps)
		m.ActiveConnections = countActiveTCPConnections()
	}

	// Real TCP reachability probe if a target endpoint is configured; otherwise check loopback / Core.
	if probeAddr != "" {
		ok, lat := ProbeEndpoint(probeAddr, 2*time.Second)
		m.ICMPReachable = ok
		if ok {
			m.LatencyMs = round1(lat)
			m.PacketLossPercent = 0
		} else {
			m.PacketLossPercent = 100
		}
	}

	// Service health: true only if agent/systemd reports healthy (never blindly true).
	if runtime.GOOS == "linux" {
		m.ServiceHealthy = checkLocalServiceHealth(ctx, tunServices)
	}

	// Tunnel health: evaluate real tunnel interfaces + discovered tunnel services.
	// If no tunnels exist on this host yet, TunnelHealthy remains true only when no tunnel is down.
	tunCount := 0
	allUp := true
	for _, n := range netIfs {
		if n.IsTun {
			tunCount++
			if n.State != "up" && n.State != "unknown" {
				allUp = false
			}
		}
	}
	if tunCount > 0 {
		m.TunnelHealthy = allUp
	} else {
		// No tunnel interfaces present yet; do not falsely claim healthy tunnel connectivity.
		m.TunnelHealthy = len(tunServices) > 0 && m.ServiceHealthy
	}

	return m
}

func round1(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return math.Round(v*10) / 10
}

func readCPUUsage() float64 {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return 0
	}
	fields := strings.Fields(sc.Text())
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0
	}
	var total, idle uint64
	for i := 1; i < len(fields); i++ {
		v, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			continue
		}
		total += v
		if i == 4 || i == 5 { // idle + iowait
			idle += v
		}
	}
	now := time.Now()
	metricsMu.Lock()
	defer metricsMu.Unlock()
	if !haveLastCPU {
		lastCPU = cpuSample{idle: idle, total: total, at: now}
		haveLastCPU = true
		return 0
	}
	dt := float64(total - lastCPU.total)
	di := float64(idle - lastCPU.idle)
	lastCPU = cpuSample{idle: idle, total: total, at: now}
	if dt <= 0 {
		return 0
	}
	pct := ((dt - di) / dt) * 100.0
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return pct
}

func readRAMUsage() float64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()
	var totalKB, availKB uint64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				totalKB, _ = strconv.ParseUint(fields[1], 10, 64)
			}
		} else if strings.HasPrefix(line, "MemAvailable:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				availKB, _ = strconv.ParseUint(fields[1], 10, 64)
			}
		}
	}
	if totalKB == 0 {
		return 0
	}
	used := float64(totalKB - availKB)
	return (used / float64(totalKB)) * 100.0
}

func isVirtualNetIface(iface string) bool {
	if iface == "lo" || iface == "" {
		return true
	}
	for _, pfx := range []string{
		"gre", "gretap", "erspan", "ip6gre", "ip6tnl", "ipip", "sit",
		"tun", "tap", "wg", "vxlan",
		"docker", "veth", "br-", "virbr", "flannel", "cni", "kube",
		"cali", "tailscale", "zt", "warp", "CloudflareWARP",
	} {
		if strings.HasPrefix(iface, pfx) {
			return true
		}
	}
	return false
}

func readNetThroughputMbps() (rxMbps, txMbps float64) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	var rxTotal, txTotal uint64
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		if lineNo <= 2 {
			continue
		}
		line := sc.Text()
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		iface := strings.TrimSpace(line[:colon])
		if isVirtualNetIface(iface) {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 10 {
			continue
		}
		rx, _ := strconv.ParseUint(fields[0], 10, 64)
		tx, _ := strconv.ParseUint(fields[8], 10, 64)
		rxTotal += rx
		txTotal += tx
	}
	now := time.Now()
	metricsMu.Lock()
	defer metricsMu.Unlock()
	if !haveLastNet {
		lastNet = netSample{rxBytes: rxTotal, txBytes: txTotal, at: now}
		haveLastNet = true
		return 0, 0
	}
	elapsed := now.Sub(lastNet.at).Seconds()
	if elapsed <= 0.1 {
		return 0, 0
	}
	var drx, dtx uint64
	if rxTotal >= lastNet.rxBytes {
		drx = rxTotal - lastNet.rxBytes
	}
	if txTotal >= lastNet.txBytes {
		dtx = txTotal - lastNet.txBytes
	}
	lastNet = netSample{rxBytes: rxTotal, txBytes: txTotal, at: now}
	rxMbps = (float64(drx) * 8.0) / (elapsed * 1_000_000.0)
	txMbps = (float64(dtx) * 8.0) / (elapsed * 1_000_000.0)
	return rxMbps, txMbps
}

func countActiveTCPConnections() int {
	count := 0
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) >= 4 && fields[3] == "01" { // TCP_ESTABLISHED
				count++
			}
		}
		_ = f.Close()
	}
	return count
}

func checkLocalServiceHealth(ctx context.Context, tunServices []models.Tunnel) bool {
	systemctl, err := exec.LookPath("systemctl")
	if err != nil {
		return false
	}
	// If Rahban-managed backhaul services exist, verify at least one isn't in failed state.
	cCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cCtx, systemctl, "is-system-running").Output()
	state := strings.TrimSpace(string(out))
	// "running" or "degraded" (when unrelated distro units fail) means systemd is alive;
	// check Rahban-managed services specifically if present.
	if err != nil && state != "degraded" && state != "running" {
		return false
	}
	for _, ts := range tunServices {
		if strings.HasPrefix(ts.InterfaceName, "rahban-bh-") {
			sCtx, sCancel := context.WithTimeout(ctx, 2*time.Second)
			sOut, sErr := exec.CommandContext(sCtx, systemctl, "is-active", ts.InterfaceName).Output()
			sCancel()
			if sErr != nil || strings.TrimSpace(string(sOut)) != "active" {
				return false
			}
		}
	}
	return true
}
