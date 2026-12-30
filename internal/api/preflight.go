package api

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"sentinel/internal/agent"
)

var (
	ipv4ExtractRe = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	pingStatRe    = regexp.MustCompile(`(?i)([\d.]+)% packet loss`)
	pingRttRe     = regexp.MustCompile(`=\s*([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)\s*ms`)
)

type PreflightCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass | warn | fail
	Detail string `json:"detail"`
}

type PreflightReport struct {
	TargetIP      string           `json:"target_ip"`
	LocalGeo      GeoInfo          `json:"local_geo"`
	RemoteGeo     GeoInfo          `json:"remote_geo"`
	Reachable     bool             `json:"reachable"`
	AvgRTTMs      float64          `json:"avg_rtt_ms"`
	MinRTTMs      float64          `json:"min_rtt_ms"`
	MaxRTTMs      float64          `json:"max_rtt_ms"`
	JitterMs      float64          `json:"jitter_ms"`
	PacketLossPct float64          `json:"packet_loss_percent"`
	PortsChecked  []string         `json:"ports_checked"`
	Checks        []PreflightCheck `json:"checks"`
	TestedAt      time.Time        `json:"tested_at"`
}

func extractHostIP(ep string) string {
	ep = strings.TrimSpace(ep)
	if host, _, err := net.SplitHostPort(ep); err == nil && net.ParseIP(host) != nil {
		return host
	}
	if ip := net.ParseIP(ep); ip != nil {
		return ip.String()
	}
	if m := ipv4ExtractRe.FindString(ep); m != "" && net.ParseIP(m) != nil {
		return m
	}
	return ""
}

func parsePortList(portsRaw, remoteEP string) ([]int, []string) {
	seen := make(map[int]bool)
	out := make([]int, 0)
	invalid := make([]string, 0)
	add := func(p int) {
		if p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if _, portStr, err := net.SplitHostPort(strings.TrimSpace(remoteEP)); err == nil {
		if p, err := strconv.Atoi(portStr); err == nil {
			if p >= 1 && p <= 65535 {
				add(p)
			} else {
				invalid = append(invalid, portStr)
			}
		} else {
			invalid = append(invalid, portStr)
		}
	}
	for _, tok := range strings.FieldsFunc(portsRaw, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		// Support Backhaul mapping syntax: listen_port=target_port (e.g. 8080=9000)
		if strings.Contains(tok, "=") {
			parts := strings.SplitN(tok, "=", 2)
			lp, lerr := strconv.Atoi(strings.TrimSpace(parts[0]))
			rp, rerr := strconv.Atoi(strings.TrimSpace(parts[1]))
			if lerr == nil && rerr == nil && lp >= 1 && lp <= 65535 && rp >= 1 && rp <= 65535 {
				add(lp)
			} else {
				invalid = append(invalid, tok)
			}
			continue
		}
		if p, err := strconv.Atoi(tok); err == nil && p >= 1 && p <= 65535 {
			add(p)
		} else {
			invalid = append(invalid, tok)
		}
	}
	return out, invalid
}

func localHostIPs() map[string]bool {
	out := map[string]bool{"127.0.0.1": true, "::1": true}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
				out[ipNet.IP.String()] = true
			}
		}
	}
	return out
}

// pickRemoteProbeIP avoids pinging this Core host's own loopback IP.
// If remoteIP is local and localIP is a different non-local IP, probe localIP instead.
func pickRemoteProbeIP(localIP, remoteIP string) (targetIP string, swapped bool, sameHost bool) {
	localIPs := localHostIPs()
	remoteIsLocal := remoteIP == "" || localIPs[remoteIP]
	localIsLocal := localIP == "" || localIPs[localIP]
	if !remoteIsLocal {
		return remoteIP, false, false
	}
	if !localIsLocal {
		return localIP, true, false
	}
	return remoteIP, false, true
}

func runRealPreflight(ctx context.Context, localEP, remoteEP, ifaceName, portsRaw string, routes []string) PreflightReport {
	rep := PreflightReport{
		TestedAt:     time.Now().UTC(),
		Checks:       make([]PreflightCheck, 0, 8),
		PortsChecked: make([]string, 0),
	}

	localIP := extractHostIP(localEP)
	remoteIP := extractHostIP(remoteEP)
	probeIP, swapped, sameHost := pickRemoteProbeIP(localIP, remoteIP)
	rep.TargetIP = probeIP
	if localIP != "" {
		rep.LocalGeo = LookupIPLocation(ctx, localIP)
	}
	if remoteIP != "" {
		rep.RemoteGeo = LookupIPLocation(ctx, remoteIP)
	}

	// 1. Validate interface
	if ifaceName != "" {
		rep.Checks = append(rep.Checks, PreflightCheck{
			Name: "Interface / Service", Status: "pass", Detail: ifaceName,
		})
	} else {
		rep.Checks = append(rep.Checks, PreflightCheck{
			Name: "Interface / Service", Status: "warn", Detail: "not specified (auto on apply)",
		})
	}

	// 2. Validate endpoints
	if localIP != "" && remoteIP != "" {
		rep.Checks = append(rep.Checks, PreflightCheck{
			Name: "Endpoints IP", Status: "pass", Detail: fmt.Sprintf("%s → %s", localIP, remoteIP),
		})
	} else {
		rep.Checks = append(rep.Checks, PreflightCheck{
			Name: "Endpoints IP", Status: "warn", Detail: "incomplete local/remote IP",
		})
	}

	// 3. Validate CIDR routes
	if len(routes) == 0 {
		rep.Checks = append(rep.Checks, PreflightCheck{
			Name: "Routing CIDR", Status: "pass", Detail: "default routing table",
		})
	} else {
		allValid := true
		for _, r := range routes {
			if _, _, err := net.ParseCIDR(strings.TrimSpace(r)); err != nil {
				allValid = false
				rep.Checks = append(rep.Checks, PreflightCheck{
					Name: "Routing CIDR", Status: "fail", Detail: "invalid CIDR: " + r,
				})
			}
		}
		if allValid {
			rep.Checks = append(rep.Checks, PreflightCheck{
				Name: "Routing CIDR", Status: "pass", Detail: strings.Join(routes, ", "),
			})
		}
	}

	// 4. Real ICMP ping probe to REMOTE peer IP (never self-loopback!)
	if sameHost {
		rep.Checks = append(rep.Checks, PreflightCheck{
			Name:   "Real ICMP Probe",
			Status: "warn",
			Detail: "loopback skipped (both endpoints point to this Core host — select two distinct servers)",
		})
	} else if probeIP != "" {
		if pingBin, err := exec.LookPath("ping"); err == nil {
			runCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			args := []string{"-c", "3", "-W", "2", probeIP}
			if runtime.GOOS == "windows" {
				args = []string{"-n", "3", "-w", "2000", probeIP}
			}
			outBytes, _ := exec.CommandContext(runCtx, pingBin, args...).CombinedOutput()
			out := string(outBytes)
			loss := 100.0
			if m := pingStatRe.FindStringSubmatch(out); len(m) == 2 {
				if v, err := strconv.ParseFloat(m[1], 64); err == nil {
					loss = v
				}
			}
			rep.PacketLossPct = loss
			dirLabel := "→ " + probeIP
			if swapped {
				dirLabel = "→ " + probeIP + " (peer)"
			}
			if m := pingRttRe.FindStringSubmatch(out); len(m) == 5 {
				rep.MinRTTMs, _ = strconv.ParseFloat(m[1], 64)
				rep.AvgRTTMs, _ = strconv.ParseFloat(m[2], 64)
				rep.MaxRTTMs, _ = strconv.ParseFloat(m[3], 64)
				rep.JitterMs, _ = strconv.ParseFloat(m[4], 64)
				rep.Reachable = loss < 100
				status := "pass"
				if loss >= 50 {
					status = "fail"
				} else if loss > 0 {
					status = "warn"
				}
				rep.Checks = append(rep.Checks, PreflightCheck{
					Name:   "Real ICMP Probe",
					Status: status,
					Detail: fmt.Sprintf("%s | RTT avg %.2f ms (min %.2f / max %.2f / jitter %.2f) • loss %.1f%%", dirLabel, rep.AvgRTTMs, rep.MinRTTMs, rep.MaxRTTMs, rep.JitterMs, loss),
				})
			} else if runtime.GOOS == "linux" {
				rep.Checks = append(rep.Checks, PreflightCheck{
					Name:   "Real ICMP Probe",
					Status: "fail",
					Detail: fmt.Sprintf("no ICMP reply from %s (loss %.0f%%)", probeIP, loss),
				})
			}
		}
	}

	// 5. Real TCP port probes & strict validation (1..65535)
	ports, invalidPorts := parsePortList(portsRaw, remoteEP)
	if len(invalidPorts) > 0 {
		rep.Checks = append(rep.Checks, PreflightCheck{
			Name:   "Port Validation",
			Status: "fail",
			Detail: fmt.Sprintf("پورت نامعتبر: %s (محدوده مجاز 1 تا 65535 است)", strings.Join(invalidPorts, ", ")),
		})
	}
	if len(ports) == 0 && len(invalidPorts) == 0 {
		rep.Checks = append(rep.Checks, PreflightCheck{
			Name: "TCP Port Probe", Status: "warn", Detail: "پورت TCP مشخص نشده (پروتکل لایه ۳ مثل GRE/IPIP فقط از IP استفاده می‌کند)",
		})
	} else if len(ports) > 0 && probeIP != "" && !sameHost {
		for _, p := range ports {
			addr := net.JoinHostPort(probeIP, strconv.Itoa(p))
			ok, rtt := agent.ProbeEndpoint(addr, 1500*time.Millisecond)
			if ok {
				rep.PortsChecked = append(rep.PortsChecked, fmt.Sprintf("%d:open(%.1fms)", p, rtt))
				rep.Checks = append(rep.Checks, PreflightCheck{
					Name: fmt.Sprintf("TCP Port %d", p), Status: "pass", Detail: fmt.Sprintf("%s OPEN (%.2f ms)", probeIP, rtt),
				})
			} else {
				rep.PortsChecked = append(rep.PortsChecked, fmt.Sprintf("%d:closed", p))
				rep.Checks = append(rep.Checks, PreflightCheck{
					Name: fmt.Sprintf("TCP Port %d", p), Status: "warn", Detail: fmt.Sprintf("%s not listening yet (normal before starting new tunnel service)", probeIP),
				})
			}
		}
	}
	return rep
}
