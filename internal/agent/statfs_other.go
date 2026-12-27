//go:build !linux

package agent

func diskUsagePercent(_ string) float64 {
	return 0
}
