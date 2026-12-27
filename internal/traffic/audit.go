package traffic

import (
	"math"

	"sentinel/internal/models"
)

const billingAnomalyThreshold = 1.15

// ComputeAudit compares real panel/user traffic against raw tunnel traffic and datacenter-billed
// traffic per server to expose encapsulation overhead and potential billing multiplier inflation.
func ComputeAudit(servers []*models.Server, records []models.TrafficRecord) models.TrafficAuditSummary {
	latest := make(map[string]models.TrafficRecord, len(records))
	for _, r := range records {
		prev, ok := latest[r.ServerID]
		if !ok || r.RecordedAt.After(prev.RecordedAt) {
			latest[r.ServerID] = r
		}
	}

	var sum models.TrafficAuditSummary
	sum.Items = make([]models.TrafficAuditItem, 0, len(servers))

	for _, s := range servers {
		rec := latest[s.ID]
		realGB := round2(rec.RealPayloadGB)
		rawGB := round2(rec.TunnelRawGB)
		billedGB := round2(rec.DatacenterBilledGB)

		overheadGB := 0.0
		overheadPct := 0.0
		if rawGB > 0 || realGB > 0 {
			overheadGB = round2(rawGB - realGB)
			if overheadGB < 0 {
				overheadGB = 0
			}
			if realGB > 0 {
				overheadPct = round1((overheadGB / realGB) * 100.0)
			}
		}

		multiplier := 0.0
		anomaly := false
		if billedGB > 0 && realGB > 0 {
			multiplier = round2(billedGB / realGB)
			if multiplier > billingAnomalyThreshold {
				anomaly = true
				sum.AnomalyCount++
			}
		}

		sum.TotalRealPayloadGB += realGB
		sum.TotalTunnelRawGB += rawGB
		sum.TotalOverheadGB += overheadGB
		sum.TotalBilledGB += billedGB

		sum.Items = append(sum.Items, models.TrafficAuditItem{
			ServerID:           s.ID,
			ServerName:         s.Name,
			IP:                 s.IP,
			Location:           s.Location,
			RealPayloadGB:      realGB,
			TunnelRawGB:        rawGB,
			OverheadGB:         overheadGB,
			OverheadPct:        overheadPct,
			DatacenterBilledGB: billedGB,
			BillingMultiplier:  multiplier,
			RatioAnomaly:       anomaly,
			Notes:              rec.Notes,
		})
	}

	sum.TotalRealPayloadGB = round2(sum.TotalRealPayloadGB)
	sum.TotalTunnelRawGB = round2(sum.TotalTunnelRawGB)
	sum.TotalOverheadGB = round2(sum.TotalOverheadGB)
	sum.TotalBilledGB = round2(sum.TotalBilledGB)
	if sum.TotalRealPayloadGB > 0 {
		sum.TotalOverheadPct = round1((sum.TotalOverheadGB / sum.TotalRealPayloadGB) * 100.0)
	}
	return sum
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }
func round2(v float64) float64 { return math.Round(v*100) / 100 }
