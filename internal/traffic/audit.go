package traffic

import (
	"math"
	"sort"

	"sentinel/internal/models"
)

const (
	noMultiplierThreshold   = 1.05
	billingAnomalyThreshold = 1.15
)

// ComputeAudit compares real panel/user traffic against raw tunnel traffic and datacenter-billed
// traffic per server (and optional specific tunnel) to expose encapsulation overhead and potential
// billing multiplier inflation.
func ComputeAudit(servers []*models.Server, records []models.TrafficRecord) models.TrafficAuditSummary {
	// Keep the latest record per (server_id, tunnel_id) key.
	latest := make(map[string]models.TrafficRecord, len(records))
	for _, r := range records {
		key := r.ServerID + "|" + r.TunnelID
		prev, ok := latest[key]
		if !ok || r.RecordedAt.After(prev.RecordedAt) {
			latest[key] = r
		}
	}

	var sum models.TrafficAuditSummary
	sum.Items = make([]models.TrafficAuditItem, 0, len(servers)+len(latest))

	buildItem := func(s *models.Server, rec models.TrafficRecord) models.TrafficAuditItem {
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
		multiplierPct := 0.0
		verdict := "pending"
		anomaly := false
		if billedGB > 0 && realGB > 0 {
			multiplier = round2(billedGB / realGB)
			multiplierPct = round1((multiplier - 1.0) * 100.0)
			switch {
			case multiplier > billingAnomalyThreshold:
				anomaly = true
				verdict = "high_multiplier"
				sum.AnomalyCount++
			case multiplier <= noMultiplierThreshold:
				verdict = "no_multiplier"
			default:
				verdict = "normal_overhead"
			}
		}

		sum.TotalRealPayloadGB += realGB
		sum.TotalTunnelRawGB += rawGB
		sum.TotalOverheadGB += overheadGB
		sum.TotalBilledGB += billedGB

		return models.TrafficAuditItem{
			ServerID:             s.ID,
			ServerName:           s.Name,
			TunnelID:             rec.TunnelID,
			TunnelName:           rec.TunnelName,
			IP:                   s.IP,
			Location:             s.Location,
			RealPayloadGB:        realGB,
			TunnelRawGB:          rawGB,
			OverheadGB:           overheadGB,
			OverheadPct:          overheadPct,
			DatacenterBilledGB:   billedGB,
			BillingMultiplier:    multiplier,
			BillingMultiplierPct: multiplierPct,
			MultiplierVerdict:    verdict,
			RatioAnomaly:         anomaly,
			Notes:                rec.Notes,
		}
	}

	// Emit rows in server order so callers and UI always see consistent ordering.
	byServer := make(map[string][]models.TrafficRecord, len(servers))
	for _, rec := range latest {
		byServer[rec.ServerID] = append(byServer[rec.ServerID], rec)
	}
	for _, s := range servers {
		recs := byServer[s.ID]
		if len(recs) == 0 {
			sum.Items = append(sum.Items, buildItem(s, models.TrafficRecord{ServerID: s.ID}))
			continue
		}
		sort.Slice(recs, func(i, j int) bool {
			return recs[i].TunnelID < recs[j].TunnelID
		})
		for _, rec := range recs {
			sum.Items = append(sum.Items, buildItem(s, rec))
		}
		delete(byServer, s.ID)
	}
	// Include any orphan records whose server was removed.
	orphanIDs := make([]string, 0, len(byServer))
	for sid := range byServer {
		orphanIDs = append(orphanIDs, sid)
	}
	sort.Strings(orphanIDs)
	for _, sid := range orphanIDs {
		for _, rec := range byServer[sid] {
			s := &models.Server{ID: rec.ServerID, Name: rec.ServerName, Location: rec.Location}
			sum.Items = append(sum.Items, buildItem(s, rec))
		}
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
