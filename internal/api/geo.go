package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"sentinel/internal/security"
)

type GeoInfo struct {
	IP          string `json:"ip"`
	CountryCode string `json:"country_code"`
	Country     string `json:"country"`
	City        string `json:"city"`
	Label       string `json:"label"`
}

var (
	geoMu    sync.RWMutex
	geoCache = make(map[string]GeoInfo)
	geoHTTP  = &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: security.SafeDialContext(2 * time.Second),
		},
	}
)

// LookupIPLocation resolves real country/city for a public IP with in-memory caching.
// Private/loopback IPs return cleanly without making any external request.
func LookupIPLocation(ctx context.Context, ipStr string) GeoInfo {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return GeoInfo{IP: ipStr, Label: "UNKNOWN"}
	}
	if ip.IsLoopback() {
		return GeoInfo{IP: ipStr, CountryCode: "LO", Label: "LOCALHOST"}
	}
	if ip.IsPrivate() {
		return GeoInfo{IP: ipStr, CountryCode: "LAN", Label: "PRIVATE"}
	}

	geoMu.RLock()
	if cached, ok := geoCache[ipStr]; ok {
		geoMu.RUnlock()
		return cached
	}
	geoMu.RUnlock()

	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "https://ipwho.is/"+ipStr, nil)
	if err != nil {
		return GeoInfo{IP: ipStr, Label: "PUBLIC"}
	}
	resp, err := geoHTTP.Do(req)
	if err != nil {
		return GeoInfo{IP: ipStr, Label: "PUBLIC"}
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return GeoInfo{IP: ipStr, Label: "PUBLIC"}
	}
	var out struct {
		Success     bool   `json:"success"`
		CountryCode string `json:"country_code"`
		Country     string `json:"country"`
		City        string `json:"city"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil || !out.Success {
		return GeoInfo{IP: ipStr, Label: "PUBLIC"}
	}
	label := out.CountryCode
	if out.City != "" {
		label = fmt.Sprintf("%s · %s", out.CountryCode, out.City)
	}
	info := GeoInfo{
		IP:          ipStr,
		CountryCode: out.CountryCode,
		Country:     out.Country,
		City:        out.City,
		Label:       label,
	}
	geoMu.Lock()
	geoCache[ipStr] = info
	geoMu.Unlock()
	return info
}
