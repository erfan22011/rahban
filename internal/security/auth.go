package security

import (
	"crypto/subtle"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Role defines RBAC permission level for API callers.
type Role string

const (
	RoleAdmin    Role = "admin"
	RoleOperator Role = "operator"
	RoleViewer   Role = "viewer"
)

// Principal identifies an authenticated caller.
type Principal struct {
	Name string
	Role Role
}

// AuthManager provides constant-time API token authentication, RBAC, rate limiting, and replay protection.
type AuthManager struct {
	adminToken string
	devMode    bool

	mu          sync.Mutex
	rateBuckets map[string][]time.Time
	limitPerMin int
	nonces      map[string]time.Time
}

func NewAuthManager(adminToken string, limitPerMin int, devMode bool) *AuthManager {
	if limitPerMin <= 0 {
		limitPerMin = 240
	}
	return &AuthManager{
		adminToken:  adminToken,
		devMode:     devMode,
		rateBuckets: make(map[string][]time.Time),
		limitPerMin: limitPerMin,
		nonces:      make(map[string]time.Time),
	}
}

func (a *AuthManager) Authenticate(bearer string) (Principal, bool) {
	a.mu.Lock()
	tok := a.adminToken
	a.mu.Unlock()
	if bearer != "" && subtle.ConstantTimeCompare([]byte(bearer), []byte(tok)) == 1 {
		return Principal{Name: "admin", Role: RoleAdmin}, true
	}
	if a.devMode && bearer == "" {
		return Principal{Name: "local-dev", Role: RoleViewer}, true
	}
	return Principal{}, false
}

// RotateAdminToken verifies the current token and updates it in memory immediately.
func (a *AuthManager) RotateAdminToken(current, next string) error {
	next = strings.TrimSpace(next)
	if len(next) < 16 {
		return errors.New("توکن جدید باید حداقل ۱۶ کاراکتر باشد")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if subtle.ConstantTimeCompare([]byte(current), []byte(a.adminToken)) != 1 {
		return errors.New("توکن فعلی اشتباه است")
	}
	a.adminToken = next
	return nil
}

func (a *AuthManager) CanPerform(role Role, required Role) bool {
	order := map[Role]int{
		RoleViewer:   1,
		RoleOperator: 2,
		RoleAdmin:    3,
	}
	return order[role] >= order[required]
}

// AllowRate enforces a sliding-window per-client rate limit.
func (a *AuthManager) AllowRate(clientKey string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-time.Minute)
	entries := a.rateBuckets[clientKey]
	kept := entries[:0]
	for _, ts := range entries {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= a.limitPerMin {
		a.rateBuckets[clientKey] = kept
		return false
	}
	a.rateBuckets[clientKey] = append(kept, now)
	// Periodically prune empty buckets to prevent unbounded map growth.
	if len(a.rateBuckets) > 1024 {
		for k, v := range a.rateBuckets {
			if len(v) == 0 || v[len(v)-1].Before(cutoff) {
				delete(a.rateBuckets, k)
			}
		}
	}
	return true
}

// ValidateNonce prevents replay attacks for Agent requests using timestamp + nonce.
func (a *AuthManager) ValidateNonce(tsHeader, nonce string) bool {
	if tsHeader == "" || nonce == "" {
		return false
	}
	unixSec, err := strconv.ParseInt(tsHeader, 10, 64)
	if err != nil {
		return false
	}
	reqTime := time.Unix(unixSec, 0)
	if time.Since(reqTime).Abs() > 2*time.Minute {
		return false
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	for k, exp := range a.nonces {
		if now.After(exp) {
			delete(a.nonces, k)
		}
	}
	if _, exists := a.nonces[nonce]; exists {
		return false
	}
	a.nonces[nonce] = now.Add(3 * time.Minute)
	return true
}
