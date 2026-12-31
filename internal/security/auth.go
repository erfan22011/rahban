package security

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"
)

type wsTicket struct {
	principal Principal
	expiresAt time.Time
}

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
	agentNonces map[string]int
	wsTickets   map[string]wsTicket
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
		agentNonces: make(map[string]int),
		wsTickets:   make(map[string]wsTicket),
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

// SetRateLimit dynamically updates the per-client requests/minute limit at runtime.
func (a *AuthManager) SetRateLimit(limitPerMin int) {
	if limitPerMin <= 0 {
		limitPerMin = 240
	}
	a.mu.Lock()
	a.limitPerMin = limitPerMin
	a.mu.Unlock()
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

const (
	maxNonces         = 10000
	maxNoncesPerAgent = 512
	maxNonceLength    = 128
	maxAgentIDLength  = 128
	maxWSTickets      = 256
	wsTicketTTL       = 30 * time.Second
)

// IssueWSTicket generates a cryptographically random, single-use, short-lived WebSocket ticket
// bound to the authenticated Principal. Tickets are never logged and storage is strictly bounded.
func (a *AuthManager) IssueWSTicket(p Principal) (string, time.Time, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", time.Time{}, err
	}
	ticket := hex.EncodeToString(raw)
	now := time.Now().UTC()
	exp := now.Add(wsTicketTTL)

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.wsTickets == nil {
		a.wsTickets = make(map[string]wsTicket)
	}
	// Prune expired tickets whenever cache is non-trivial or near cap.
	if len(a.wsTickets) >= maxWSTickets/2 {
		for k, v := range a.wsTickets {
			if !now.Before(v.expiresAt) {
				delete(a.wsTickets, k)
			}
		}
	}
	if len(a.wsTickets) >= maxWSTickets {
		return "", time.Time{}, errors.New("websocket ticket capacity exhausted")
	}
	a.wsTickets[ticket] = wsTicket{principal: p, expiresAt: exp}
	return ticket, exp, nil
}

// ConsumeWSTicket atomically validates and deletes a single-use WebSocket ticket.
func (a *AuthManager) ConsumeWSTicket(ticket string) (Principal, bool) {
	ticket = strings.TrimSpace(ticket)
	if len(ticket) != 64 {
		return Principal{}, false
	}
	now := time.Now().UTC()
	a.mu.Lock()
	defer a.mu.Unlock()
	entry, ok := a.wsTickets[ticket]
	if !ok {
		return Principal{}, false
	}
	delete(a.wsTickets, ticket)
	if !now.Before(entry.expiresAt) {
		return Principal{}, false
	}
	return entry.principal, true
}

// ValidateNonce prevents replay attacks using the default global bucket (kept for backward compatibility).
func (a *AuthManager) ValidateNonce(tsHeader, nonce string) bool {
	return a.ValidateNonceForAgent("global", tsHeader, nonce)
}

func isValidNonceToken(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f {
			return false
		}
	}
	return true
}

// ValidateNonceForAgent prevents replay attacks with per-agent nonce isolation and bounded global memory.
// One noisy or compromised agent cannot collide with or exhaust another agent's nonce quota.
// Rejects empty, oversized, null-byte, or control-character agentID/nonce values.
func (a *AuthManager) ValidateNonceForAgent(agentID, tsHeader, nonce string) bool {
	agentID = strings.TrimSpace(agentID)
	if !isValidNonceToken(agentID, maxAgentIDLength) {
		return false
	}
	if tsHeader == "" || !isValidNonceToken(nonce, maxNonceLength) {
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

	key := agentID + "\x00" + nonce
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.nonces == nil {
		a.nonces = make(map[string]time.Time)
	}
	if a.agentNonces == nil {
		a.agentNonces = make(map[string]int)
	}
	now := time.Now()
	// Prune expired entries lazily when either the agent bucket or global cache is heavily used.
	if len(a.nonces) >= maxNonces/2 || a.agentNonces[agentID] >= maxNoncesPerAgent {
		for k, exp := range a.nonces {
			if now.After(exp) {
				delete(a.nonces, k)
				if idx := strings.IndexByte(k, 0); idx > 0 {
					aid := k[:idx]
					if a.agentNonces[aid] <= 1 {
						delete(a.agentNonces, aid)
					} else {
						a.agentNonces[aid]--
					}
				}
			}
		}
	}
	if _, exists := a.nonces[key]; exists {
		return false
	}
	if a.agentNonces[agentID] >= maxNoncesPerAgent {
		return false // Fail closed for this agent without starving other agents.
	}
	if len(a.nonces) >= maxNonces {
		return false // Fail closed under global nonce flooding DoS.
	}
	a.nonces[key] = now.Add(3 * time.Minute)
	a.agentNonces[agentID]++
	return true
}
