package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"sentinel/internal/models"
)

// SnapshotState is the persisted state structure written atomically to disk.
// This zero-CGO store guarantees reliable single-node persistence on Linux & Windows
// while keeping the exact schema mirrored in migrations/001_init.sql and 001_init_postgres.sql.
type SnapshotState struct {
	Servers            map[string]*models.Server            `json:"servers"`
	Tunnels            map[string]*models.Tunnel            `json:"tunnels"`
	CloudflareAccounts map[string]*models.CloudflareAccount `json:"cloudflare_accounts"`
	DNSRecords         map[string]*models.DNSRecord         `json:"dns_records"`
	Backups            map[string]*models.BackupRecord      `json:"backups"`
	EnrollmentTokens   map[string]*models.EnrollmentToken   `json:"enrollment_tokens"`
	Certificates       map[string]*models.IssuedCertificate `json:"certificates"`
	Commands           map[string]*models.AgentCommand      `json:"commands"`
	Events             []models.Event                       `json:"events"`
	AuditLogs          []models.AuditLog                    `json:"audit_logs"`
	LoadBalancer       models.LoadBalancerConfig            `json:"load_balancer"`
	TrafficSplit       models.TrafficSplitConfig            `json:"traffic_split"`
	TrafficRecords     []models.TrafficRecord               `json:"traffic_records,omitempty"`
	DismissedTunnels   map[string]bool                      `json:"dismissed_tunnels,omitempty"`
	ServerSecrets      map[string]string                    `json:"server_secrets,omitempty"`
	CloudflareSecrets  map[string]string                    `json:"cloudflare_secrets,omitempty"`
	Settings           models.Settings                      `json:"settings"`
}

// Store provides thread-safe atomic CRUD operations with dirty batching.
type Store struct {
	mu       sync.RWMutex
	filePath string
	state    SnapshotState
}

func DefaultSettings() models.Settings {
	return models.Settings{
		MonitorNormalSec: 15,
		MonitorFastSec:   5,
		BackupRetention:  20,
		RateLimitPerMin:  1200,
		Failover: models.FailoverPolicy{
			Enabled:              true,
			MinIndependentChecks: 3,
			HysteresisThreshold:  3,
			RecoveryThreshold:    3,
			CooldownSec:          60,
			MaxLatencyMs:         250,
			MaxPacketLossPct:     15,
			AutoSwitchCloudflare: true,
		},
		Recovery: models.RecoveryPolicy{
			Enabled:              true,
			MaxAttemptsPerWindow: 3,
			WindowSec:            300,
			CooldownSec:          45,
			RequireBackupFirst:   true,
			AutoReturnToStandby:  true,
		},
	}
}

func DefaultLBConfig() models.LoadBalancerConfig {
	return models.LoadBalancerConfig{
		Enabled:          false, // CRITICAL: MUST default to false
		Strategy:         "weighted",
		SessionAffinity:  true,
		ExcludeUnhealthy: true,
		Members:          []models.LBMemberState{},
		UpdatedAt:        time.Now().UTC(),
	}
}

func NewStore(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	fp := filepath.Join(dataDir, "sentinel_state.json")
	s := &Store{
		filePath: fp,
		state: SnapshotState{
			Servers:            make(map[string]*models.Server),
			Tunnels:            make(map[string]*models.Tunnel),
			CloudflareAccounts: make(map[string]*models.CloudflareAccount),
			DNSRecords:         make(map[string]*models.DNSRecord),
			Backups:            make(map[string]*models.BackupRecord),
			EnrollmentTokens:   make(map[string]*models.EnrollmentToken),
			Certificates:       make(map[string]*models.IssuedCertificate),
			Commands:           make(map[string]*models.AgentCommand),
			Events:             []models.Event{},
			AuditLogs:          []models.AuditLog{},
			LoadBalancer:       DefaultLBConfig(),
			TrafficSplit: models.TrafficSplitConfig{
				Enabled:         false, // Optional traffic separation strictly OFF by default
				AffinityMode:    "flow_hash",
				AutoExcludeDown: true,
				Rules:           []models.TrafficSplitRule{},
				ActiveShares:    make(map[string]float64),
			},
			Settings:           DefaultSettings(),
		},
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) load() error {
	raw, err := os.ReadFile(s.filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if len(raw) == 0 {
		return nil
	}
	var loaded SnapshotState
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return err
	}
	if loaded.Servers == nil {
		loaded.Servers = make(map[string]*models.Server)
	}
	if loaded.Tunnels == nil {
		loaded.Tunnels = make(map[string]*models.Tunnel)
	}
	if loaded.CloudflareAccounts == nil {
		loaded.CloudflareAccounts = make(map[string]*models.CloudflareAccount)
	}
	if loaded.DNSRecords == nil {
		loaded.DNSRecords = make(map[string]*models.DNSRecord)
	}
	if loaded.Backups == nil {
		loaded.Backups = make(map[string]*models.BackupRecord)
	}
	if loaded.EnrollmentTokens == nil {
		loaded.EnrollmentTokens = make(map[string]*models.EnrollmentToken)
	}
	if loaded.Certificates == nil {
		loaded.Certificates = make(map[string]*models.IssuedCertificate)
	}
	if loaded.Commands == nil {
		loaded.Commands = make(map[string]*models.AgentCommand)
	}
	if loaded.Settings.MonitorNormalSec == 0 {
		loaded.Settings = DefaultSettings()
	}
	if loaded.TrafficSplit.ActiveShares == nil {
		loaded.TrafficSplit.ActiveShares = make(map[string]float64)
	}
	if loaded.TrafficSplit.Rules == nil {
		loaded.TrafficSplit.Rules = []models.TrafficSplitRule{}
	}
	if loaded.TrafficSplit.AffinityMode == "" {
		loaded.TrafficSplit.AffinityMode = "flow_hash"
	}
	if loaded.DismissedTunnels == nil {
		loaded.DismissedTunnels = make(map[string]bool)
	}
	// Restore AES-256-GCM encrypted secrets kept out of API JSON tags (json:"-").
	for id, enc := range loaded.ServerSecrets {
		if srv, ok := loaded.Servers[id]; ok && enc != "" {
			srv.AuthSecretEnc = enc
			srv.HasSecret = true
		}
	}
	for id, enc := range loaded.CloudflareSecrets {
		if acc, ok := loaded.CloudflareAccounts[id]; ok && enc != "" {
			acc.TokenEncrypted = enc
		}
	}
	s.state = loaded
	return nil
}

func (s *Store) saveLocked() error {
	// Sync AES-256-GCM encrypted secrets into disk-only maps so restarts NEVER wipe credentials.
	if len(s.state.Servers) > 0 {
		if s.state.ServerSecrets == nil {
			s.state.ServerSecrets = make(map[string]string)
		}
		for id := range s.state.ServerSecrets {
			if _, ok := s.state.Servers[id]; !ok {
				delete(s.state.ServerSecrets, id)
			}
		}
		for id, srv := range s.state.Servers {
			if srv != nil && srv.AuthSecretEnc != "" {
				s.state.ServerSecrets[id] = srv.AuthSecretEnc
			}
		}
	}
	if len(s.state.CloudflareAccounts) > 0 {
		if s.state.CloudflareSecrets == nil {
			s.state.CloudflareSecrets = make(map[string]string)
		}
		for id := range s.state.CloudflareSecrets {
			if _, ok := s.state.CloudflareAccounts[id]; !ok {
				delete(s.state.CloudflareSecrets, id)
			}
		}
		for id, acc := range s.state.CloudflareAccounts {
			if acc != nil && acc.TokenEncrypted != "" {
				s.state.CloudflareSecrets[id] = acc.TokenEncrypted
			}
		}
	}
	data, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.filePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.filePath)
}

func (s *Store) Persist() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

// --- Servers ---

func (s *Store) UpsertServer(srv *models.Server) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *srv
	s.state.Servers[srv.ID] = &cp
	return s.saveLocked()
}

func (s *Store) GetServer(id string) (*models.Server, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	srv, ok := s.state.Servers[id]
	if !ok {
		return nil, false
	}
	cp := *srv
	return &cp, true
}

func (s *Store) ListServers() []*models.Server {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*models.Server, 0, len(s.state.Servers))
	for _, v := range s.state.Servers {
		cp := *v
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Store) DeleteServer(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.state.Servers, id)
	return s.saveLocked()
}

// --- Tunnels ---

func (s *Store) UpsertTunnel(t *models.Tunnel) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *t
	s.state.Tunnels[t.ID] = &cp
	return s.saveLocked()
}

func (s *Store) GetTunnel(id string) (*models.Tunnel, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.state.Tunnels[id]
	if !ok {
		return nil, false
	}
	cp := *t
	return &cp, true
}

func (s *Store) ListTunnels() []*models.Tunnel {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*models.Tunnel, 0, len(s.state.Tunnels))
	for _, v := range s.state.Tunnels {
		cp := *v
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Store) DeleteTunnel(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.state.Tunnels, id)
	return s.saveLocked()
}

func (s *Store) DismissTunnel(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.DismissedTunnels == nil {
		s.state.DismissedTunnels = make(map[string]bool)
	}
	s.state.DismissedTunnels[id] = true
	return s.saveLocked()
}

func (s *Store) IsTunnelDismissed(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.DismissedTunnels[id]
}

func (s *Store) ClearDismissedTunnels() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.DismissedTunnels = make(map[string]bool)
	return s.saveLocked()
}

// ClearDismissedTunnelsPrefix removes dismissed tunnel IDs matching the given prefix.
func (s *Store) ClearDismissedTunnelsPrefix(prefix string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.state.DismissedTunnels) == 0 {
		return nil
	}
	changed := false
	for id := range s.state.DismissedTunnels {
		if strings.HasPrefix(id, prefix) {
			delete(s.state.DismissedTunnels, id)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.saveLocked()
}

// --- Cloudflare ---

func (s *Store) UpsertCloudflareAccount(acc *models.CloudflareAccount) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *acc
	s.state.CloudflareAccounts[acc.ID] = &cp
	return s.saveLocked()
}

func (s *Store) GetCloudflareAccount(id string) (*models.CloudflareAccount, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	acc, ok := s.state.CloudflareAccounts[id]
	if !ok {
		return nil, false
	}
	cp := *acc
	return &cp, true
}

func (s *Store) ListCloudflareAccounts() []*models.CloudflareAccount {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*models.CloudflareAccount, 0, len(s.state.CloudflareAccounts))
	for _, v := range s.state.CloudflareAccounts {
		cp := *v
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Store) UpsertDNSRecord(rec *models.DNSRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *rec
	s.state.DNSRecords[rec.ID] = &cp
	return s.saveLocked()
}

func (s *Store) GetDNSRecord(id string) (*models.DNSRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.state.DNSRecords[id]
	if !ok {
		return nil, false
	}
	cp := *rec
	return &cp, true
}

func (s *Store) ListDNSRecords() []*models.DNSRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*models.DNSRecord, 0, len(s.state.DNSRecords))
	for _, v := range s.state.DNSRecords {
		cp := *v
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// --- Backups ---

func (s *Store) UpsertBackup(b *models.BackupRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *b
	s.state.Backups[b.ID] = &cp
	return s.saveLocked()
}

func (s *Store) GetBackup(id string) (*models.BackupRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.state.Backups[id]
	if !ok {
		return nil, false
	}
	cp := *b
	return &cp, true
}

func (s *Store) ListBackups() []*models.BackupRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*models.BackupRecord, 0, len(s.state.Backups))
	for _, v := range s.state.Backups {
		cp := *v
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (s *Store) NextBackupVersion(serverID string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	maxV := 0
	for _, b := range s.state.Backups {
		if b.ServerID == serverID && b.Version > maxV {
			maxV = b.Version
		}
	}
	return maxV + 1
}

func (s *Store) DeleteBackup(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.state.Backups, id)
	return s.saveLocked()
}

// MarkCommandsDispatched transitions pending commands for a server to "dispatched" atomically
// so commands are not delivered repeatedly across consecutive heartbeats.
func (s *Store) ClaimPendingCommands(serverID string) []*models.AgentCommand {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*models.AgentCommand{}
	changed := false
	for _, c := range s.state.Commands {
		if c.ServerID == serverID && c.Status == "pending" {
			c.Status = "dispatched"
			c.UpdatedAt = time.Now().UTC()
			cp := *c
			out = append(out, &cp)
			changed = true
		}
	}
	if changed {
		_ = s.saveLocked()
	}
	return out
}

// --- Enrollment & Certificates ---

func (s *Store) SaveEnrollmentToken(tok *models.EnrollmentToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *tok
	s.state.EnrollmentTokens[tok.TokenHash] = &cp
	return s.saveLocked()
}

func (s *Store) PeekEnrollmentToken(hash string) (*models.EnrollmentToken, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	tok, ok := s.state.EnrollmentTokens[hash]
	if !ok || tok.Used || time.Now().UTC().After(tok.ExpiresAt) {
		return nil, false
	}
	cp := *tok
	return &cp, true
}

func (s *Store) ConsumeEnrollmentToken(hash, serverID string) (*models.EnrollmentToken, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok, ok := s.state.EnrollmentTokens[hash]
	if !ok || tok.Used || time.Now().UTC().After(tok.ExpiresAt) {
		return nil, false
	}
	tok.Used = true
	tok.UsedBy = serverID
	_ = s.saveLocked()
	cp := *tok
	return &cp, true
}

func (s *Store) SaveCertificate(c *models.IssuedCertificate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *c
	s.state.Certificates[c.SerialNumber] = &cp
	return s.saveLocked()
}

func (s *Store) RevokeCertificate(serial, reason string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.state.Certificates[serial]
	if !ok {
		return false
	}
	c.Revoked = true
	c.RevokedAt = time.Now().UTC()
	c.RevokeReason = reason
	_ = s.saveLocked()
	return true
}

func (s *Store) ListCertificates() []*models.IssuedCertificate {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*models.IssuedCertificate, 0, len(s.state.Certificates))
	for _, c := range s.state.Certificates {
		cp := *c
		out = append(out, &cp)
	}
	return out
}

// --- Events & Audit ---

func (s *Store) AppendEvent(ev models.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Events = append([]models.Event{ev}, s.state.Events...)
	if len(s.state.Events) > 300 {
		s.state.Events = s.state.Events[:300]
	}
	return s.saveLocked()
}

func (s *Store) ListEvents(limit int) []models.Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > len(s.state.Events) {
		limit = len(s.state.Events)
	}
	out := make([]models.Event, limit)
	copy(out, s.state.Events[:limit])
	return out
}

func (s *Store) AppendAudit(a models.AuditLog) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.AuditLogs = append([]models.AuditLog{a}, s.state.AuditLogs...)
	if len(s.state.AuditLogs) > 500 {
		s.state.AuditLogs = s.state.AuditLogs[:500]
	}
	return s.saveLocked()
}

func (s *Store) ListAuditLogs(limit int) []models.AuditLog {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > len(s.state.AuditLogs) {
		limit = len(s.state.AuditLogs)
	}
	out := make([]models.AuditLog, limit)
	copy(out, s.state.AuditLogs[:limit])
	return out
}

// --- Settings & Load Balancer ---

func (s *Store) GetSettings() models.Settings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.Settings
}

func (s *Store) SaveSettings(st models.Settings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Settings = st
	return s.saveLocked()
}

func (s *Store) GetLBConfig() models.LoadBalancerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.LoadBalancer
}

func (s *Store) SaveLBConfig(cfg models.LoadBalancerConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg.UpdatedAt = time.Now().UTC()
	s.state.LoadBalancer = cfg
	return s.saveLocked()
}

func (s *Store) GetTrafficSplit() models.TrafficSplitConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cfg := s.state.TrafficSplit
	if cfg.AffinityMode == "" {
		cfg.AffinityMode = "flow_hash"
	}
	if cfg.ActiveShares == nil {
		cfg.ActiveShares = make(map[string]float64)
	}
	if cfg.Rules == nil {
		cfg.Rules = []models.TrafficSplitRule{}
	}
	return cfg
}

func (s *Store) SaveTrafficSplit(cfg models.TrafficSplitConfig) error {
	if cfg.AffinityMode == "" {
		cfg.AffinityMode = "flow_hash"
	}
	if cfg.ActiveShares == nil {
		cfg.ActiveShares = make(map[string]float64)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.TrafficSplit = cfg
	return s.saveLocked()
}

func (s *Store) AppendTrafficRecord(r models.TrafficRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.TrafficRecords = append([]models.TrafficRecord{r}, s.state.TrafficRecords...)
	if len(s.state.TrafficRecords) > 500 {
		s.state.TrafficRecords = s.state.TrafficRecords[:500]
	}
	return s.saveLocked()
}

func (s *Store) ListTrafficRecords() []models.TrafficRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.TrafficRecord, len(s.state.TrafficRecords))
	copy(out, s.state.TrafficRecords)
	return out
}

// --- Agent Commands ---

func (s *Store) UpsertCommand(cmd *models.AgentCommand) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *cmd
	s.state.Commands[cmd.ID] = &cp
	return s.saveLocked()
}

func (s *Store) PendingCommands(serverID string) []*models.AgentCommand {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []*models.AgentCommand{}
	for _, c := range s.state.Commands {
		if c.ServerID == serverID && c.Status == "pending" {
			cp := *c
			out = append(out, &cp)
		}
	}
	return out
}

func (s *Store) GetCommand(id string) (*models.AgentCommand, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.state.Commands[id]
	if !ok {
		return nil, false
	}
	cp := *c
	return &cp, true
}

func (s *Store) ListCommands(limit int) []*models.AgentCommand {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*models.AgentCommand, 0, len(s.state.Commands))
	for _, c := range s.state.Commands {
		cp := *c
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.After(out[j].UpdatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}
