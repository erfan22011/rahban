package store

import (
	"encoding/json"
	"fmt"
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
	Cluster            *models.ClusterState                 `json:"cluster,omitempty"`
	Settings           models.Settings                      `json:"settings"`
	ExtraConfigs       map[string]json.RawMessage           `json:"extra_configs,omitempty"` // Persisted encrypted notify/provider/xui configs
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
			DNSGraceSec:          600, // Retain server in DNS up to 10 minutes on transient outage/panel restart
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
	// Always prune orphaned entries even when the last Server or CloudflareAccount is deleted.
	if s.state.ServerSecrets == nil {
		s.state.ServerSecrets = make(map[string]string)
	}
	for id := range s.state.ServerSecrets {
		srv, ok := s.state.Servers[id]
		if !ok || srv == nil || srv.AuthSecretEnc == "" {
			delete(s.state.ServerSecrets, id)
		}
	}
	for id, srv := range s.state.Servers {
		if srv != nil && srv.AuthSecretEnc != "" {
			s.state.ServerSecrets[id] = srv.AuthSecretEnc
		}
	}

	if s.state.CloudflareSecrets == nil {
		s.state.CloudflareSecrets = make(map[string]string)
	}
	for id := range s.state.CloudflareSecrets {
		acc, ok := s.state.CloudflareAccounts[id]
		if !ok || acc == nil || acc.TokenEncrypted == "" {
			delete(s.state.CloudflareSecrets, id)
		}
	}
	for id, acc := range s.state.CloudflareAccounts {
		if acc != nil && acc.TokenEncrypted != "" {
			s.state.CloudflareSecrets[id] = acc.TokenEncrypted
		}
	}
	data, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.filePath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, s.filePath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (s *Store) Persist() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

// --- Servers ---

func cloneServer(srv *models.Server) *models.Server {
	if srv == nil {
		return nil
	}
	cp := *srv
	if srv.Interfaces != nil {
		cp.Interfaces = make([]models.NetInterface, len(srv.Interfaces))
		for i, iface := range srv.Interfaces {
			if iface.IPs != nil {
				ips := make([]string, len(iface.IPs))
				copy(ips, iface.IPs)
				iface.IPs = ips
			}
			cp.Interfaces[i] = iface
		}
	}
	if srv.Routes != nil {
		cp.Routes = make([]models.RouteInfo, len(srv.Routes))
		copy(cp.Routes, srv.Routes)
	}
	if srv.Services != nil {
		cp.Services = make([]models.ServiceState, len(srv.Services))
		copy(cp.Services, srv.Services)
	}
	if srv.Tags != nil {
		cp.Tags = make([]string, len(srv.Tags))
		copy(cp.Tags, srv.Tags)
	}
	return &cp
}

func cloneTunnel(t *models.Tunnel) *models.Tunnel {
	if t == nil {
		return nil
	}
	cp := *t
	if t.RoutingDeps != nil {
		cp.RoutingDeps = make([]string, len(t.RoutingDeps))
		copy(cp.RoutingDeps, t.RoutingDeps)
	}
	return &cp
}

func (s *Store) UpsertServer(srv *models.Server) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Servers[srv.ID] = cloneServer(srv)
	return s.saveLocked()
}

func (s *Store) GetServer(id string) (*models.Server, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	srv, ok := s.state.Servers[id]
	if !ok {
		return nil, false
	}
	return cloneServer(srv), true
}

func (s *Store) ListServers() []*models.Server {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*models.Server, 0, len(s.state.Servers))
	for _, v := range s.state.Servers {
		out = append(out, cloneServer(v))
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
	s.state.Tunnels[t.ID] = cloneTunnel(t)
	return s.saveLocked()
}

func (s *Store) GetTunnel(id string) (*models.Tunnel, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.state.Tunnels[id]
	if !ok {
		return nil, false
	}
	return cloneTunnel(t), true
}

func (s *Store) ListTunnels() []*models.Tunnel {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*models.Tunnel, 0, len(s.state.Tunnels))
	for _, v := range s.state.Tunnels {
		out = append(out, cloneTunnel(v))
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

func (s *Store) DeleteCloudflareAccount(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.state.CloudflareAccounts, id)
	delete(s.state.CloudflareSecrets, id)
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

func (s *Store) DeleteDNSRecord(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.state.DNSRecords, id)
	return s.saveLocked()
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

// ClaimPendingCommands transitions pending commands for a server to "dispatched" atomically
// so commands are not delivered repeatedly across consecutive heartbeats.
// If persisting the state change fails, in-memory transitions are rolled back so nothing diverges.
func (s *Store) ClaimPendingCommands(serverID string) []*models.AgentCommand {
	s.mu.Lock()
	defer s.mu.Unlock()
	type prev struct {
		cmd       *models.AgentCommand
		updatedAt time.Time
	}
	var claimed []prev
	out := []*models.AgentCommand{}
	now := time.Now().UTC()
	for _, c := range s.state.Commands {
		if c.ServerID == serverID && c.Status == "pending" {
			claimed = append(claimed, prev{cmd: c, updatedAt: c.UpdatedAt})
			c.Status = "dispatched"
			c.UpdatedAt = now
			out = append(out, cloneCommand(c))
		}
	}
	// Deterministic FIFO ordering so delete/stop always precedes create/update on the Agent.
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	if len(claimed) > 0 {
		if err := s.saveLocked(); err != nil {
			for _, p := range claimed {
				p.cmd.Status = "pending"
				p.cmd.UpdatedAt = p.updatedAt
			}
			return []*models.AgentCommand{}
		}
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
	if err := s.saveLocked(); err != nil {
		tok.Used = false
		tok.UsedBy = ""
		return nil, false
	}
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
	prevRevoked := c.Revoked
	prevAt := c.RevokedAt
	prevReason := c.RevokeReason
	c.Revoked = true
	c.RevokedAt = time.Now().UTC()
	c.RevokeReason = reason
	if err := s.saveLocked(); err != nil {
		c.Revoked = prevRevoked
		c.RevokedAt = prevAt
		c.RevokeReason = prevReason
		return false
	}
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

// SaveExtraConfig persists an opaque JSON config blob (e.g. notify/provider/xui) atomically.
func (s *Store) SaveExtraConfig(key string, val any) error {
	raw, err := json.Marshal(val)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.ExtraConfigs == nil {
		s.state.ExtraConfigs = make(map[string]json.RawMessage)
	}
	s.state.ExtraConfigs[key] = raw
	return s.saveLocked()
}

// LoadExtraConfig hydrates a previously persisted JSON config blob into out.
func (s *Store) LoadExtraConfig(key string, out any) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	raw, ok := s.state.ExtraConfigs[key]
	if !ok || len(raw) == 0 {
		return false
	}
	return json.Unmarshal(raw, out) == nil
}

func (s *Store) GetCluster() models.ClusterState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state.Cluster == nil {
		return models.ClusterState{
			ID:    "default",
			Name:  "rahban-default",
			Scope: "single_controller",
		}
	}
	return *s.state.Cluster
}

func (s *Store) SaveCluster(c models.ClusterState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c.UpdatedAt = time.Now().UTC()
	cp := c
	s.state.Cluster = &cp
	return s.saveLocked()
}

func (s *Store) GetLBConfig() models.LoadBalancerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cfg := s.state.LoadBalancer
	if cfg.Members != nil {
		cp := make([]models.LBMemberState, len(cfg.Members))
		copy(cp, cfg.Members)
		cfg.Members = cp
	}
	return cfg
}

func (s *Store) SaveLBConfig(cfg models.LoadBalancerConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg.UpdatedAt = time.Now().UTC()
	if cfg.Members != nil {
		cp := make([]models.LBMemberState, len(cfg.Members))
		copy(cp, cfg.Members)
		cfg.Members = cp
	}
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
	shares := make(map[string]float64, len(cfg.ActiveShares))
	for k, v := range cfg.ActiveShares {
		shares[k] = v
	}
	cfg.ActiveShares = shares
	rules := make([]models.TrafficSplitRule, len(cfg.Rules))
	copy(rules, cfg.Rules)
	cfg.Rules = rules
	return cfg
}

func (s *Store) SaveTrafficSplit(cfg models.TrafficSplitConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg.AffinityMode == "" {
		cfg.AffinityMode = "flow_hash"
	}
	shares := make(map[string]float64, len(cfg.ActiveShares))
	for k, v := range cfg.ActiveShares {
		shares[k] = v
	}
	cfg.ActiveShares = shares
	rules := make([]models.TrafficSplitRule, len(cfg.Rules))
	copy(rules, cfg.Rules)
	cfg.Rules = rules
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

func cloneCommand(c *models.AgentCommand) *models.AgentCommand {
	if c == nil {
		return nil
	}
	cp := *c
	if c.Params != nil {
		pm := make(map[string]string, len(c.Params))
		for k, v := range c.Params {
			pm[k] = v
		}
		cp.Params = pm
	}
	return &cp
}

func (s *Store) UpsertCommand(cmd *models.AgentCommand) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Commands[cmd.ID] = cloneCommand(cmd)
	// Bound terminal commands to prevent unbounded state growth.
	const maxCommands = 250
	if len(s.state.Commands) > maxCommands {
		var term []*models.AgentCommand
		for _, c := range s.state.Commands {
			if c.Status != "pending" && c.Status != "dispatched" {
				term = append(term, c)
			}
		}
		sort.Slice(term, func(i, j int) bool { return term[i].UpdatedAt.Before(term[j].UpdatedAt) })
		drop := len(s.state.Commands) - maxCommands
		for i := 0; i < drop && i < len(term); i++ {
			delete(s.state.Commands, term[i].ID)
		}
	}
	return s.saveLocked()
}

// CancelPendingCommandsForServer invalidates all pending/dispatched commands targeting a revoked or removed node.
// Terminal command states are preserved. If saveLocked fails, all in-memory changes are rolled back
// and 0 is returned so memory and disk never diverge.
// For explicit persistence error visibility, prefer CancelPendingCommandsForServerWithError.
func (s *Store) CancelPendingCommandsForServer(serverID, reason string) int {
	n, _ := s.CancelPendingCommandsForServerWithError(serverID, reason)
	return n
}

// CancelPendingCommandsForServerWithError invalidates all pending/dispatched commands targeting
// a revoked or removed node and returns (cancelledCount, err). Callers can distinguish:
//   - successful cancellation: (n > 0, nil)
//   - no pending commands:     (0, nil)
//   - persistence failure:     (0, err) with full in-memory rollback
func (s *Store) CancelPendingCommandsForServerWithError(serverID, reason string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	type prevState struct {
		cmd       *models.AgentCommand
		status    string
		result    string
		updatedAt time.Time
	}
	var changed []prevState
	now := time.Now().UTC()
	for _, c := range s.state.Commands {
		if c.ServerID == serverID && (c.Status == "pending" || c.Status == "dispatched") {
			changed = append(changed, prevState{
				cmd:       c,
				status:    c.Status,
				result:    c.Result,
				updatedAt: c.UpdatedAt,
			})
			c.Status = "failed"
			c.Result = reason
			c.UpdatedAt = now
		}
	}
	if len(changed) == 0 {
		return 0, nil
	}
	if err := s.saveLocked(); err != nil {
		for _, p := range changed {
			p.cmd.Status = p.status
			p.cmd.Result = p.result
			p.cmd.UpdatedAt = p.updatedAt
		}
		return 0, fmt.Errorf("persist cancelled commands: %w", err)
	}
	return len(changed), nil
}

// ApplyRestoreSnapshot atomically merges a validated controller-state snapshot into the Store
// under s.mu.Lock(). If persistence fails, all modified and newly inserted entities are rolled back
// so no partial restore residue remains in memory.
func (s *Store) ApplyRestoreSnapshot(
	servers []*models.Server,
	tunnels []*models.Tunnel,
	dns []*models.DNSRecord,
	settings *models.Settings,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	prevServers := make(map[string]*models.Server, len(s.state.Servers))
	for k, v := range s.state.Servers {
		prevServers[k] = v
	}
	prevTunnels := make(map[string]*models.Tunnel, len(s.state.Tunnels))
	for k, v := range s.state.Tunnels {
		prevTunnels[k] = v
	}
	prevDNS := make(map[string]*models.DNSRecord, len(s.state.DNSRecords))
	for k, v := range s.state.DNSRecords {
		prevDNS[k] = v
	}
	prevSettings := s.state.Settings

	for _, srv := range servers {
		if srv == nil || srv.ID == "" {
			continue
		}
		cp := cloneServer(srv)
		if cp.AuthSecretEnc == "" {
			if prev, exists := prevServers[cp.ID]; exists && prev != nil && prev.AuthSecretEnc != "" {
				cp.AuthSecretEnc = prev.AuthSecretEnc
				cp.HasSecret = prev.HasSecret
			}
		}
		s.state.Servers[cp.ID] = cp
	}
	for _, t := range tunnels {
		if t == nil || t.ID == "" {
			continue
		}
		s.state.Tunnels[t.ID] = cloneTunnel(t)
	}
	for _, d := range dns {
		if d == nil || d.ID == "" {
			continue
		}
		cp := *d
		s.state.DNSRecords[d.ID] = &cp
	}
	if settings != nil && settings.MonitorNormalSec > 0 {
		s.state.Settings = *settings
	}

	if err := s.saveLocked(); err != nil {
		s.state.Servers = prevServers
		s.state.Tunnels = prevTunnels
		s.state.DNSRecords = prevDNS
		s.state.Settings = prevSettings
		return err
	}
	return nil
}

func (s *Store) PendingCommands(serverID string) []*models.AgentCommand {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []*models.AgentCommand{}
	for _, c := range s.state.Commands {
		if c.ServerID == serverID && c.Status == "pending" {
			out = append(out, cloneCommand(c))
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
	return cloneCommand(c), true
}

func (s *Store) ListCommands(limit int) []*models.AgentCommand {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*models.AgentCommand, 0, len(s.state.Commands))
	for _, c := range s.state.Commands {
		out = append(out, cloneCommand(c))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.After(out[j].UpdatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}
