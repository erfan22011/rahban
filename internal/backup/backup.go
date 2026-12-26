package backup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"sentinel/internal/models"
	"sentinel/internal/security"
	"sentinel/internal/store"
)

var safeIDRe = regexp.MustCompile(`[^a-zA-Z0-9_-]`)

// Manager handles versioned, AES-256-GCM encrypted configuration backups,
// SHA-256 integrity verification, and transactional configuration changes with auto-rollback.
type Manager struct {
	dir       string
	store     *store.Store
	encryptor *security.Encryptor
}

func NewManager(dataDir string, st *store.Store, enc *security.Encryptor) (*Manager, error) {
	bkpDir := filepath.Join(dataDir, "backups")
	if err := os.MkdirAll(bkpDir, 0o700); err != nil {
		return nil, err
	}
	return &Manager{
		dir:       bkpDir,
		store:     st,
		encryptor: enc,
	}, nil
}

// CreateSnapshot encrypts, writes, checksums, verifies, and stores metadata for a backup snapshot.
func (m *Manager) CreateSnapshot(serverID, category, description string, payload []byte) (*models.BackupRecord, error) {
	serverID = safeIDRe.ReplaceAllString(filepath.Base(strings.TrimSpace(serverID)), "_")
	if serverID == "" || serverID == "." || serverID == ".." {
		serverID = "global"
	}
	encData, err := m.encryptor.Encrypt(payload)
	if err != nil {
		return nil, fmt.Errorf("encrypt backup: %w", err)
	}
	sha := security.SHA256Hex(encData)
	id := security.NewID("bkp")
	version := m.store.NextBackupVersion(serverID)
	fileName := fmt.Sprintf("%s_v%d_%s.enc", serverID, version, id)
	fullPath := filepath.Join(m.dir, fileName)
	rel, relErr := filepath.Rel(m.dir, fullPath)
	if relErr != nil || strings.HasPrefix(rel, "..") {
		return nil, errors.New("invalid backup target path")
	}

	if err := os.WriteFile(fullPath, encData, 0o600); err != nil {
		return nil, fmt.Errorf("write backup file: %w", err)
	}

	rec := &models.BackupRecord{
		ID:          id,
		Version:     version,
		ServerID:    serverID,
		Category:    category,
		Description: description,
		FilePath:    fullPath,
		SHA256:      sha,
		SizeBytes:   int64(len(encData)),
		Encrypted:   true,
		Verified:    false,
		Status:      "created",
		CreatedAt:   time.Now().UTC(),
	}

	if err := m.verifyRecord(rec); err != nil {
		rec.Status = "verification_failed"
		_ = m.store.UpsertBackup(rec)
		return rec, err
	}
	rec.Verified = true
	rec.Status = "verified"
	if err := m.store.UpsertBackup(rec); err != nil {
		return nil, err
	}
	return rec, nil
}

// Verify checks the encrypted file's SHA-256 hash and confirms successful decryption.
func (m *Manager) Verify(id string) (*models.BackupRecord, error) {
	rec, ok := m.store.GetBackup(id)
	if !ok {
		return nil, errors.New("backup not found")
	}
	if err := m.verifyRecord(rec); err != nil {
		rec.Verified = false
		rec.Status = "corrupted"
		_ = m.store.UpsertBackup(rec)
		return rec, err
	}
	rec.Verified = true
	rec.Status = "verified"
	_ = m.store.UpsertBackup(rec)
	return rec, nil
}

func (m *Manager) verifyRecord(rec *models.BackupRecord) error {
	raw, err := os.ReadFile(rec.FilePath)
	if err != nil {
		return fmt.Errorf("read backup: %w", err)
	}
	actual := security.SHA256Hex(raw)
	if actual != rec.SHA256 {
		return fmt.Errorf("checksum mismatch: expected %s got %s", rec.SHA256, actual)
	}
	if _, err := m.encryptor.Decrypt(raw); err != nil {
		return fmt.Errorf("decrypt verification failed: %w", err)
	}
	return nil
}

// Restore decrypts and returns the original configuration bytes after verifying integrity.
func (m *Manager) Restore(id string) ([]byte, *models.BackupRecord, error) {
	rec, ok := m.store.GetBackup(id)
	if !ok {
		return nil, nil, errors.New("backup not found")
	}
	raw, err := os.ReadFile(rec.FilePath)
	if err != nil {
		return nil, nil, err
	}
	if security.SHA256Hex(raw) != rec.SHA256 {
		return nil, nil, errors.New("backup integrity check failed")
	}
	plain, err := m.encryptor.Decrypt(raw)
	if err != nil {
		return nil, nil, err
	}
	rec.Status = "restored"
	_ = m.store.UpsertBackup(rec)
	return plain, rec, nil
}

// Prune enforces the explicit backup retention policy by deleting the oldest snapshots
// beyond maxKeep while preserving at least one snapshot.
func (m *Manager) Prune(maxKeep int) int {
	if maxKeep < 1 {
		return 0
	}
	all := m.store.ListBackups() // sorted newest first
	if len(all) <= maxKeep {
		return 0
	}
	removed := 0
	for _, old := range all[maxKeep:] {
		if old.FilePath != "" {
			_ = os.Remove(old.FilePath)
		}
		if err := m.store.DeleteBackup(old.ID); err == nil {
			removed++
		}
	}
	return removed
}

// ExecuteTransactional enforces the mandatory 7-step safety flow:
// 1. Capture current state  2. Verify backup  3. Validate new config
// 4. Apply  5. Verify end-to-end health  6. Commit  7. Rollback on any failure.
func (m *Manager) ExecuteTransactional(
	serverID, category, description string,
	currentState []byte,
	validate func() error,
	apply func() error,
	verifyHealth func() error,
	rollback func(previous []byte) error,
) (*models.BackupRecord, error) {
	bkp, err := m.CreateSnapshot(serverID, category, "pre-change: "+description, currentState)
	if err != nil {
		return bkp, fmt.Errorf("abort: pre-change backup failed: %w", err)
	}
	if validate != nil {
		if err := validate(); err != nil {
			return bkp, fmt.Errorf("abort: validation failed: %w", err)
		}
	}
	if err := apply(); err != nil {
		if rollback != nil {
			_ = rollback(currentState)
		}
		return bkp, fmt.Errorf("apply failed (rolled back): %w", err)
	}
	if verifyHealth != nil {
		if err := verifyHealth(); err != nil {
			if rollback != nil {
				_ = rollback(currentState)
			}
			bkp.Status = "rolled_back"
			_ = m.store.UpsertBackup(bkp)
			return bkp, fmt.Errorf("health verification failed (rolled back): %w", err)
		}
	}
	bkp.Status = "committed"
	_ = m.store.UpsertBackup(bkp)
	return bkp, nil
}
