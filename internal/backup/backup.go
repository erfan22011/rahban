package backup

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"sentinel/internal/models"
	"sentinel/internal/security"
	"sentinel/internal/store"
)

var (
	safeIDRe             = regexp.MustCompile(`[^a-zA-Z0-9_-]`)
	errBackupSymlink     = errors.New("backup path contains symlink")
	errBackupPathEscape  = errors.New("backup path escapes backup directory")
	errBackupNotRegular  = errors.New("backup path is not a regular file")
	errBackupFileChanged = errors.New("backup file changed during open (possible TOCTOU)")
)

// Manager handles versioned, AES-256-GCM encrypted configuration backups,
// SHA-256 integrity verification, and transactional configuration changes with auto-rollback.
type Manager struct {
	dir       string
	store     *store.Store
	encryptor *security.Encryptor
}

func NewManager(dataDir string, st *store.Store, enc *security.Encryptor) (*Manager, error) {
	bkpDir := filepath.Join(dataDir, "backups")
	if info, err := os.Lstat(bkpDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: backup directory cannot be a symlink", errBackupSymlink)
		}
		if !info.IsDir() {
			return nil, errors.New("backup directory path is not a directory")
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	} else {
		if err := os.MkdirAll(bkpDir, 0o700); err != nil {
			return nil, err
		}
	}
	return &Manager{
		dir:       bkpDir,
		store:     st,
		encryptor: enc,
	}, nil
}

// validateBackupPath enforces both lexical and symlink-aware containment within baseDir.
// It rejects null bytes, traversal segments, symlink backup directories, any symlink path
// component inside baseDir, and (when the target exists) verifies EvalSymlinks containment.
// When allowNonExistent is true, the target itself (or trailing missing components) may not
// exist yet, provided the deepest existing parent resolves strictly inside baseDir.
func validateBackupPath(baseDir, target string, allowNonExistent bool) error {
	if baseDir == "" || target == "" {
		return errBackupPathEscape
	}
	if strings.ContainsRune(baseDir, '\x00') || strings.ContainsRune(target, '\x00') {
		return errBackupPathEscape
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return errBackupPathEscape
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return errBackupPathEscape
	}
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errBackupPathEscape
	}

	baseInfo, err := os.Lstat(absBase)
	if err != nil {
		return fmt.Errorf("stat backup directory: %w", err)
	}
	if baseInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: backup directory is a symlink", errBackupSymlink)
	}
	if !baseInfo.IsDir() {
		return errors.New("backup directory is not a directory")
	}
	realBase, err := filepath.EvalSymlinks(absBase)
	if err != nil {
		return fmt.Errorf("resolve backup directory: %w", err)
	}

	parts := strings.Split(rel, string(filepath.Separator))
	cur := absBase
	exists := true
	var lastInfo os.FileInfo
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				if !allowNonExistent {
					return err
				}
				exists = false
				break
			}
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", errBackupSymlink, part)
		}
		lastInfo = info
	}

	if exists {
		realTarget, err := filepath.EvalSymlinks(absTarget)
		if err != nil {
			return fmt.Errorf("resolve backup target: %w", err)
		}
		realRel, err := filepath.Rel(realBase, realTarget)
		if err != nil || realRel == "." || realRel == ".." || strings.HasPrefix(realRel, ".."+string(filepath.Separator)) {
			return errBackupPathEscape
		}
		if lastInfo != nil && !lastInfo.Mode().IsRegular() {
			return errBackupNotRegular
		}
	}
	return nil
}

func isContainedPath(baseDir, target string) bool {
	return validateBackupPath(baseDir, target, false) == nil
}

// readBackupFileSafe validates containment, refuses symlinks (using O_NOFOLLOW on Unix),
// and checks os.SameFile between Lstat and the opened file descriptor to reduce TOCTOU risk.
// Platform note: On Windows, O_NOFOLLOW is unavailable; Lstat + SameFile verification is used.
func (m *Manager) readBackupFileSafe(path string) ([]byte, error) {
	if err := validateBackupPath(m.dir, path, false); err != nil {
		return nil, err
	}
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, errBackupSymlink
	}
	if !linfo.Mode().IsRegular() {
		return nil, errBackupNotRegular
	}
	f, err := os.OpenFile(path, os.O_RDONLY|noFollowFlag(), 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !finfo.Mode().IsRegular() {
		return nil, errBackupNotRegular
	}
	if !os.SameFile(linfo, finfo) {
		return nil, errBackupFileChanged
	}
	return io.ReadAll(f)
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
	if err := validateBackupPath(m.dir, fullPath, true); err != nil {
		return nil, fmt.Errorf("invalid backup target path: %w", err)
	}

	tmpPath := fullPath + ".tmp"
	if err := validateBackupPath(m.dir, tmpPath, true); err != nil {
		return nil, fmt.Errorf("invalid temp backup path: %w", err)
	}
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL|noFollowFlag(), 0o600)
	if err != nil {
		return nil, fmt.Errorf("create temp backup file: %w", err)
	}
	if _, err := f.Write(encData); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("write backup file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("sync backup file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("close backup file: %w", err)
	}
	if err := validateBackupPath(m.dir, fullPath, true); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("invalid backup target path before commit: %w", err)
	}
	if err := os.Rename(tmpPath, fullPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("commit backup file: %w", err)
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
		_ = os.Remove(fullPath)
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
	raw, err := m.readBackupFileSafe(rec.FilePath)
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
// It does NOT mark the backup as "restored"; callers must call MarkStatus(id, "restored")
// only after validating the payload and successfully committing the restored state.
func (m *Manager) Restore(id string) ([]byte, *models.BackupRecord, error) {
	rec, ok := m.store.GetBackup(id)
	if !ok {
		return nil, nil, errors.New("backup not found")
	}
	raw, err := m.readBackupFileSafe(rec.FilePath)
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
	return plain, rec, nil
}

// MarkStatus updates a backup record's lifecycle status durably.
func (m *Manager) MarkStatus(id, status string) (*models.BackupRecord, error) {
	rec, ok := m.store.GetBackup(id)
	if !ok {
		return nil, errors.New("backup not found")
	}
	rec.Status = status
	if err := m.store.UpsertBackup(rec); err != nil {
		return nil, err
	}
	return rec, nil
}

// Prune enforces the explicit backup retention policy by deleting the oldest snapshots
// beyond maxKeep while ALWAYS protecting the most recent verified usable snapshot
// and enforcing path containment inside the backup directory.
func (m *Manager) Prune(maxKeep int) int {
	if maxKeep < 1 {
		return 0
	}
	if baseInfo, err := os.Lstat(m.dir); err != nil || baseInfo.Mode()&os.ModeSymlink != 0 || !baseInfo.IsDir() {
		return 0
	}
	all := m.store.ListBackups() // sorted newest first
	if len(all) <= maxKeep {
		return 0
	}
	protectedID := ""
	for _, rec := range all {
		if rec != nil && rec.Verified && (rec.Status == "verified" || rec.Status == "committed" || rec.Status == "restored") {
			protectedID = rec.ID
			break
		}
	}
	removed := 0
	for _, old := range all[maxKeep:] {
		if old == nil || old.ID == protectedID {
			continue
		}
		if old.FilePath != "" {
			if err := validateBackupPath(m.dir, old.FilePath, false); err != nil {
				if !os.IsNotExist(err) {
					// Fail closed on symlinks, escapes, or non-regular files: never remove them.
					continue
				}
			} else {
				if err := os.Remove(old.FilePath); err != nil && !os.IsNotExist(err) {
					continue
				}
			}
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
		var rbErr error
		if rollback != nil {
			rbErr = rollback(currentState)
		}
		bkp.Status = "rolled_back"
		_ = m.store.UpsertBackup(bkp)
		if rbErr != nil {
			return bkp, fmt.Errorf("apply failed (%w) and rollback failed (%v)", err, rbErr)
		}
		return bkp, fmt.Errorf("apply failed (rolled back): %w", err)
	}
	if verifyHealth != nil {
		if err := verifyHealth(); err != nil {
			var rbErr error
			if rollback != nil {
				rbErr = rollback(currentState)
			}
			bkp.Status = "rolled_back"
			_ = m.store.UpsertBackup(bkp)
			if rbErr != nil {
				return bkp, fmt.Errorf("health verification failed (%w) and rollback failed (%v)", err, rbErr)
			}
			return bkp, fmt.Errorf("health verification failed (rolled back): %w", err)
		}
	}
	bkp.Status = "committed"
	_ = m.store.UpsertBackup(bkp)
	return bkp, nil
}
