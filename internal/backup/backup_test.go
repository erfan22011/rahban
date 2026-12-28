package backup

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"sentinel/internal/security"
	"sentinel/internal/store"
)

func TestBackupCreateVerifyCorruptAndRestoreStatus(t *testing.T) {
	dir := t.TempDir()
	st, err := store.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	enc := security.NewEncryptor("phase4-backup-test-key-123456")
	mgr, err := NewManager(dir, st, enc)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	rec, err := mgr.CreateSnapshot("global", "controller_state", "test snapshot", []byte(`{"schema_version":1}`))
	if err != nil || !rec.Verified || rec.Status != "verified" {
		t.Fatalf("CreateSnapshot failed: rec=%+v err=%v", rec, err)
	}

	// Restore must NOT mark status="restored" until caller explicitly commits via MarkStatus.
	plain, gotRec, err := mgr.Restore(rec.ID)
	if err != nil || string(plain) != `{"schema_version":1}` {
		t.Fatalf("Restore failed: plain=%q err=%v", string(plain), err)
	}
	if gotRec.Status == "restored" {
		t.Fatalf("Restore must not set status=restored before validation/apply")
	}

	updated, err := mgr.MarkStatus(rec.ID, "restored")
	if err != nil || updated.Status != "restored" {
		t.Fatalf("MarkStatus failed: rec=%+v err=%v", updated, err)
	}

	// Corrupt encrypted file on disk and ensure Verify + Restore reject it.
	if err := os.WriteFile(rec.FilePath, []byte("corrupted-bytes"), 0o600); err != nil {
		t.Fatalf("corrupt write: %v", err)
	}
	if _, err := mgr.Verify(rec.ID); err == nil {
		t.Fatalf("expected Verify to reject corrupted backup")
	}
	if _, _, err := mgr.Restore(rec.ID); err == nil {
		t.Fatalf("expected Restore to reject corrupted backup")
	}
}

func TestBackupPruneProtectsLatestVerifiedSnapshot(t *testing.T) {
	dir := t.TempDir()
	st, err := store.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	enc := security.NewEncryptor("phase4-prune-test-key-123456")
	mgr, err := NewManager(dir, st, enc)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Create 1 verified snapshot, then 2 unverified/corrupted snapshots newer than it.
	good, err := mgr.CreateSnapshot("global", "controller_state", "good", []byte(`{"ok":true}`))
	if err != nil {
		t.Fatalf("CreateSnapshot good: %v", err)
	}
	bad1, err := mgr.CreateSnapshot("global", "controller_state", "bad1", []byte(`{"ok":false}`))
	if err != nil {
		t.Fatalf("CreateSnapshot bad1: %v", err)
	}
	bad2, err := mgr.CreateSnapshot("global", "controller_state", "bad2", []byte(`{"ok":false}`))
	if err != nil {
		t.Fatalf("CreateSnapshot bad2: %v", err)
	}
	bad1.Verified = false
	bad1.Status = "corrupted"
	_ = st.UpsertBackup(bad1)
	bad2.Verified = false
	bad2.Status = "corrupted"
	_ = st.UpsertBackup(bad2)

	_ = mgr.Prune(1)
	if _, ok := st.GetBackup(good.ID); !ok {
		t.Fatalf("Prune deleted the latest verified usable backup %s", good.ID)
	}
}

func TestBackupPathTraversalRejected(t *testing.T) {
	dir := t.TempDir()
	st, err := store.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	enc := security.NewEncryptor("phase51-path-test-key-123456")
	mgr, err := NewManager(dir, st, enc)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	rec, err := mgr.CreateSnapshot("global", "controller_state", "ok", []byte(`{"schema_version":1}`))
	if err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	// Mutate stored path to escape backup directory and ensure both Verify and Restore reject it.
	rec.FilePath = dir + string(os.PathSeparator) + "state.json"
	_ = st.UpsertBackup(rec)
	if _, err := mgr.Verify(rec.ID); err == nil {
		t.Fatalf("expected Verify to reject escaped backup path")
	}
	if _, _, err := mgr.Restore(rec.ID); err == nil {
		t.Fatalf("expected Restore to reject escaped backup path")
	}
}

func TestBackupPathContainmentAndNonExistentDir(t *testing.T) {
	dir := t.TempDir()
	st, err := store.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	enc := security.NewEncryptor("phase511-containment-key-12345")
	mgr, err := NewManager(dir, st, enc)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// 1. Normal backup creation and restoration.
	rec, err := mgr.CreateSnapshot("global", "controller_state", "legit", []byte(`{"ok":true}`))
	if err != nil {
		t.Fatalf("CreateSnapshot legit: %v", err)
	}
	if !isContainedPath(mgr.dir, rec.FilePath) {
		t.Fatalf("expected legit backup path to be contained: %s", rec.FilePath)
	}
	if plain, _, err := mgr.Restore(rec.ID); err != nil || string(plain) != `{"ok":true}` {
		t.Fatalf("Restore legit failed: plain=%q err=%v", string(plain), err)
	}

	// 2. Direct path traversal and null byte rejection.
	badPaths := []string{
		filepath.Join(mgr.dir, "..", "state.json"),
		filepath.Join(mgr.dir, ".."),
		mgr.dir,
		rec.FilePath + "\x00.enc",
	}
	for _, bp := range badPaths {
		if err := validateBackupPath(mgr.dir, bp, true); err == nil {
			t.Fatalf("expected validateBackupPath to reject %q", bp)
		}
	}

	// 8. Nonexistent destination directory must fail closed.
	missingDir := filepath.Join(t.TempDir(), "does-not-exist", "backups")
	missingMgr := &Manager{dir: missingDir, store: st, encryptor: enc}
	if _, err := missingMgr.CreateSnapshot("global", "controller_state", "missing-dir", []byte(`{"ok":true}`)); err == nil {
		t.Fatalf("expected CreateSnapshot to fail when backup directory does not exist")
	}
}

func TestBackupSymlinkProtections(t *testing.T) {
	dir := t.TempDir()
	st, err := store.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	enc := security.NewEncryptor("phase511-symlink-key-1234567")
	mgr, err := NewManager(dir, st, enc)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	outsideFile := filepath.Join(dir, "outside_secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret-data"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	goodRec, err := mgr.CreateSnapshot("global", "controller_state", "target", []byte(`{"target":true}`))
	if err != nil {
		t.Fatalf("CreateSnapshot good: %v", err)
	}

	// Attempt to create a symlink; Windows without Developer Mode/Admin may deny this.
	extLink := filepath.Join(mgr.dir, "ext_link.enc")
	if err := os.Symlink(outsideFile, extLink); err != nil {
		t.Skipf("os.Symlink unavailable in this environment: %v", err)
	}

	// 3. Symlink pointing outside backup directory.
	if err := validateBackupPath(mgr.dir, extLink, false); err == nil {
		t.Fatalf("expected validateBackupPath to reject symlink pointing outside backup dir")
	}
	if _, err := mgr.readBackupFileSafe(extLink); err == nil {
		t.Fatalf("expected readBackupFileSafe to reject external symlink")
	}

	// 4. Symlink pointing to another backup inside backup dir.
	intLink := filepath.Join(mgr.dir, "int_link.enc")
	if err := os.Symlink(goodRec.FilePath, intLink); err != nil {
		t.Fatalf("Symlink internal: %v", err)
	}
	if err := validateBackupPath(mgr.dir, intLink, false); err == nil {
		t.Fatalf("expected validateBackupPath to reject symlink pointing to another backup")
	}

	// 5 & 6. Symlink replacement before Verify/Restore.
	linkRec, err := mgr.CreateSnapshot("global", "controller_state", "will-replace", []byte(`{"orig":true}`))
	if err != nil {
		t.Fatalf("CreateSnapshot linkRec: %v", err)
	}
	if err := os.Remove(linkRec.FilePath); err != nil {
		t.Fatalf("remove linkRec file: %v", err)
	}
	if err := os.Symlink(goodRec.FilePath, linkRec.FilePath); err != nil {
		t.Fatalf("replace with symlink: %v", err)
	}
	if _, err := mgr.Verify(linkRec.ID); err == nil {
		t.Fatalf("expected Verify to reject symlink replacement")
	}
	if _, _, err := mgr.Restore(linkRec.ID); err == nil {
		t.Fatalf("expected Restore to reject symlink replacement")
	}

	// 7. With maxKeep=1, keep `newest` (verified) and `goodRec` (within keep via maxKeep=2)
	// while placing `linkRec` beyond maxKeep=2 so Prune specifically hits the symlink record.
	if _, err := mgr.CreateSnapshot("global", "controller_state", "newest", []byte(`{"newest":true}`)); err != nil {
		t.Fatalf("CreateSnapshot newest: %v", err)
	}
	// Make linkRec the oldest by checking with an explicit old CreatedAt? Better: create a second
	// verified snapshot and prune with maxKeep=2 while goodRec is protected as newest verified!
	goodRec.CreatedAt = linkRec.CreatedAt.Add(time.Minute)
	_ = st.UpsertBackup(goodRec)
	_ = mgr.Prune(2)
	if _, ok := st.GetBackup(linkRec.ID); !ok {
		t.Fatalf("Prune must fail closed and retain metadata for symlink record %s", linkRec.ID)
	}
	if _, err := os.Stat(goodRec.FilePath); err != nil {
		t.Fatalf("Prune must not delete target backup through symlink: %v", err)
	}
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatalf("Prune must not delete outside file: %v", err)
	}
}
