// Package store manages RecordReport's local SQLite database, migrations, backups, and queries.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/limits"
	_ "modernc.org/sqlite" // Pure-Go CGo-free SQLite driver
)

//go:embed migrations/*.sql
var embeddedMigrations embed.FS

var (
	// ErrNotFound indicates the requested row does not exist.
	ErrNotFound = errors.New("record not found")
	// ErrSystemClient indicates an attempt to delete or rename the built-in Unassigned client.
	ErrSystemClient = errors.New("cannot modify or delete built-in Unassigned client")
	// ErrInvalidBackup indicates a restore candidate failed validation checks.
	ErrInvalidBackup = errors.New("invalid backup database file")
	// ErrDuplicate indicates a unique constraint violation (such as duplicate report).
	ErrDuplicate = errors.New("duplicate record")
	// ErrClosed indicates the SQLite store has already been closed.
	ErrClosed = errors.New("database is closed")
)

// Migration represents a numbered SQL schema migration.
type Migration struct {
	Version int
	Name    string
	SQL     string
}

// Store wraps a SQLite database with WAL mode, foreign keys, migrations, and safe backup/restore.
type Store struct {
	mu         sync.RWMutex
	db         *sql.DB
	dbPath     string
	backupDir  string
	clk        clock.Clock
	migrations []Migration
}

// Open opens (or creates) the SQLite database at dbPath, ensures WAL and foreign keys,
// backs up existing databases prior to applying new migrations, and runs pending migrations.
func Open(ctx context.Context, dbPath string, backupDir string, clk clock.Clock) (*Store, error) {
	return openWithMigrations(ctx, dbPath, backupDir, clk, nil)
}

func openWithMigrations(ctx context.Context, dbPath string, backupDir string, clk clock.Clock, extra []Migration) (*Store, error) {
	if clk == nil {
		clk = clock.RealClock{}
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}
	if backupDir != "" {
		if err := os.MkdirAll(backupDir, 0o700); err != nil {
			return nil, fmt.Errorf("create backup dir: %w", err)
		}
	}

	migs, err := loadEmbeddedMigrations()
	if err != nil {
		return nil, err
	}
	migs = append(migs, extra...)
	sort.Slice(migs, func(i, j int) bool { return migs[i].Version < migs[j].Version })

	db, err := openSQLite(ctx, dbPath)
	if err != nil {
		return nil, err
	}

	s := &Store{
		db:         db,
		dbPath:     dbPath,
		backupDir:  backupDir,
		clk:        clk,
		migrations: migs,
	}

	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func openSQLite(ctx context.Context, dbPath string) (*sql.DB, error) {
	// Configure pragmas via DSN so every pooled connection enforces foreign keys and busy timeout.
	dsn := fmt.Sprintf("file:%s?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)", filepath.ToSlash(dbPath))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// SQLite handles concurrent writers cleanly with a single connection inside one desktop process.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	for _, pragma := range []string{
		"PRAGMA foreign_keys = ON",
		"PRAGMA journal_mode = WAL",
		"PRAGMA synchronous = NORMAL",
		"PRAGMA busy_timeout = 5000",
	} {
		if _, err := db.ExecContext(ctx, pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %s: %w", pragma, err)
		}
	}
	return db, nil
}

func loadEmbeddedMigrations() ([]Migration, error) {
	entries, err := fs.ReadDir(embeddedMigrations, "migrations")
	if err != nil {
		return nil, fmt.Errorf("read embedded migrations: %w", err)
	}
	var out []Migration
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		parts := strings.SplitN(e.Name(), "_", 2)
		ver, err := strconv.Atoi(parts[0])
		if err != nil {
			return nil, fmt.Errorf("invalid migration filename %q: %w", e.Name(), err)
		}
		raw, err := embeddedMigrations.ReadFile("migrations/" + e.Name())
		if err != nil {
			return nil, fmt.Errorf("read migration %q: %w", e.Name(), err)
		}
		out = append(out, Migration{
			Version: ver,
			Name:    e.Name(),
			SQL:     string(raw),
		})
	}
	return out, nil
}

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		applied_at TEXT NOT NULL
	)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	var currentVersion int
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&currentVersion); err != nil {
		return fmt.Errorf("read current migration version: %w", err)
	}

	var pending []Migration
	for _, m := range s.migrations {
		if m.Version > currentVersion {
			pending = append(pending, m)
		}
	}
	if len(pending) == 0 {
		return nil
	}

	// Back up existing populated database before applying migrations.
	if currentVersion > 0 && s.backupDir != "" {
		ts := s.clk.NowUTC().Format("20060102-150405")
		targetVer := pending[len(pending)-1].Version
		backupPath := filepath.Join(s.backupDir, fmt.Sprintf("pre-migration-v%d-to-v%d-%s.db", currentVersion, targetVer, ts))
		if err := s.backupLocked(ctx, backupPath); err != nil {
			return fmt.Errorf("pre-migration backup: %w", err)
		}
	}

	nowStr := s.clk.NowUTC().Format(time.RFC3339)
	for _, m := range pending {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration %d: %w", m.Version, err)
		}
		if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("apply migration %d (%s): %w", m.Version, m.Name, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`, m.Version, nowStr); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %d: %w", m.Version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %d: %w", m.Version, err)
		}
	}
	return nil
}

// Close closes the SQLite connection cleanly.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	return err
}

// DBPath returns the path to the SQLite database file.
func (s *Store) DBPath() string {
	return s.dbPath
}

// SchemaVersion returns the highest applied migration version.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return 0, ErrClosed
	}
	var v int
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&v)
	return v, err
}

// Backup writes a consistent single-file SQLite backup to destPath using VACUUM INTO.
func (s *Store) Backup(ctx context.Context, destPath string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.backupLocked(ctx, destPath)
}

func (s *Store) backupLocked(ctx context.Context, destPath string) error {
	if s.db == nil {
		return ErrClosed
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o700); err != nil {
		return fmt.Errorf("create backup destination dir: %w", err)
	}
	// VACUUM INTO fails if the target file already exists; write to a temp file in the same dir and rename.
	tmpPath := destPath + ".tmp"
	_ = os.Remove(tmpPath)
	escaped := strings.ReplaceAll(filepath.ToSlash(tmpPath), "'", "''")
	if _, err := s.db.ExecContext(ctx, fmt.Sprintf("VACUUM INTO '%s'", escaped)); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("vacuum into backup: %w", err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		// On Windows os.Rename fails if destPath exists; remove and retry.
		if rmErr := os.Remove(destPath); rmErr == nil {
			if err2 := os.Rename(tmpPath, destPath); err2 == nil {
				return nil
			}
		}
		_ = os.Remove(tmpPath)
		return fmt.Errorf("move backup into place: %w", err)
	}
	return nil
}

// ValidateBackupFile checks that srcPath is a healthy RecordReport SQLite database within size limits.
func ValidateBackupFile(ctx context.Context, srcPath string) (int, error) {
	info, err := os.Stat(srcPath)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrInvalidBackup, err)
	}
	if info.IsDir() || info.Size() < 100 || info.Size() > limits.MaxRestoreDBBytes {
		return 0, fmt.Errorf("%w: invalid file size (%d bytes)", ErrInvalidBackup, info.Size())
	}

	// #nosec G304 -- user-selected backup file validated for size, SQLite header, and schema.
	f, err := os.Open(filepath.Clean(srcPath))
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrInvalidBackup, err)
	}
	header := make([]byte, 16)
	_, readErr := io.ReadFull(f, header)
	_ = f.Close()
	if readErr != nil || string(header) != "SQLite format 3\x00" {
		return 0, fmt.Errorf("%w: file is not a SQLite database", ErrInvalidBackup)
	}

	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(5000)", filepath.ToSlash(srcPath))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrInvalidBackup, err)
	}
	defer func() { _ = db.Close() }()

	var checkRes string
	if err := db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&checkRes); err != nil || checkRes != "ok" {
		return 0, fmt.Errorf("%w: sqlite integrity check failed (%q, %v)", ErrInvalidBackup, checkRes, err)
	}

	for _, table := range []string{"schema_migrations", "clients", "domains", "reports", "settings"} {
		var name string
		err := db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
		if err != nil {
			return 0, fmt.Errorf("%w: missing required table %q", ErrInvalidBackup, table)
		}
	}

	var version int
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version); err != nil || version < 1 {
		return 0, fmt.Errorf("%w: missing schema version", ErrInvalidBackup)
	}
	return version, nil
}

// Restore validates srcPath, takes a safety copy of the current DB, closes the DB,
// removes -wal and -shm files (C9), swaps the database in place, and rolls back if any step fails.
func (s *Store) Restore(ctx context.Context, srcPath string) error {
	return s.restoreWithSwapHook(ctx, srcPath, nil)
}

func (s *Store) restoreWithSwapHook(ctx context.Context, srcPath string, afterCloseHook func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}

	maxVer := 0
	for _, m := range s.migrations {
		if m.Version > maxVer {
			maxVer = m.Version
		}
	}
	backupVer, err := ValidateBackupFile(ctx, srcPath)
	if err != nil {
		return err
	}
	if backupVer > maxVer {
		return fmt.Errorf("%w: backup schema version %d is newer than this app (v%d)", ErrInvalidBackup, backupVer, maxVer)
	}

	// Copy srcPath into a staging file alongside dbPath first so cross-drive renames never fail mid-swap.
	stagePath := s.dbPath + ".restore-stage"
	if err := copyFile(srcPath, stagePath); err != nil {
		return fmt.Errorf("stage restore file: %w", err)
	}
	defer func() { _ = os.Remove(stagePath) }()

	// Create a consistent rollback snapshot of the live database before closing.
	rollbackPath := s.dbPath + ".pre-restore-rollback"
	if err := s.backupLocked(ctx, rollbackPath); err != nil {
		return fmt.Errorf("create pre-restore rollback copy: %w", err)
	}

	// Close live database cleanly.
	if s.db != nil {
		if err := s.db.Close(); err != nil {
			_ = os.Remove(rollbackPath)
			return fmt.Errorf("close active database: %w", err)
		}
		s.db = nil
	}

	restorePrevious := func(origErr error) error {
		_ = removeWALFiles(s.dbPath)
		_ = os.Remove(s.dbPath)
		if rbErr := os.Rename(rollbackPath, s.dbPath); rbErr != nil {
			_ = copyFile(rollbackPath, s.dbPath)
		}
		if reopened, openErr := openSQLite(ctx, s.dbPath); openErr == nil {
			s.db = reopened
		}
		return origErr
	}

	// C9: remove stale -wal and -shm files before swapping.
	if err := removeWALFiles(s.dbPath); err != nil {
		return restorePrevious(fmt.Errorf("remove wal/shm files: %w", err))
	}

	if afterCloseHook != nil {
		if err := afterCloseHook(); err != nil {
			return restorePrevious(err)
		}
	}

	if err := os.Remove(s.dbPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return restorePrevious(fmt.Errorf("remove old database: %w", err))
	}
	if err := os.Rename(stagePath, s.dbPath); err != nil {
		return restorePrevious(fmt.Errorf("swap restored database: %w", err))
	}

	newDB, err := openSQLite(ctx, s.dbPath)
	if err != nil {
		return restorePrevious(fmt.Errorf("reopen restored database: %w", err))
	}
	s.db = newDB

	if err := s.migrate(ctx); err != nil {
		_ = s.db.Close()
		s.db = nil
		return restorePrevious(fmt.Errorf("migrate restored database: %w", err))
	}

	_ = os.Remove(rollbackPath)
	return nil
}

func removeWALFiles(dbPath string) error {
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(dbPath + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func copyFile(src, dst string) error {
	// #nosec G304 -- validated database backup/staging path inside local restore flow.
	in, err := os.Open(filepath.Clean(src))
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	// #nosec G304 -- staging path derived from local SQLite database path.
	out, err := os.OpenFile(filepath.Clean(dst), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}
