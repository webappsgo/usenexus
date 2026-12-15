package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// SnapshotSQLite creates a consistent SQLite snapshot through the store's
// serialized write handle. The caller must provide a private destination path.
func (s *Store) SnapshotSQLite(ctx context.Context, owner DatabaseOwner, destination string) error {
	if s == nil || s.driver != "sqlite" {
		return errors.New("SQLite snapshot requires a SQLite store")
	}
	if destination == "" {
		return errors.New("SQLite snapshot destination is required")
	}
	destination, err := filepath.Abs(destination)
	if err != nil {
		return fmt.Errorf("resolve SQLite snapshot destination: %w", err)
	}
	source := s.serverPath
	db := s.serverWriteDB
	if owner == UsersOwner {
		source = s.usersPath
		db = s.usersWriteDB
	}
	if source == "" || db == nil {
		return errors.New("SQLite snapshot write handle is unavailable")
	}
	source, err = filepath.Abs(source)
	if err != nil {
		return fmt.Errorf("resolve SQLite database path: %w", err)
	}
	if source == destination {
		return errors.New("SQLite snapshot destination must differ from the database path")
	}
	if _, err := os.Lstat(destination); err == nil {
		return fmt.Errorf("SQLite snapshot destination already exists: %s", destination)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect SQLite snapshot destination: %w", err)
	}
	directoryInfo, err := os.Stat(filepath.Dir(destination))
	if err != nil {
		return fmt.Errorf("inspect SQLite snapshot directory: %w", err)
	}
	if !directoryInfo.IsDir() || directoryInfo.Mode().Perm()&0077 != 0 {
		return errors.New("SQLite snapshot directory must be a private directory with no group or other permissions")
	}
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, destination); err != nil {
		_ = os.Remove(destination)
		return fmt.Errorf("create SQLite online snapshot: %w", err)
	}
	if err := os.Chmod(destination, 0600); err != nil {
		_ = os.Remove(destination)
		return fmt.Errorf("protect SQLite snapshot: %w", err)
	}
	return nil
}

// SQLiteModifiedAt returns the newest database or WAL modification time for
// the selected local SQLite database.
func (s *Store) SQLiteModifiedAt(owner DatabaseOwner) (time.Time, error) {
	if s == nil || s.driver != "sqlite" {
		return time.Time{}, errors.New("SQLite modification time requires a SQLite store")
	}
	path := s.serverPath
	if owner == UsersOwner {
		path = s.usersPath
	}
	if path == "" {
		return time.Time{}, errors.New("SQLite database path is unavailable")
	}
	var newest time.Time
	for _, candidate := range []string{path, path + "-wal"} {
		info, err := os.Stat(candidate)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && candidate != path {
				continue
			}
			return time.Time{}, fmt.Errorf("inspect SQLite database modification time: %w", err)
		}
		if info.ModTime().After(newest) {
			newest = info.ModTime()
		}
	}
	return newest.UTC().Truncate(time.Second), nil
}
