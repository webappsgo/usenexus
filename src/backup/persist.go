package backup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// WriteExclusive stores a verified full archive without overwriting an existing backup.
func WriteExclusive(directory, filename string, archive []byte) (resultErr error) {
	if !validBaseName(filename) {
		return fmt.Errorf("invalid backup filename")
	}
	file, err := os.CreateTemp(directory, ".backup-create-*")
	if err != nil {
		return fmt.Errorf("create backup staging file: %w", err)
	}
	staging := file.Name()
	defer func() {
		if err := os.Remove(staging); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove backup staging file: %w", err))
		}
	}()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return fmt.Errorf("secure backup staging file: %w", err)
	}
	if err := writeSyncAndClose(file, archive); err != nil {
		return fmt.Errorf("write backup staging file: %w", err)
	}
	if err := installArchiveExclusive(staging, filepath.Join(directory, filename)); err != nil {
		return fmt.Errorf("create backup %s: %w", filename, err)
	}
	return nil
}

// WriteReplace atomically replaces the fixed-name daily or hourly incremental.
func WriteReplace(directory, filename string, archive []byte) (resultErr error) {
	if !validBaseName(filename) {
		return fmt.Errorf("invalid backup filename")
	}
	file, err := os.CreateTemp(directory, ".backup-replace-*")
	if err != nil {
		return fmt.Errorf("create backup staging file: %w", err)
	}
	staging := file.Name()
	defer func() {
		if err := os.Remove(staging); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove backup staging file: %w", err))
		}
	}()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return fmt.Errorf("secure backup staging file: %w", err)
	}
	if err := writeSyncAndClose(file, archive); err != nil {
		return fmt.Errorf("write backup staging file: %w", err)
	}
	destination := filepath.Join(directory, filename)
	if err := replaceArchiveFile(staging, destination); err != nil {
		return fmt.Errorf("replace backup %s: %w", filename, err)
	}
	return nil
}

func writeSyncAndClose(file *os.File, data []byte) error {
	for len(data) > 0 {
		written, err := file.Write(data)
		if err != nil {
			_ = file.Close()
			return err
		}
		if written == 0 {
			_ = file.Close()
			return os.ErrInvalid
		}
		data = data[written:]
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}
