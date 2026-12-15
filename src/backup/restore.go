package backup

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ReadIncrementalPair reads an archive and, if it is incremental, its exact full base.
func ReadIncrementalPair(directory, filename, password string, limits RestoreLimits) (Contents, error) {
	if !validBaseName(filename) {
		return Contents{}, errors.New("invalid backup filename")
	}
	archivePath := filepath.Join(directory, filename)
	archive, err := readPath(archivePath, password, limits)
	if err != nil {
		return Contents{}, err
	}
	if archive.Manifest.Type == "full" {
		return archive, nil
	}
	if !validBaseName(archive.Manifest.BaseBackup) {
		return Contents{}, fmt.Errorf("%w: incremental base filename is invalid", ErrBaseMissing)
	}
	basePath := filepath.Join(directory, archive.Manifest.BaseBackup)
	base, err := readPath(basePath, password, limits)
	if err != nil {
		if errors.Is(err, ErrRestoreLimit) {
			return Contents{}, err
		}
		if errors.Is(err, os.ErrNotExist) {
			return Contents{}, fmt.Errorf("%w: %s", ErrBaseMissing, archive.Manifest.BaseBackup)
		}
		return Contents{}, fmt.Errorf("%w: %v", ErrBaseCorrupt, err)
	}
	contents, err := ApplyIncremental(base, archive, archive.Manifest.BaseBackup)
	if err != nil {
		return Contents{}, err
	}
	if err := checkLimits(contents, limits); err != nil {
		return Contents{}, err
	}
	return contents, nil
}

func readPath(filename, password string, limits RestoreLimits) (Contents, error) {
	file, err := os.Open(filename)
	if err != nil {
		return Contents{}, err
	}
	contents, readErr := Read(file, password, limits)
	closeErr := file.Close()
	if readErr != nil {
		return Contents{}, readErr
	}
	if closeErr != nil {
		return Contents{}, closeErr
	}
	return contents, nil
}

// SelectNewestFull picks by the UTC date embedded in the filename, then modification time.
func SelectNewestFull(directory, project string) (string, error) {
	files, err := listRegularBackups(directory, project)
	if err != nil {
		return "", err
	}
	var fulls []backupFile
	for _, file := range files {
		if isIncrementalName(file.name, project) {
			continue
		}
		fulls = append(fulls, file)
	}
	if len(fulls) == 0 {
		return "", os.ErrNotExist
	}
	sort.Slice(fulls, func(i, j int) bool {
		if fulls[i].date.Equal(fulls[j].date) {
			return fulls[i].modTime.Before(fulls[j].modTime)
		}
		return fulls[i].date.Before(fulls[j].date)
	})
	return fulls[len(fulls)-1].name, nil
}

// CreateFiles snapshots regular files beneath the supplied roots using archive-relative names.
// Callers provide canonical names and may add generated entries such as app_secrets.json.
func CreateFiles(roots map[string]string) ([]InputFile, error) {
	var files []InputFile
	for archiveRoot, sourceRoot := range roots {
		cleanRoot, err := cleanPath(strings.TrimSuffix(archiveRoot, "/"))
		if err != nil {
			return nil, fmt.Errorf("invalid archive root %q", archiveRoot)
		}
		err = filepath.WalkDir(sourceRoot, func(filename string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() {
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return nil
			}
			relative, err := filepath.Rel(sourceRoot, filename)
			if err != nil {
				return err
			}
			name := filepath.ToSlash(filepath.Join(cleanRoot, relative))
			data, err := os.ReadFile(filename)
			if err != nil {
				return err
			}
			files = append(files, InputFile{Path: name, Data: data, MTime: info.ModTime().UTC()})
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("snapshot %s: %w", sourceRoot, err)
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

// ReadAllLimit is an exported bounded read helper for callers that snapshot generated data.
func ReadAllLimit(reader io.Reader, limit int64) ([]byte, error) {
	if limit <= 0 {
		limit = defaultMaxBytes
	}
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("backup input exceeds limit")
	}
	return bytes.Clone(data), nil
}

// SnapshotTime returns one UTC timestamp suitable for a consistent backup run.
func SnapshotTime() time.Time { return time.Now().UTC() }
