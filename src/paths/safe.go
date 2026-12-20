package paths

import (
	"errors"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	ErrPathTraversal = errors.New("path traversal attempt detected")
	ErrInvalidPath   = errors.New("invalid path characters")
	ErrPathTooLong   = errors.New("path exceeds maximum length")
	validPathSegment = regexp.MustCompile(`^[a-z0-9_-]+$`)
	validFileSegment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// SafePath normalizes and validates a configured URL path or identifier.
func SafePath(input string) (string, error) {
	if input == "" {
		return "", nil
	}
	if len(input) > 2048 {
		return "", ErrPathTooLong
	}
	if strings.Contains(input, "..") {
		return "", ErrPathTraversal
	}
	for _, segment := range strings.Split(strings.Trim(input, "/"), "/") {
		if segment == "" {
			continue
		}
		if segment == "." || segment == ".." {
			return "", ErrPathTraversal
		}
		if len(segment) > 64 {
			return "", ErrPathTooLong
		}
		if !validPathSegment.MatchString(segment) {
			return "", ErrInvalidPath
		}
	}
	return strings.Trim(path.Clean(input), "/"), nil
}

// SafeResourcePath validates a relative resource name while preserving case and dots.
func SafeResourcePath(input string) (string, error) {
	if len(input) > 2048 || strings.Contains(input, `\`) {
		return "", ErrPathTraversal
	}
	segments := make([]string, 0)
	for _, segment := range strings.Split(strings.Trim(input, "/"), "/") {
		if segment == "" {
			continue
		}
		if segment == "." || segment == ".." {
			return "", ErrPathTraversal
		}
		if len(segment) > 255 || !validFileSegment.MatchString(segment) {
			return "", ErrInvalidPath
		}
		segments = append(segments, segment)
	}
	if len(segments) == 0 {
		return "", ErrInvalidPath
	}
	return strings.Join(segments, "/"), nil
}

// SafeFilePath resolves a resource under baseDir and rejects paths outside it.
func SafeFilePath(baseDir, userPath string) (string, error) {
	safe, err := SafeResourcePath(userPath)
	if err != nil {
		return "", err
	}
	base, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	full, err := filepath.Abs(filepath.Join(base, filepath.FromSlash(safe)))
	if err != nil {
		return "", err
	}
	relative, err := filepath.Rel(base, full)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return "", ErrPathTraversal
	}
	return full, nil
}
