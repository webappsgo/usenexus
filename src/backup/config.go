package backup

import (
	"fmt"

	"github.com/webappsgo/usenexus/src/config"
)

// LimitsFromConfig converts configured restore bounds into byte limits.
func LimitsFromConfig(settings config.RestoreConfig) (RestoreLimits, error) {
	archiveBytes, err := config.ParseByteSize(settings.MaxArchiveSize)
	if err != nil {
		return RestoreLimits{}, fmt.Errorf("parse restore max_archive_size: %w", err)
	}
	expandedBytes, err := config.ParseByteSize(settings.MaxExpandedSize)
	if err != nil {
		return RestoreLimits{}, fmt.Errorf("parse restore max_expanded_size: %w", err)
	}
	fileBytes, err := config.ParseByteSize(settings.MaxFileSize)
	if err != nil {
		return RestoreLimits{}, fmt.Errorf("parse restore max_file_size: %w", err)
	}
	if settings.MaxFiles <= 0 || settings.MaxPathLength <= 0 {
		return RestoreLimits{}, fmt.Errorf("restore file count and path length limits must be positive")
	}
	return RestoreLimits{
		MaxArchiveBytes: archiveBytes,
		MaxTotalBytes:   expandedBytes,
		MaxFiles:        settings.MaxFiles,
		MaxPathLength:   settings.MaxPathLength,
		MaxFileBytes:    fileBytes,
	}, nil
}
