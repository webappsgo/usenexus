package backup

import (
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestLimitsFromConfig(t *testing.T) {
	settings := config.Default().Server.Restore
	settings.MaxArchiveSize = "20GB"
	settings.MaxExpandedSize = "50GB"
	settings.MaxFiles = 1000000
	settings.MaxPathLength = 4096
	limits, err := LimitsFromConfig(settings)
	if err != nil {
		t.Fatal(err)
	}
	if limits.MaxArchiveBytes != 20<<30 || limits.MaxTotalBytes != 50<<30 || limits.MaxFiles != 1000000 || limits.MaxPathLength != 4096 {
		t.Fatalf("configured restore limits were not converted: %+v", limits)
	}
	settings.MaxExpandedSize = "invalid"
	if _, err := LimitsFromConfig(settings); err == nil {
		t.Fatal("invalid expanded size was accepted")
	}
}
