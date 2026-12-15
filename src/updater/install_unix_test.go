//go:build !windows

package updater

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateInstallTargetRequiresOwnerWritableDirectory(t *testing.T) {
	dir := t.TempDir()
	executable := filepath.Join(dir, "usenexus")
	if err := os.WriteFile(executable, []byte("binary"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Errorf("restore temporary directory permissions: %v", err)
		}
	}()
	if _, _, err := validateInstallTarget(executable); err == nil {
		t.Fatal("install target in a directory without owner write permission was accepted")
	}
}
