//go:build !windows

package updater

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCopyStagedBinaryCopiesFromOpenedFileToPrivateInstallDirectory(t *testing.T) {
	dataDir := t.TempDir()
	stageDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(stageDir, 0700); err != nil {
		t.Fatal(err)
	}
	stagePath := filepath.Join(stageDir, "usenexus.new")
	if err := os.WriteFile(stagePath, []byte("candidate"), 0755); err != nil {
		t.Fatal(err)
	}
	installDir := t.TempDir()
	protectedPath, err := copyStagedBinary(dataDir, "usenexus", filepath.Join(installDir, "usenexus"))
	if err != nil {
		t.Fatalf("copy staged binary: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Remove(protectedPath); err != nil && !os.IsNotExist(err) {
			t.Errorf("remove protected copy: %v", err)
		}
	})
	contents, err := os.ReadFile(protectedPath)
	if err != nil || string(contents) != "candidate" {
		t.Fatalf("protected copy = %q, %v", contents, err)
	}
	info, err := os.Stat(protectedPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("protected copy permissions = %v, %v; want 0600", info, err)
	}
}

func TestCopyStagedBinaryRejectsSymlinkedStagingEntries(t *testing.T) {
	t.Run("binary", func(t *testing.T) {
		dataDir := t.TempDir()
		stageDir := filepath.Join(dataDir, "update")
		if err := os.Mkdir(stageDir, 0700); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(t.TempDir(), "candidate")
		if err := os.WriteFile(outside, []byte("outside"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(stageDir, "usenexus.new")); err != nil {
			t.Fatal(err)
		}
		if _, err := copyStagedBinary(dataDir, "usenexus", filepath.Join(t.TempDir(), "usenexus")); err == nil {
			t.Fatal("copied a symlinked staged binary")
		}
	})
	t.Run("directory", func(t *testing.T) {
		parent := t.TempDir()
		outside := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(parent, "update")); err != nil {
			t.Fatal(err)
		}
		if _, err := copyStagedBinary(parent, "usenexus", filepath.Join(t.TempDir(), "usenexus")); err == nil || !strings.Contains(err.Error(), "directory safely") {
			t.Fatalf("symlinked update directory error = %v", err)
		}
	})
}
