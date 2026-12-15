package svcmgr

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/paths"
)

func TestServiceUninstallRequiresExactConfirmation(t *testing.T) {
	for _, answer := range []string{"", "n\n", "yes\n"} {
		input, err := os.CreateTemp(t.TempDir(), "answer")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := input.WriteString(answer); err != nil {
			t.Fatal(err)
		}
		if _, err := input.Seek(0, 0); err != nil {
			t.Fatal(err)
		}
		if err := confirmServiceUninstall(input, os.Stdout); err == nil {
			t.Errorf("confirmation %q unexpectedly accepted", answer)
		}
		if err := input.Close(); err != nil {
			t.Errorf("close uninstall confirmation input: %v", err)
		}
	}
	for _, answer := range []string{"y\n", "Y\n"} {
		input, err := os.CreateTemp(t.TempDir(), "answer")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = input.WriteString(answer)
		_, _ = input.Seek(0, 0)
		if err := confirmServiceUninstall(input, os.Stdout); err != nil {
			t.Errorf("confirmation %q rejected: %v", answer, err)
		}
		if err := input.Close(); err != nil {
			t.Errorf("close uninstall confirmation input: %v", err)
		}
	}
}

func TestDetectServiceManagerForPlatformAndPrivilege(t *testing.T) {
	tests := []struct {
		name      string
		os        string
		elevated  bool
		home      string
		wantInit  string
		wantUnit  string
		wantUser  bool
		wantError string
	}{
		{name: "macOS user agent", os: "darwin", home: "/home/alice", wantInit: "launchd", wantUnit: "/home/alice/Library/LaunchAgents/io.github.webappsgo.usenexus.plist", wantUser: true},
		{name: "macOS daemon", os: "darwin", elevated: true, home: "/home/alice", wantInit: "launchd", wantUnit: "/Library/LaunchDaemons/io.github.webappsgo.usenexus.plist"},
		{name: "FreeBSD refuses user install", os: "freebsd", wantError: "requires root privileges"},
		{name: "FreeBSD system service", os: "freebsd", elevated: true, wantInit: "rc.d", wantUnit: "/usr/local/etc/rc.d/usenexus"},
		{name: "Windows refuses user install", os: "windows", wantError: "requires administrator privileges"},
		{name: "Windows system service", os: "windows", elevated: true, wantInit: "windows", wantUnit: "usenexus"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			manager, err := detectServiceManagerFor(test.os, test.elevated, test.home)
			if test.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("detect error = %v, want containing %q", err, test.wantError)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if manager.init != test.wantInit || manager.unit != test.wantUnit || manager.user != test.wantUser {
				t.Fatalf("manager = %+v, want init=%q unit=%q user=%v", manager, test.wantInit, test.wantUnit, test.wantUser)
			}
		})
	}
}

func TestSafeRemovalPathRejectsUnsafeAndProtectedRoots(t *testing.T) {
	for _, path := range []string{"", ".", "relative/data", string(filepath.Separator)} {
		if err := safeRemovalPath(path); err == nil {
			t.Errorf("safeRemovalPath(%q) accepted an unsafe path", path)
		}
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{"/etc", "/var", "/usr", "/home", "/root"} {
			if err := safeRemovalPath(path); err == nil {
				t.Errorf("safeRemovalPath(%q) accepted a protected system root", path)
			}
		}
	}
	if err := safeRemovalPath(filepath.Join(t.TempDir(), "application-data")); err != nil {
		t.Fatalf("safeRemovalPath rejected an application data directory: %v", err)
	}
}

func TestDetectServiceManagerForUnknownPlatform(t *testing.T) {
	if _, err := detectServiceManagerFor("plan9", true, "/tmp"); err == nil || !strings.Contains(err.Error(), "unsupported init system on plan9") {
		t.Fatalf("unknown platform detection error = %v", err)
	}
}

func TestUniquePathsRemovesDuplicatesAndEmptyPaths(t *testing.T) {
	got := uniquePaths("/tmp/a", "/tmp/a/.", "", "/tmp/b")
	if strings.Join(got, ",") != "/tmp/a,/tmp/b" {
		t.Fatalf("uniquePaths() = %v", got)
	}
}

func TestServiceOperationNames(t *testing.T) {
	for _, operation := range []string{"install", "status", "start", "stop", "restart", "reload", "disable", "uninstall"} {
		if normalizeServiceOperation("--"+operation) != operation {
			t.Errorf("operation normalization failed for %q", operation)
		}
	}
}

func TestServiceExecArgumentsHonorResolvedPaths(t *testing.T) {
	resolved := paths.Paths{Config: "/etc/custom config", Data: "/srv/data", DB: "/srv/db", Spool: "/srv/spool", Cache: "/var/cache/app", Logs: "/var/log/app", Backup: "/srv/backup"}
	args := serviceExecArgs("/usr/local/bin/usenexus", resolved)
	joined := strings.Join(args, " ")
	for _, expected := range []string{"--config=/etc/custom config", "--data=/srv/data", "--db-dir=/srv/db", "--spool-dir=/srv/spool", "--cache=/var/cache/app", "--log=/var/log/app", "--backup=/srv/backup"} {
		if !strings.Contains(joined, expected) {
			t.Errorf("service args %q omit %q", joined, expected)
		}
	}
}

func TestServiceTemplatesPreserveRuntimeArguments(t *testing.T) {
	args := []string{"/usr/local/bin/usenexus", "--config=/etc/app", "--data=/var/lib/app"}
	for name, content := range map[string]string{
		"sysv":    sysVTemplate(args, servicePIDFile, "/var/log/app/server.log"),
		"rc.d":    rcDTemplate(args, filepath.Dir(servicePIDFile), "/var/log/app"),
		"launchd": launchdTemplate(args, "/var/log/app/out.log", "/var/log/app/err.log"),
	} {
		t.Run(name, func(t *testing.T) {
			for _, expected := range []string{"/usr/local/bin/usenexus", "--config=/etc/app", "--data=/var/lib/app"} {
				if !strings.Contains(content, expected) {
					t.Errorf("template omits %q: %s", expected, content)
				}
			}
			if name == "sysv" && !strings.Contains(content, servicePIDFile) {
				t.Errorf("template omits project PID path %q", servicePIDFile)
			}
		})
	}
}

func TestSystemdServiceStatusEnablementAndPID(t *testing.T) {
	binDir := t.TempDir()
	writeFakeSystemctl(t, binDir)
	t.Setenv("PATH", binDir)
	manager := serviceManager{init: "systemd", name: "usenexus", unit: filepath.Join(t.TempDir(), "usenexus.service")}
	if err := os.WriteFile(manager.unit, []byte("unit"), 0600); err != nil {
		t.Fatal(err)
	}
	if !serviceInstalled(manager) {
		t.Fatal("serviceInstalled rejected an existing systemd unit")
	}
	t.Setenv("SERVICE_MANAGER_TEST_ACTIVE", "active")
	t.Setenv("SERVICE_MANAGER_TEST_ENABLED", "enabled")
	t.Setenv("SERVICE_MANAGER_TEST_PID", "42")
	if got := serviceStatus(manager); got != "active" {
		t.Fatalf("serviceStatus() = %q, want active", got)
	}
	if !serviceEnabled(manager) {
		t.Fatal("serviceEnabled returned false for enabled unit")
	}
	if got := servicePID(manager); got != "42" {
		t.Fatalf("servicePID() = %q, want 42", got)
	}
	if got := serviceState(manager); got != "running" {
		t.Fatalf("serviceState() = %q, want running", got)
	}

	t.Setenv("SERVICE_MANAGER_TEST_ACTIVE", "inactive")
	t.Setenv("SERVICE_MANAGER_TEST_ENABLED", "enabled")
	t.Setenv("SERVICE_MANAGER_TEST_PID", "0")
	if got := serviceState(manager); got != "stopped" {
		t.Fatalf("enabled inactive service state = %q, want stopped", got)
	}
	t.Setenv("SERVICE_MANAGER_TEST_ENABLED", "disabled")
	if got := serviceState(manager); got != "disabled" {
		t.Fatalf("disabled service state = %q, want disabled", got)
	}
}

func TestSystemdUserServiceActionPreservesArgumentBoundaries(t *testing.T) {
	binDir := t.TempDir()
	writeFakeSystemctl(t, binDir)
	argumentFile := filepath.Join(t.TempDir(), "args.txt")
	t.Setenv("PATH", binDir)
	t.Setenv("SERVICE_MANAGER_TEST_ARGS", argumentFile)
	manager := serviceManager{init: "systemd", name: "usenexus", user: true}
	if err := serviceAction(manager, "start"); err != nil {
		t.Fatal(err)
	}
	arguments, err := os.ReadFile(argumentFile)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(arguments), "--user\nstart\nusenexus\n"; got != want {
		t.Fatalf("systemctl arguments = %q, want %q", got, want)
	}
}

func TestServiceActionAndCommandOutputPropagateFailures(t *testing.T) {
	binDir := t.TempDir()
	writeFakeSystemctl(t, binDir)
	t.Setenv("PATH", binDir)
	t.Setenv("SERVICE_MANAGER_TEST_EXIT", "7")
	if err := serviceAction(serviceManager{init: "systemd", name: "usenexus"}, "restart"); err == nil || !strings.Contains(err.Error(), "systemctl restart usenexus") {
		t.Fatalf("failed service action error = %v, want command context", err)
	}
	if got := serviceCommandOutput("systemctl", "is-active", "usenexus"); got != "inactive" {
		t.Fatalf("failed empty command output = %q, want inactive", got)
	}
}

func writeFakeSystemctl(t *testing.T, binDir string) {
	t.Helper()
	path := filepath.Join(binDir, "systemctl")
	script := "#!/bin/sh\n" +
		"if [ -n \"$SERVICE_MANAGER_TEST_ARGS\" ]; then printf '%s\\n' \"$@\" > \"$SERVICE_MANAGER_TEST_ARGS\"; fi\n" +
		"case \"$1\" in\n" +
		"  --user) command=\"$2\" ;;\n" +
		"  *) command=\"$1\" ;;\n" +
		"esac\n" +
		"case \"$command\" in\n" +
		"  is-active) output=\"$SERVICE_MANAGER_TEST_ACTIVE\" ;;\n" +
		"  is-enabled) output=\"$SERVICE_MANAGER_TEST_ENABLED\" ;;\n" +
		"  show) output=\"$SERVICE_MANAGER_TEST_PID\" ;;\n" +
		"  *) output=\"$SERVICE_MANAGER_TEST_OUTPUT\" ;;\n" +
		"esac\n" +
		"if [ -n \"$output\" ]; then printf '%s\\n' \"$output\"; fi\n" +
		"exit \"${SERVICE_MANAGER_TEST_EXIT:-0}\"\n"
	if err := os.WriteFile(path, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
}
