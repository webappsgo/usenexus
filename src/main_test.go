package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/paths"
	"github.com/webappsgo/usenexus/src/server/store"
	"github.com/webappsgo/usenexus/src/svcmgr"
	"github.com/webappsgo/usenexus/src/updater"
)

func TestRunHelpVersionAndInvalidColor(t *testing.T) {
	if err := run([]string{"--help"}); err != nil {
		t.Fatalf("--help: %v", err)
	}
	if err := run([]string{"--version"}); err != nil {
		t.Fatalf("--version: %v", err)
	}
	if err := run([]string{"--color=purple"}); err == nil || !strings.Contains(err.Error(), "invalid --color") {
		t.Fatalf("invalid color error = %v", err)
	}
	if err := run([]string{"--unknown"}); err == nil || !strings.Contains(err.Error(), "invalid command arguments") {
		t.Fatalf("invalid flag error = %v", err)
	}
}

func TestRunVersionIncludesBuildMetadata(t *testing.T) {
	originalStdout := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	defer func() { os.Stdout = originalStdout }()
	if err := run([]string{"--version"}); err != nil {
		t.Fatalf("--version: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = originalStdout
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], filepath.Base(os.Args[0])+" ") || !strings.HasPrefix(lines[1], "Built: ") {
		t.Fatalf("--version output = %q", output)
	}
}

func TestCommandHelpAndUnsupportedOperation(t *testing.T) {
	if command, ok := commandHelp([]string{"--maintenance", "--help"}, "maintenance"); !ok || command != "maintenance" {
		t.Fatalf("commandHelp returned %q, %v", command, ok)
	}
	if _, ok := commandHelp([]string{"--unknown", "--help"}, "maintenance"); ok {
		t.Fatal("unknown command received command help")
	}
	if err := svcmgr.ValidatePlatform("plan9"); err == nil || !strings.Contains(err.Error(), "unsupported init system") {
		t.Fatalf("unsupported service platform error = %v", err)
	}
	if err := run([]string{"--service", "--help"}); err != nil {
		t.Fatalf("service help: %v", err)
	}
	for _, command := range []string{"maintenance", "update", "shell"} {
		if err := run([]string{"--" + command, "--help"}); err != nil {
			t.Errorf("%s help: %v", command, err)
		}
	}
}

func TestOptionalUpdateFlagArguments(t *testing.T) {
	for _, test := range []struct {
		args []string
		want []string
	}{
		{args: []string{"--update"}, want: []string{"--update=yes"}},
		{args: []string{"--update", "--config", "/config"}, want: []string{"--update=yes", "--config", "/config"}},
		{args: []string{"--update", "check"}, want: []string{"--update", "check"}},
		{args: []string{"--update=branch", "beta"}, want: []string{"--update=branch", "beta"}},
	} {
		got := normalizeUpdateArguments(test.args)
		if strings.Join(got, "\x00") != strings.Join(test.want, "\x00") {
			t.Errorf("normalizeUpdateArguments(%q) = %q; want %q", test.args, got, test.want)
		}
	}
}

func TestUpdateRestartArgumentsDropUpdateCommand(t *testing.T) {
	for _, test := range []struct {
		args []string
		want []string
	}{
		{args: []string{"--config", "/etc/usenexus", "--update", "yes"}, want: []string{"--config", "/etc/usenexus"}},
		{args: []string{"--update=yes", "--data=/var/lib/usenexus"}, want: []string{"--data=/var/lib/usenexus"}},
		{args: []string{"--update", "--config", "/etc/usenexus"}, want: []string{"--config", "/etc/usenexus"}},
		{args: []string{"--config", "/etc/usenexus", "--maintenance", "update"}, want: []string{"--config", "/etc/usenexus"}},
		{args: []string{"--config", "/etc/usenexus", "--maintenance", "update", "yes"}, want: []string{"--config", "/etc/usenexus"}},
		{args: []string{"--maintenance=update", "--data=/var/lib/usenexus"}, want: []string{"--data=/var/lib/usenexus"}},
		{args: []string{"--maintenance=update", "yes", "--data=/var/lib/usenexus"}, want: []string{"--data=/var/lib/usenexus"}},
	} {
		got := restartArguments(test.args)
		if strings.Join(got, "\x00") != strings.Join(test.want, "\x00") {
			t.Errorf("restartArguments(%q) = %q; want %q", test.args, got, test.want)
		}
	}
}

func TestServerRejectsFlagsOutsideTheAICommandSet(t *testing.T) {
	for _, flag := range []string{"--db-dir", "--spool-dir", "--nntp-port", "--nntps-port", "--smtp-mx-port", "--smtp-port", "--smtp-submission-port", "--smtps-port", "--i2p"} {
		if err := run([]string{flag, "0"}); err == nil {
			t.Errorf("server accepted unlisted top-level flag %q", flag)
		}
	}
}

func TestUpdateCommandBranchAndMaintenanceAlias(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousClient := updateClient
	defer func() { updateClient = previousClient }()
	updateClient = updater.NewClient()
	if err := runUpdateCommand("usenexus", "branch", paths.Paths{Config: configDir}, []string{"daily"}); err != nil {
		t.Fatal(err)
	}
	branch, err := updateClient.ReadBranch(configDir)
	if err != nil || branch != "devel" {
		t.Fatalf("branch after CLI operation = %q, %v", branch, err)
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/webappsgo/usenexus/releases" {
			t.Errorf("maintenance update API path = %q", r.URL.Path)
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer api.Close()
	updateClient.APIBase, updateClient.HTTPClient = api.URL, api.Client()
	if err := runCommand("usenexus", "", "update", "", "", paths.Paths{Config: configDir, DB: filepath.Join(configDir, "db")}, nil); err != nil {
		t.Fatalf("maintenance update alias: %v", err)
	}
}

func TestExitCodeUsesOperationExitStatus(t *testing.T) {
	if got := exitCode(&updater.ExitError{Code: 75}); got != 75 {
		t.Fatalf("exitCode = %d; want 75", got)
	}
	if got := exitCode(fmt.Errorf("ordinary failure")); got != 1 {
		t.Fatalf("ordinary error exitCode = %d; want 1", got)
	}
}

func TestRunRejectsUnsupportedRuntimeOptions(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{name: "base URL", args: []string{"--baseurl=/../prefix"}, want: "baseurl"},
		{name: "daemon", args: []string{"--daemon"}, want: "daemon"},
		{name: "PID file", args: []string{"--pid=/tmp/usenexus.pid"}, want: "PID"},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := append([]string{"--config", t.TempDir()}, test.args...)
			err := run(args)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("run error = %v, want it to mention %q", err, test.want)
			}
		})
	}
}

func TestRunConfigurationAndStatusErrors(t *testing.T) {
	t.Run("invalid configuration file", func(t *testing.T) {
		configDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: ["), 0600); err != nil {
			t.Fatal(err)
		}
		err := run([]string{"--config", configDir, "--status", "--address", "127.0.0.1", "--port", "1"})
		if err == nil || !strings.Contains(err.Error(), "server is unhealthy") {
			t.Fatalf("malformed configuration did not fall back to defaults before status check: %v", err)
		}
	})

	t.Run("unavailable status endpoint", func(t *testing.T) {
		err := run([]string{"--config", t.TempDir(), "--status", "--address", "127.0.0.1", "--port", "1"})
		if err == nil || !strings.Contains(err.Error(), "server is unhealthy") {
			t.Fatalf("status error = %v", err)
		}
	})

	t.Run("invalid config directory", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "not-a-directory")
		if err := os.WriteFile(file, []byte("file"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := run([]string{"--config", file}); err == nil {
			t.Fatal("configuration file path was accepted as a directory")
		}
	})
}

func TestStatusCheckReportsHealthAndFailure(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		health string
		wantOK bool
	}{
		{name: "healthy", status: http.StatusOK, health: "healthy", wantOK: true},
		{name: "degraded", status: http.StatusOK, health: "degraded"},
		{name: "unhealthy", status: http.StatusServiceUnavailable, health: "unhealthy"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/server/healthz" {
					t.Errorf("health path = %q", r.URL.Path)
				}
				if r.Header.Get("Accept") != "application/json" {
					t.Errorf("health Accept = %q", r.Header.Get("Accept"))
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(test.status)
				if _, err := fmt.Fprintf(w, `{"status":%q}`, test.health); err != nil {
					t.Errorf("write health response: %v", err)
				}
			}))
			defer server.Close()
			address, portText, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
			if err != nil {
				t.Fatal(err)
			}
			port, err := strconv.Atoi(portText)
			if err != nil {
				t.Fatal(err)
			}
			err = statusCheck(address, port, config.Config{Database: config.DatabaseConfig{Driver: "sqlite"}}, paths.Paths{DB: t.TempDir()})
			if test.wantOK && err != nil {
				t.Fatalf("healthy status check: %v", err)
			}
			if !test.wantOK && err == nil {
				t.Fatal("unhealthy status check succeeded")
			}
		})
	}
}

func TestStatusCheckReportsFreshPersistedUpdateWithoutReleaseCheck(t *testing.T) {
	ctx := context.Background()
	config := config.Config{Database: config.DatabaseConfig{Driver: "sqlite"}}
	paths := paths.Paths{DB: filepath.Join(t.TempDir(), "db")}
	db, err := openConfiguredStore(ctx, config, "", paths.DB)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveUpdateCheckState(ctx, store.UpdateCheckState{Channel: "stable", CurrentVersion: Version, LatestVersion: "v9.9.9", Available: true, CheckedAt: time.Now().UTC()}); err != nil {
		if closeErr := db.Close(); closeErr != nil {
			t.Errorf("close database after save failure: %v", closeErr)
		}
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	health := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := fmt.Fprint(w, `{"status":"healthy"}`); err != nil {
			t.Errorf("write health response: %v", err)
		}
	}))
	defer health.Close()
	address, portText, err := net.SplitHostPort(strings.TrimPrefix(health.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previousStdout := os.Stdout
	os.Stdout = writeEnd
	checkErr := statusCheck(address, port, config, paths)
	_ = writeEnd.Close()
	os.Stdout = previousStdout
	output, readErr := io.ReadAll(readEnd)
	_ = readEnd.Close()
	if checkErr != nil || readErr != nil {
		t.Fatalf("status check = %v, read output = %v", checkErr, readErr)
	}
	if !strings.Contains(string(output), "Update: available") {
		t.Fatalf("status output omitted persisted update state: %s", output)
	}
}
