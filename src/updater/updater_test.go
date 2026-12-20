package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestExitErrorPreservesMessageCauseAndStatus(t *testing.T) {
	cause := errors.New("installation failed")
	for _, test := range []struct {
		name string
		err  *ExitError
		want string
	}{
		{name: "status only", err: &ExitError{Code: 7}, want: "operation requested exit status 7"},
		{name: "wrapped cause", err: &ExitError{Code: 9, Err: cause}, want: cause.Error()},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := test.err.Error(); got != test.want {
				t.Errorf("Error() = %q; want %q", got, test.want)
			}
			if got := test.err.ExitCode(); got != test.err.Code {
				t.Errorf("ExitCode() = %d; want %d", got, test.err.Code)
			}
			if got := test.err.Unwrap(); got != test.err.Err {
				t.Errorf("Unwrap() = %v; want %v", got, test.err.Err)
			}
		})
	}
}

func TestRestartSelfStartsCurrentExecutable(t *testing.T) {
	if marker := os.Getenv("USENEXUS_RESTART_TEST_MARKER"); marker != "" {
		if err := os.WriteFile(marker, []byte("restarted"), 0600); err != nil {
			t.Fatal(err)
		}
		return
	}

	marker := filepath.Join(t.TempDir(), "restarted")
	t.Setenv("USENEXUS_RESTART_TEST_MARKER", marker)
	if err := (Client{}).RestartSelfWithArgs([]string{"-test.run=^TestRestartSelfStartsCurrentExecutable$"}); err != nil {
		t.Fatalf("restart current executable: %v", err)
	}
	if runtime.GOOS != "windows" {
		t.Fatal("Unix restart returned instead of replacing the current process")
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(marker); err == nil {
			if string(data) != "restarted" {
				t.Fatalf("restart marker = %q", data)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("restarted Windows process did not run the helper test")
}

func TestIsNewerReleaseHandlesNilVersionAndRollingReleases(t *testing.T) {
	published := time.Unix(200, 0).UTC()
	for _, test := range []struct {
		name      string
		release   *Release
		current   string
		epoch     string
		wantNewer bool
	}{
		{name: "nil release", current: "v1.0.0", epoch: "100"},
		{name: "new semantic version", release: &Release{TagName: "v1.1.0"}, current: "v1.0.0", wantNewer: true},
		{name: "same semantic version", release: &Release{TagName: "v1.0.0"}, current: "1.0.0"},
		{name: "devel published after build", release: &Release{TagName: "devel", PublishedAt: published}, current: "devel", epoch: "100", wantNewer: true},
		{name: "devel not newer than build", release: &Release{TagName: "devel", PublishedAt: published}, current: "devel", epoch: "200"},
		{name: "invalid build epoch", release: &Release{TagName: "devel", PublishedAt: published}, current: "devel", epoch: "invalid", wantNewer: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := isNewerRelease(test.release, test.current, test.epoch); got != test.wantNewer {
				t.Errorf("isNewerRelease(%+v, %q, %q) = %t; want %t", test.release, test.current, test.epoch, got, test.wantNewer)
			}
		})
	}
}

func TestNormalizeBranch(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
		bad   bool
	}{
		{input: "", want: "stable"},
		{input: "stable", want: "stable"},
		{input: "beta", want: "beta"},
		{input: "daily", want: "devel"},
		{input: "rolling", want: "devel"},
		{input: "dev", want: "devel"},
		{input: "development", want: "devel"},
		{input: "other", bad: true},
	} {
		got, err := NormalizeBranch(test.input)
		if test.bad {
			if err == nil {
				t.Errorf("NormalizeBranch(%q) succeeded", test.input)
			}
			continue
		}
		if err != nil || got != test.want {
			t.Errorf("NormalizeBranch(%q) = %q, %v; want %q", test.input, got, err, test.want)
		}
	}
}

func TestCheckForUpdateUsesRepositoryAndCumulativeChannels(t *testing.T) {
	currentPublished := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/webappsgo/usenexus/releases" || r.URL.Query().Get("per_page") != "100" {
			t.Errorf("release request = %s %s", r.Method, r.URL.String())
		}
		if r.Header.Get("Accept") != "application/vnd.github+json" {
			t.Errorf("release Accept = %q", r.Header.Get("Accept"))
		}
		if _, err := fmt.Fprintf(w, `[
{"tag_name":"v1.0.0","prerelease":false,"published_at":"%s"},
{"tag_name":"20260102-beta","prerelease":true,"published_at":"2026-01-02T00:00:00Z"},
{"tag_name":"v1.1.0","prerelease":false,"published_at":"2026-01-03T00:00:00Z"}
		]`, currentPublished.Format(time.RFC3339)); err != nil {
			t.Errorf("write release response: %v", err)
		}
	}))
	defer server.Close()
	client := NewClient()
	client.APIBase = server.URL
	client.HTTPClient = server.Client()
	got, err := client.CheckForUpdate(context.Background(), "v1.0.0", "beta", "0")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.TagName != "v1.1.0" {
		t.Fatalf("beta channel selected %+v; want newest stable release", got)
	}
}

func TestCheckForUpdateReturnsNilForNotFoundAndOldDevel(t *testing.T) {
	t.Run("not found", func(t *testing.T) {
		server := httptest.NewServer(http.NotFoundHandler())
		defer server.Close()
		client := NewClient()
		client.APIBase, client.HTTPClient = server.URL, server.Client()
		got, err := client.CheckForUpdate(context.Background(), "1.0.0", "stable", "0")
		if err != nil || got != nil {
			t.Fatalf("404 update check = %+v, %v", got, err)
		}
	})
	t.Run("same rolling tag compares build time", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, err := fmt.Fprint(w, `[{"tag_name":"devel","prerelease":true,"published_at":"2026-01-02T00:00:00Z"}]`); err != nil {
				t.Errorf("write release response: %v", err)
			}
		}))
		defer server.Close()
		client := NewClient()
		client.APIBase, client.HTTPClient = server.URL, server.Client()
		got, err := client.CheckForUpdate(context.Background(), "devel", "devel", "1767312000")
		if err != nil || got != nil {
			t.Fatalf("old rolling release = %+v, %v", got, err)
		}
	})
}

func TestCheckScheduledUpdateSelectsNewestEligibleRelease(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/webappsgo/usenexus/releases" {
			t.Errorf("scheduled release request path = %q", r.URL.Path)
		}
		if _, err := fmt.Fprint(w, `[
{"tag_name":"v1.2.2","prerelease":false,"published_at":"2026-01-01T00:00:00Z"},
{"tag_name":"v1.2.3","prerelease":false,"published_at":"2026-01-10T00:00:00Z"},
{"tag_name":"v1.2.4","prerelease":false,"published_at":"2026-02-14T00:00:00Z"}
		]`); err != nil {
			t.Errorf("write release response: %v", err)
		}
	}))
	defer server.Close()
	client := NewClient()
	client.APIBase, client.HTTPClient = server.URL, server.Client()
	got, err := client.CheckScheduledUpdate(context.Background(), "v1.2.2", "stable", "0", 30, time.Date(2026, 2, 19, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.TagName != "v1.2.3" {
		t.Fatalf("scheduled update = %+v; want eligible v1.2.3", got)
	}
}

func TestSetAndReadBranchPreserveOtherConfiguration(t *testing.T) {
	configDir := t.TempDir()
	path := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: 8080\n  branding:\n    title: Nexus\n"), 0600); err != nil {
		t.Fatal(err)
	}
	client := NewClient()
	if err := client.SetBranch(configDir, "daily"); err != nil {
		t.Fatal(err)
	}
	branch, err := client.ReadBranch(configDir)
	if err != nil || branch != "devel" {
		t.Fatalf("ReadBranch = %q, %v", branch, err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, preserved := range []string{"port: 8080", "title: Nexus", "branch: devel"} {
		if !strings.Contains(string(content), preserved) {
			t.Errorf("updated config missing %q: %s", preserved, content)
		}
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("configuration mode = %v, %v", info, err)
	}
}

func TestChecksumAndReleaseURLValidation(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "binary")
	content := []byte("verified update")
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(content)
	if err := verifyChecksum(path, hex.EncodeToString(digest[:])); err != nil {
		t.Fatal(err)
	}
	if err := verifyChecksum(path, strings.Repeat("0", 64)); err == nil {
		t.Fatal("wrong checksum was accepted")
	}
	for _, test := range []struct {
		url  string
		want bool
	}{
		{url: "https://github.com/webappsgo/usenexus/releases/download/v1.0.0/sha256.txt", want: true},
		{url: "https://release-assets.githubusercontent.com/asset", want: true},
		{url: "http://github.com/file", want: false},
		{url: "https://example.org/file", want: false},
		{url: "https://user:password@github.com/file", want: false},
	} {
		if got := trustedReleaseURL(test.url); got != test.want {
			t.Errorf("trustedReleaseURL(%q) = %v, want %v", test.url, got, test.want)
		}
	}
}

func TestClientRedirectPolicyAlwaysRejectsUntrustedHosts(t *testing.T) {
	customCalled := false
	client := NewClient()
	client.HTTPClient = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		customCalled = true
		return nil
	}}
	redirect := func(rawURL string, prior int) error {
		parsed, err := url.Parse(rawURL)
		if err != nil {
			t.Fatal(err)
		}
		request := &http.Request{URL: parsed}
		via := make([]*http.Request, prior)
		return client.client().CheckRedirect(request, via)
	}
	if err := redirect("https://objects.githubusercontent.com/release", 1); err != nil {
		t.Fatalf("trusted redirect was rejected: %v", err)
	}
	if !customCalled {
		t.Fatal("custom redirect policy was not preserved")
	}
	customCalled = false
	if err := redirect("https://example.org/release", 1); err == nil {
		t.Fatal("custom HTTP client bypassed the trusted-host redirect policy")
	}
	if customCalled {
		t.Fatal("custom redirect policy ran before the trusted-host guard")
	}
	if err := redirect("https://github.com/release", 10); err == nil {
		t.Fatal("redirect chain exceeded the maximum without an error")
	}
}

func TestReleaseSelectionAndVersionComparison(t *testing.T) {
	if !releaseMatchesBranch(Release{TagName: "v1.0.0"}, "devel") || !releaseMatchesBranch(Release{TagName: "v1.0.1-beta", Prerelease: true}, "devel") || !releaseMatchesBranch(Release{TagName: "devel", Prerelease: true}, "devel") {
		t.Fatal("devel channel must include stable, beta, and rolling releases")
	}
	if releaseMatchesBranch(Release{TagName: "nightly", Prerelease: true}, "devel") {
		t.Fatal("unknown prerelease tag matched devel channel")
	}
	if !isNewerTag("v1.2.0", "v1.1.9", "0") || isNewerTag("v1.1.0", "v1.1.0", "0") || isNewerTag("v1.0.9", "v1.1.0", "0") || !isNewerTag("v1.2.0", "v1.2.0-beta", "0") {
		t.Fatal("semantic version ordering is incorrect")
	}
}

func TestStageRejectsMissingInputsAndAssets(t *testing.T) {
	client := NewClient()
	if err := client.Stage(context.Background(), nil, t.TempDir()); err == nil {
		t.Fatal("Stage accepted a nil release")
	}
	if err := client.Stage(context.Background(), &Release{TagName: "v1.2.3"}, ""); err == nil {
		t.Fatal("Stage accepted an empty data directory")
	}
	if err := client.Stage(context.Background(), &Release{TagName: "v1.2.3"}, t.TempDir()); err == nil {
		t.Fatal("Stage accepted a release without required assets")
	}
	if err := client.StageForRestart(context.Background(), nil, t.TempDir()); err == nil {
		t.Fatal("StageForRestart accepted a nil release")
	}
}

func TestApplyStagedReturnsFalseWhenNoUpdateExists(t *testing.T) {
	client := NewClient()
	changed, err := client.ApplyStaged(context.Background(), "1.0.0", "", t.TempDir(), "")
	if err != nil {
		t.Fatalf("ApplyStaged returned error: %v", err)
	}
	if changed {
		t.Fatal("ApplyStaged reported an update when no staged file exists")
	}
}

func TestWriteReadyMarkerRequiresUpdateDirectoryAndCreatesPrivateMarker(t *testing.T) {
	client := NewClient()
	if err := client.WriteReadyMarker(t.TempDir(), "v1.2.3"); err == nil {
		t.Fatal("WriteReadyMarker accepted a missing update directory")
	}
	dataDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := client.WriteReadyMarker(dataDir, "v1.2.3"); err != nil {
		t.Fatalf("WriteReadyMarker failed: %v", err)
	}
	marker := filepath.Join(updateDir, "v1.2.3.ready")
	content, err := os.ReadFile(marker)
	if err != nil || string(content) != "v1.2.3\n" {
		t.Fatalf("ready marker = %q, %v", content, err)
	}
	if info, err := os.Stat(marker); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("ready marker mode = %v, %v; want 0600", info, err)
	}
	if err := client.WriteReadyMarker(dataDir, "v1.2.3"); err == nil {
		t.Fatal("WriteReadyMarker overwrote an existing marker")
	}
}

func TestWriteReadyMarkerRejectsInvalidVersion(t *testing.T) {
	if err := (Client{}).WriteReadyMarker(t.TempDir(), "../v1.2.3"); err == nil {
		t.Fatal("WriteReadyMarker accepted a path as version")
	}
}

func TestApplyStagedRejectsInvalidStagedFileAndVersion(t *testing.T) {
	client := NewClient()
	for _, test := range []struct {
		name string
		file func(string) error
	}{
		{name: "directory", file: func(path string) error { return os.Mkdir(path, 0700) }},
		{name: "missing version", file: func(path string) error { return os.WriteFile(path, []byte("binary"), 0600) }},
		{name: "empty version", file: func(path string) error {
			if err := os.WriteFile(path, []byte("binary"), 0600); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(filepath.Dir(path), "version"), []byte(" \n"), 0600)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			dataDir := t.TempDir()
			stageDir := filepath.Join(dataDir, "update")
			if err := os.MkdirAll(stageDir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := test.file(filepath.Join(stageDir, "usenexus.new")); err != nil {
				t.Fatal(err)
			}
			if _, err := client.ApplyStaged(context.Background(), "1.0.0", "", dataDir, ""); err == nil {
				t.Fatal("ApplyStaged accepted an invalid staged update")
			}
			if info, err := os.Stat(stageDir); err != nil || !info.IsDir() {
				t.Fatalf("update directory = %v, %v; want retained directory", info, err)
			}
			if _, err := os.Lstat(filepath.Join(stageDir, "usenexus.new")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("invalid staged binary was not removed: %v", err)
			}
		})
	}
}

func TestStageAndApplyStagedVerifiesAndReplacesBinary(t *testing.T) {
	binary := []byte("verified release binary")
	digest := sha256.Sum256(binary)
	assetName := "usenexus-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	assets := []Asset{
		{Name: assetName, BrowserDownloadURL: "https://github.com/webappsgo/usenexus/releases/download/v1.2.0/" + assetName},
		{Name: "sha256.txt", BrowserDownloadURL: "https://github.com/webappsgo/usenexus/releases/download/v1.2.0/sha256.txt"},
	}
	release := Release{TagName: "v1.2.0", Assets: assets}
	releaseJSON, err := json.Marshal(release)
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient()
	client.Repository = "webappsgo/usenexus"
	client.APIBase = "https://api.github.com"
	client.HTTPClient = &http.Client{Transport: updaterRoundTripper(func(request *http.Request) (*http.Response, error) {
		var body []byte
		switch {
		case strings.HasSuffix(request.URL.Path, "/releases/tags/v1.2.0"):
			body = releaseJSON
		case strings.HasSuffix(request.URL.Path, "/sha256.txt"):
			body = []byte(hex.EncodeToString(digest[:]) + "  " + assetName + "\n")
		case strings.HasSuffix(request.URL.Path, "/"+assetName):
			body = binary
		default:
			return nil, fmt.Errorf("unexpected updater request: %s", request.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(body))), Header: make(http.Header), Request: request}, nil
	})}

	dataDir := t.TempDir()
	if err := client.Stage(context.Background(), &release, dataDir); err != nil {
		t.Fatalf("Stage failed: %v", err)
	}
	stagePath := filepath.Join(dataDir, "update", "usenexus.new")
	if staged, err := os.ReadFile(stagePath); err != nil || string(staged) != string(binary) {
		t.Fatalf("staged binary = %q, %v", staged, err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(stagePath); err != nil || info.Mode().Perm() != 0755 {
			t.Fatalf("staged binary permissions = %v, %v", info, err)
		}
	}

	restartedDir := t.TempDir()
	err = client.StageForRestart(context.Background(), &release, restartedDir)
	var exitErr *ExitError
	if !errors.As(err, &exitErr) || exitErr.Code != 75 {
		t.Fatalf("StageForRestart error = %v, want exit code 75", err)
	}

	executable := filepath.Join(t.TempDir(), "usenexus")
	if err := os.WriteFile(executable, []byte("old binary"), 0750); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		markerName := strings.ToUpper(strings.ReplaceAll(client.ProjectName, "-", "_")) + "_UPDATE_ATTEMPT"
		t.Setenv(markerName, "")
	}
	changed, err := client.ApplyStaged(context.Background(), "v1.0.0", "0", dataDir, executable)
	if err != nil || !changed {
		t.Fatalf("ApplyStaged = %t, %v", changed, err)
	}
	if runtime.GOOS != "windows" {
		markerName := strings.ToUpper(strings.ReplaceAll(client.ProjectName, "-", "_")) + "_UPDATE_ATTEMPT"
		if marker := os.Getenv(markerName); marker != "v1.2.0" {
			t.Fatalf("update attempt marker = %q, want v1.2.0", marker)
		}
	}
	installed, err := os.ReadFile(executable)
	if err != nil || string(installed) != string(binary) {
		t.Fatalf("installed binary = %q, %v", installed, err)
	}
	stageDir := filepath.Join(dataDir, "update")
	if info, err := os.Stat(stageDir); err != nil || !info.IsDir() {
		t.Fatalf("update directory = %v, %v; want retained directory", info, err)
	}
	for _, name := range []string{"usenexus.new", "usenexus.new.download", "version", "sha256"} {
		if _, err := os.Lstat(filepath.Join(stageDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("staged file %s remains after apply: %v", name, err)
		}
	}
}

func TestInstallRejectsSymlinkExecutableBeforeNetworkAccess(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "usenexus")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	client := NewClient()
	client.HTTPClient = &http.Client{Transport: updaterRoundTripper(func(*http.Request) (*http.Response, error) {
		t.Fatal("network request made for rejected install target")
		return nil, errors.New("unexpected request")
	})}
	assetName := "usenexus-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	release := &Release{TagName: "v1.2.0", Assets: []Asset{
		{Name: assetName, BrowserDownloadURL: "https://github.com/webappsgo/usenexus/releases/download/v1.2.0/" + assetName},
		{Name: "sha256.txt", BrowserDownloadURL: "https://github.com/webappsgo/usenexus/releases/download/v1.2.0/sha256.txt"},
	}}
	if err := client.Install(context.Background(), release, link, "v1.1.0"); err == nil {
		t.Fatal("Install accepted a symlink executable")
	}
	if content, err := os.ReadFile(target); err != nil || string(content) != "existing" {
		t.Fatalf("symlink target changed: %q, %v", content, err)
	}
}

func TestInstallRejectsInvalidAttemptVersionBeforeNetworkAccess(t *testing.T) {
	client := NewClient()
	client.HTTPClient = &http.Client{Transport: updaterRoundTripper(func(*http.Request) (*http.Response, error) {
		t.Fatal("network request made for an invalid update version")
		return nil, errors.New("unexpected request")
	})}
	release := &Release{TagName: "v1.2.0\r\nX-Evil: yes"}
	if err := client.Install(context.Background(), release, filepath.Join(t.TempDir(), "usenexus"), "v1.1.0"); err == nil {
		t.Fatal("Install accepted an invalid attempted version")
	}
}

func TestInstallReplacesOwnedExecutableWithVerifiedRelease(t *testing.T) {
	binary := []byte("verified update payload")
	digest := sha256.Sum256(binary)
	assetName := "usenexus-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	release := &Release{TagName: "v1.2.0", Assets: []Asset{
		{Name: assetName, BrowserDownloadURL: "https://github.com/webappsgo/usenexus/releases/download/v1.2.0/" + assetName},
		{Name: "sha256.txt", BrowserDownloadURL: "https://github.com/webappsgo/usenexus/releases/download/v1.2.0/sha256.txt"},
	}}
	client := NewClient()
	client.HTTPClient = &http.Client{Transport: updaterRoundTripper(func(request *http.Request) (*http.Response, error) {
		body := binary
		if strings.HasSuffix(request.URL.Path, "/sha256.txt") {
			body = []byte(hex.EncodeToString(digest[:]) + "  " + assetName + "\n")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(body))), Header: make(http.Header), Request: request}, nil
	})}
	executable := filepath.Join(t.TempDir(), "usenexus")
	if err := os.WriteFile(executable, []byte("old binary"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := client.Install(context.Background(), release, executable, "v1.1.0"); err != nil {
		t.Fatal(err)
	}
	installed, err := os.ReadFile(executable)
	if err != nil || string(installed) != string(binary) {
		t.Fatalf("installed binary = %q, %v", installed, err)
	}
	info, err := os.Stat(executable)
	if err != nil || info.Mode().Perm() != 0750 {
		t.Fatalf("installed permissions = %v, %v", info, err)
	}
	previous, err := os.ReadFile(executable + ".previous")
	if err != nil || string(previous) != "old binary" {
		t.Fatalf("previous executable = %q, %v; want old binary", previous, err)
	}
	var pending pendingUpdateRecord
	encodedPending, err := os.ReadFile(executable + ".update-pending.json")
	if err == nil {
		err = json.Unmarshal(encodedPending, &pending)
	}
	if err != nil || pending.PreviousVersion != "v1.1.0" || pending.AttemptedVersion != "v1.2.0" {
		t.Fatalf("pending update = %+v, %v; want previous v1.1.0 and attempted v1.2.0", pending, err)
	}
}

func TestUnixUserAttemptMarkerGuardsAndFinalizesPendingUpdate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix attempt markers are platform-specific")
	}
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	updateDir := filepath.Join(dataDir, "update")
	if err := os.MkdirAll(updateDir, 0700); err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(root, "usenexus")
	if err := os.WriteFile(executable, []byte("candidate"), 0750); err != nil {
		t.Fatal(err)
	}
	absoluteExecutable, err := filepath.Abs(executable)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePendingUpdateRecord(executable+".update-pending.json", pendingUpdateRecord{
		PreviousVersion: "v1.0.0", AttemptedVersion: "v1.1.0", InstallPath: absoluteExecutable,
	}); err != nil {
		t.Fatal(err)
	}
	client := NewClient()
	if err := client.WriteUnixUserAttempt(dataDir, "v1.1.0"); err != nil {
		t.Fatal(err)
	}
	consumed, err := client.ConsumeUnixUserAttempt(dataDir, executable, "v1.1.0")
	if err != nil || !consumed {
		t.Fatalf("consume attempt marker = %t, %v; want true", consumed, err)
	}
	markerName := UpdateAttemptEnvironmentName(client.ProjectName)
	t.Setenv(markerName, "v1.1.0")
	recovery, err := client.RecoverPending(dataDir, executable, "v1.1.0")
	if err != nil || recovery.Action != "" {
		t.Fatalf("candidate startup recovery = %+v, %v; want pending candidate retained", recovery, err)
	}
	if err := client.WriteReadyMarker(dataDir, "v1.1.0"); err != nil {
		t.Fatal(err)
	}
	if err := os.Unsetenv(markerName); err != nil {
		t.Fatal(err)
	}
	recovery, err = client.RecoverPending(dataDir, executable, "v1.1.0")
	if err != nil || recovery.Action != "finalized" {
		t.Fatalf("ready candidate recovery = %+v, %v; want finalized", recovery, err)
	}
	if _, err := os.Lstat(executable + ".update-pending.json"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pending record after finalization = %v; want not-exist", err)
	}
}

type updaterRoundTripper func(*http.Request) (*http.Response, error)

func (roundTrip updaterRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

func TestConsumeWindowsAttemptMarkerOnceForMatchingPendingVersion(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	executable := filepath.Join(root, "usenexus.exe")
	pending := pendingUpdateRecord{
		PreviousVersion: "v1.1.0", AttemptedVersion: "v1.2.0",
		InstallPath: executable, Attempt: "v1.2.0",
	}
	writePendingAttemptFixture(t, dataDir, executable, pending, "v1.2.0\n")
	client := NewClient()
	consumed, err := client.ConsumeWindowsAttempt(dataDir, executable, "v1.2.0")
	if err != nil || !consumed {
		t.Fatalf("matching Windows update attempt = %t, %v", consumed, err)
	}
	marker, err := attemptMarkerPath(dataDir, "v1.2.0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("attempt marker remains after consumption: %v", err)
	}
	if content, err := os.ReadFile(marker + ".consumed"); err != nil || string(content) != "v1.2.0\n" {
		t.Fatalf("consumed marker = %q, %v", content, err)
	}
	consumed, err = client.ConsumeWindowsAttempt(dataDir, executable, "v1.2.0")
	if err != nil || consumed {
		t.Fatalf("replayed Windows update attempt = %t, %v; want false, nil", consumed, err)
	}
}

func TestConsumeWindowsAttemptRequiresMatchingPendingVersion(t *testing.T) {
	for _, test := range []struct {
		name    string
		pending pendingUpdateRecord
		running string
	}{
		{
			name:    "attempt belongs to a different candidate",
			pending: pendingUpdateRecord{PreviousVersion: "v1.1.0", AttemptedVersion: "v1.2.1", InstallPath: "usenexus.exe", Attempt: "v1.2.1"},
			running: "v1.2.0",
		},
		{
			name:    "attempt differs from attempted version",
			pending: pendingUpdateRecord{PreviousVersion: "v1.1.0", AttemptedVersion: "v1.2.1", InstallPath: "usenexus.exe", Attempt: "v1.2.0"},
			running: "v1.2.0",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			dataDir := filepath.Join(root, "data")
			executable := filepath.Join(root, "usenexus.exe")
			writePendingAttemptFixture(t, dataDir, executable, test.pending, "v1.2.0\n")
			consumed, err := (Client{}).ConsumeWindowsAttempt(dataDir, executable, test.running)
			if err != nil || consumed {
				t.Fatalf("mismatching pending attempt = %t, %v; want false, nil", consumed, err)
			}
			marker, err := attemptMarkerPath(dataDir, "v1.2.0")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(marker); err != nil {
				t.Fatalf("unmatched attempt marker was consumed: %v", err)
			}
		})
	}
}

func TestConsumeWindowsAttemptRejectsMarkerContentMismatch(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	executable := filepath.Join(root, "usenexus.exe")
	pending := pendingUpdateRecord{PreviousVersion: "v1.1.0", AttemptedVersion: "v1.2.0", InstallPath: executable, Attempt: "v1.2.0"}
	writePendingAttemptFixture(t, dataDir, executable, pending, "v1.2.1\n")
	consumed, err := (Client{}).ConsumeWindowsAttempt(dataDir, executable, "v1.2.0")
	if err == nil || consumed {
		t.Fatalf("mismatched marker content = %t, %v; want error", consumed, err)
	}
}

func writePendingAttemptFixture(t *testing.T, dataDir, executable string, pending pendingUpdateRecord, markerContent string) {
	t.Helper()
	pendingPath := executable + ".update-pending.json"
	if err := os.MkdirAll(filepath.Join(dataDir, "update"), 0700); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(pending)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pendingPath, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	marker, err := attemptMarkerPath(dataDir, "v1.2.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte(markerContent), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestReplaceBinaryWithPendingWritesBackupAndAtomicRecord(t *testing.T) {
	directory := t.TempDir()
	current := filepath.Join(directory, "usenexus")
	candidate := filepath.Join(directory, "usenexus.new")
	if err := os.WriteFile(current, []byte("previous binary"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(candidate, []byte("candidate binary"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := replaceBinaryWithPending(current, candidate, "v1.1.0", "v1.2.0"); err != nil {
		t.Fatal(err)
	}
	if content, err := os.ReadFile(current); err != nil || string(content) != "candidate binary" {
		t.Fatalf("installed candidate = %q, %v", content, err)
	}
	if content, err := os.ReadFile(current + ".previous"); err != nil || string(content) != "previous binary" {
		t.Fatalf("preserved binary = %q, %v", content, err)
	}
	info, err := os.Stat(current + ".update-pending.json")
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("pending record permissions = %v, %v", info, err)
	}
	var pending pendingUpdateRecord
	contents, err := os.ReadFile(current + ".update-pending.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(contents, &pending); err != nil {
		t.Fatal(err)
	}
	if pending.PreviousVersion != "v1.1.0" || pending.AttemptedVersion != "v1.2.0" || pending.InstallPath != current {
		t.Fatalf("pending record = %+v", pending)
	}
	if runtime.GOOS == "windows" && pending.Attempt != "v1.2.0" {
		t.Fatalf("Windows attempt marker version = %q", pending.Attempt)
	}
}

func TestReplaceBinaryWithPendingRollsBackReplacementFailure(t *testing.T) {
	directory := t.TempDir()
	current := filepath.Join(directory, "usenexus")
	if err := os.WriteFile(current, []byte("previous binary"), 0750); err != nil {
		t.Fatal(err)
	}
	err := replaceBinaryWithPending(current, filepath.Join(directory, "missing-candidate"), "v1.1.0", "v1.2.0")
	if err == nil || !strings.Contains(err.Error(), "open verified update") {
		t.Fatalf("replacement failure = %v; want source-open error", err)
	}
	if content, readErr := os.ReadFile(current); readErr != nil || string(content) != "previous binary" {
		t.Fatalf("binary after rollback = %q, %v", content, readErr)
	}
	for _, path := range []string{current + ".previous", current + ".update-pending.json"} {
		if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("failed update left %s behind: %v", filepath.Base(path), statErr)
		}
	}
}

func TestReplaceBinaryWithPendingPreservesExistingRecoveryState(t *testing.T) {
	for _, suffix := range []string{".previous", ".update-pending.json"} {
		t.Run(suffix, func(t *testing.T) {
			directory := t.TempDir()
			current := filepath.Join(directory, "usenexus")
			candidate := filepath.Join(directory, "usenexus.new")
			if err := os.WriteFile(current, []byte("running binary"), 0750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(candidate, []byte("candidate binary"), 0750); err != nil {
				t.Fatal(err)
			}
			protectedPath := current + suffix
			if err := os.WriteFile(protectedPath, []byte("protected recovery state"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := replaceBinaryWithPending(current, candidate, "v1.1.0", "v1.2.0"); err == nil {
				t.Fatal("replacement overwrote existing recovery state")
			}
			for path, want := range map[string]string{
				current:       "running binary",
				candidate:     "candidate binary",
				protectedPath: "protected recovery state",
			} {
				if content, err := os.ReadFile(path); err != nil || string(content) != want {
					t.Errorf("%s = %q, %v; want %q", filepath.Base(path), content, err, want)
				}
			}
		})
	}
}
