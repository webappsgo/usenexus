package main

import (
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCommandEndpoint(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"api"}, "/api/v1"},
		{[]string{"status"}, "/api/v1/server/healthz"},
		{[]string{"groups"}, "/api/v1/groups"},
		{[]string{"groups", "articles", "comp.test"}, "/api/v1/groups/comp.test/articles"},
	}
	for _, test := range cases {
		got, err := commandEndpoint(test.args)
		if err != nil || got != test.want {
			t.Errorf("commandEndpoint(%v) = %q, %v; want %q", test.args, got, err, test.want)
		}
	}
	if _, err := commandEndpoint([]string{"unknown"}); err == nil {
		t.Fatal("unknown command was accepted")
	}
}

func TestFormatCLIErrorUsesRequiredPrefixAndUsageHint(t *testing.T) {
	usageError := formatCLIError("en", "usenexus-cli", &cliError{code: 2, err: errors.New("unknown command")})
	if usageError != "Error: unknown command\nUsage: usenexus-cli [flags] <command>" {
		t.Fatalf("formatted usage error = %q", usageError)
	}
	runtimeError := formatCLIError("en", "usenexus-cli", errors.New("server unavailable"))
	if runtimeError != "Error: server unavailable" {
		t.Fatalf("formatted runtime error = %q", runtimeError)
	}
}

func TestPrintUsageShowsColorChoices(t *testing.T) {
	flags := flag.NewFlagSet("usenexus-cli", flag.ContinueOnError)
	flags.String("color", "", "")
	originalStdout := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	t.Cleanup(func() {
		os.Stdout = originalStdout
		_ = reader.Close()
		_ = writer.Close()
	})
	printUsage("usenexus-cli", flags, "en")
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = originalStdout
	contents, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "--color {auto|on|off}") {
		t.Fatalf("CLI help omitted --color values: %q", contents)
	}
}

func TestClientCommandAndDisplayHelpers(t *testing.T) {
	if resolveLanguage("fr", "de", "ar", "es") != "fr" || resolveLanguage("", "it", "ar") != "it" || resolveLanguage("", "", "ar") != "ar" || resolveLanguage("unsupported", "de") != "en" || resolveLanguage("", "auto", "es_ES.UTF-8") != "es" {
		t.Fatal("language source priority or unsupported-language fallback is incorrect")
	}
	create, err := resolveCommand([]string{"tokens", "create", "deploy", "read-write"})
	if err != nil || create.method != http.MethodPost || create.path != "/users/tokens" || !create.authRequired || !strings.Contains(create.body, `"scope":"read-write"`) {
		t.Fatalf("token creation command = %+v, %v", create, err)
	}
	revoke, err := resolveCommand([]string{"tokens", "revoke", "token/42"})
	if err != nil || revoke.method != http.MethodDelete || revoke.path != "/users/tokens/token%2F42" {
		t.Fatalf("token revoke command = %+v, %v", revoke, err)
	}
	webhookLogs, err := resolveCommand([]string{"webhooks", "logs", "hook/42", "limit=33"})
	if err != nil || webhookLogs.method != http.MethodGet || webhookLogs.path != "/webhooks/hook%2F42" || webhookLogs.query.Get("limit") != "33" || !webhookLogs.authRequired || !webhookLogs.serverAdmin {
		t.Fatalf("webhook logs command = %+v, %v", webhookLogs, err)
	}
	if _, err := resolveCommand([]string{"webhooks", "logs", "hook", "limit=101"}); err == nil {
		t.Fatal("out-of-range webhook history limit was accepted")
	}
	groupCreate, err := resolveCommand([]string{"groups", "create", "comp.cli", "CLI group"})
	if err != nil || groupCreate.method != http.MethodPost || !groupCreate.authRequired || !strings.Contains(groupCreate.body, `"name":"comp.cli"`) || !strings.Contains(groupCreate.body, `"description":"CLI group"`) {
		t.Fatalf("group create command = %+v, %v", groupCreate, err)
	}
	groupUpdate, err := resolveCommand([]string{"groups", "update", "comp.cli", "visibility=private", "peering_enabled=false", "default_delivery_mode=announcement"})
	if err != nil || groupUpdate.method != http.MethodPatch || !groupUpdate.authRequired || !strings.Contains(groupUpdate.body, `"peering_enabled":false`) || !strings.Contains(groupUpdate.body, `"default_delivery_mode":"announcement"`) {
		t.Fatalf("group update command = %+v, %v", groupUpdate, err)
	}
	groupDelete, err := resolveCommand([]string{"groups", "delete", "comp.cli"})
	if err != nil || groupDelete.method != http.MethodDelete || !groupDelete.authRequired || groupDelete.path != "/groups/comp.cli" {
		t.Fatalf("group delete command = %+v, %v", groupDelete, err)
	}
	if targetType("@reader") != "user" || targetType("+news") != "org" || targetType("news") != "auto" {
		t.Fatal("user target classification is incorrect")
	}
	if cellText(nil) != "" || cellText("value") != "value" || cellText(map[string]int{"count": 1}) != `{"count":1}` {
		t.Fatal("tabular cell conversion is incorrect")
	}
	rows, headers := tabularRows([]any{map[string]any{"name": "first", "count": 2}, map[string]any{"name": "second"}})
	if strings.Join(headers, ",") != "count,name" || len(rows) != 2 || rows[1][0] != "" {
		t.Fatalf("tabular rows=%v headers=%v", rows, headers)
	}
	for _, value := range []string{"true", "yes", "on", "1", "enable", "enabled"} {
		if !envTruthy(value) {
			t.Errorf("envTruthy(%q) = false", value)
		}
	}
	if envTruthy("sometimes") || !validLanguage("es-MX") || validLanguage("pt-BR") || validLanguage(" bad") || validLanguage("x") {
		t.Fatal("environment or language validation failed")
	}
	t.Setenv("NO_COLOR", "1")
	if color, err := parseColor("yes"); err != nil || color {
		t.Fatalf("NO_COLOR override = %t, %v", color, err)
	}
	for _, value := range []string{"on", "off", "yes", "no", "1", "0", "true", "false"} {
		if _, err := parseColor(value); err != nil {
			t.Errorf("parseColor(%q): %v", value, err)
		}
	}
	if _, err := parseColor("maybe"); err == nil {
		t.Fatal("invalid color mode was accepted")
	}
	if exitCode(&cliError{code: 78, err: fmt.Errorf("configuration")}) != 78 || exitCode(fmt.Errorf("ordinary")) != 1 {
		t.Fatal("CLI error exit-code mapping is incorrect")
	}
}

func TestPeerManagementCommands(t *testing.T) {
	list, err := resolveCommand([]string{"peers"})
	if err != nil || list.path != "/peers" || !list.authRequired || !list.serverAdmin {
		t.Fatalf("peer list command = %+v, %v", list, err)
	}
	show, err := resolveCommand([]string{"peers", "show", "peer/42"})
	if err != nil || show.path != "/peers/peer%2F42" || !show.serverAdmin {
		t.Fatalf("peer show command = %+v, %v", show, err)
	}
	test, err := resolveCommand([]string{"peers", "test", "peer-42"})
	if err != nil || test.method != http.MethodPost || test.path != "/peers/peer-42/test" || !test.serverAdmin {
		t.Fatalf("peer test command = %+v, %v", test, err)
	}
	remove, err := resolveCommand([]string{"peers", "remove", "peer-42"})
	if err != nil || remove.method != http.MethodDelete || !remove.serverAdmin {
		t.Fatalf("peer remove command = %+v, %v", remove, err)
	}

	passwordFile := filepath.Join(t.TempDir(), "peer-password")
	if err := os.WriteFile(passwordFile, []byte("private-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	create, err := resolveCommand([]string{"peers", "create", "hostname=nntp.example.test", "auth_user=feed", "password_file=" + passwordFile, "port=563"})
	if err != nil || create.method != http.MethodPost || !create.serverAdmin || !strings.Contains(create.body, `"hostname":"nntp.example.test"`) || !strings.Contains(create.body, `"password":"private-secret"`) {
		t.Fatalf("peer create command = %+v, %v", create, err)
	}
	if err := os.WriteFile(passwordFile, []byte("private-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveCommand([]string{"peers", "create", "hostname=nntp.example.test", "auth_user=feed", "password_file=" + passwordFile, "port=563"}); err == nil {
		t.Fatal("peer password file with a trailing newline was accepted")
	}
	update, err := resolveCommand([]string{"peers", "update", "peer-42", "enabled=false", "tls=true", "wildmat=comp.*"})
	if err != nil || update.method != http.MethodPatch || !strings.Contains(update.body, `"enabled":false`) || !update.serverAdmin {
		t.Fatalf("peer update command = %+v, %v", update, err)
	}
	if _, err := resolveCommand([]string{"peers", "create", "hostname=nntp.example.test", "port=70000"}); err == nil {
		t.Fatal("out-of-range peer port was accepted")
	}
}

func TestImportCommands(t *testing.T) {
	cases := []struct {
		args     []string
		path     string
		contains []string
	}{
		{[]string{"import", "inn", "spool_dir=inn", "active_file=active", "newsgroups_file=newsgroups", "peer_config_file=innfeed.conf", "group_filter=comp.*", "--dry-run", "--skip-errors"}, "/imports/inn", []string{`"spool_dir":"inn"`, `"active_file":"active"`, `"peer_config_file":"innfeed.conf"`, `"dry_run":true`, `"skip_errors":true`}},
		{[]string{"import", "mailman2", "lists_dir=lists", "list=comp.test", "skip_archives=true"}, "/imports/mailman2", []string{`"lists_dir":"lists"`, `"list":"comp.test"`, `"skip_archives":true`}},
		{[]string{"import", "mailman3", "database_dsn=sqlite:///imports/mailman.db", "mbox_file=archive.mbox"}, "/imports/mailman3", []string{`"database_dsn":"sqlite:///imports/mailman.db"`, `"mbox_file":"archive.mbox"`}},
		{[]string{"import", "mbox", "mbox_file=archive.mbox", "group=comp.test", "create_group=true"}, "/imports/mbox", []string{`"mbox_file":"archive.mbox"`, `"group":"comp.test"`, `"create_group":true`}},
	}
	for _, test := range cases {
		command, err := resolveCommand(test.args)
		if err != nil || command.path != test.path || command.method != http.MethodPost || command.contentType != "application/json" || !command.authRequired || !command.serverAdmin || !command.progress {
			t.Fatalf("resolveCommand(%v) = %+v, %v", test.args, command, err)
		}
		for _, expected := range test.contains {
			if !strings.Contains(command.body, expected) {
				t.Errorf("resolveCommand(%v) body %q does not contain %q", test.args, command.body, expected)
			}
		}
	}
	for _, args := range [][]string{
		{"import", "unknown"},
		{"import", "inn", "spool_dir=inn"},
		{"import", "mbox", "mbox_file=archive.mbox", "group=comp.test", "unexpected=value"},
		{"import", "mbox", "mbox_file=archive.mbox", "group=comp.test", "create_group=maybe"},
		{"import", "mbox", "mbox_file=archive.mbox", "group=comp.test", "--dry-run", "--dry-run"},
	} {
		if _, err := resolveCommand(args); err == nil {
			t.Errorf("resolveCommand(%v) accepted invalid import arguments", args)
		}
	}
}

func TestWriteImportProgressPrintsSourceWarnings(t *testing.T) {
	var output strings.Builder
	if err := writeImportProgress(&output, []byte(`{"data":{"dry_run":true,"planned":{"groups":2,"members":3,"articles":4},"warnings":["Mailman 3 list \"announce\" archive_policy=\"private\" has no target mapping"]}}`)); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	if !strings.Contains(text, "Import plan: 2 groups, 3 members, 4 articles; no records changed.") || !strings.Contains(text, "Warning: Mailman 3 list \"announce\" archive_policy=\"private\" has no target mapping") {
		t.Fatalf("import progress = %q", text)
	}
}

func TestWriteImportProgressReturnsWriterError(t *testing.T) {
	want := errors.New("output unavailable")
	if err := writeImportProgress(errorWriter{err: want}, []byte(`{"data":{"dry_run":true}}`)); !errors.Is(err, want) {
		t.Fatalf("writeImportProgress() error = %v, want %v", err, want)
	}
}

type errorWriter struct {
	err error
}

func (w errorWriter) Write([]byte) (int, error) {
	return 0, w.err
}

func TestClientDiagnosticsUseSelectedLocale(t *testing.T) {
	for _, test := range []struct {
		language string
		message  string
		want     string
	}{
		{"es", "refusing insecure config file /tmp/cli.yml; set permissions to 0600", "/tmp/cli.yml"},
		{"fr", "cannot detect shell; provide SHELL explicitly", "détecter le shell"},
		{"de", "duration must be a scalar", "Skalarwert"},
		{"ar", "unsupported shell \"fishy\"", "fishy"},
		{"es", "parse config file /tmp/cli.yml: duration must be a scalar", "/tmp/cli.yml"},
		{"fr", "usage: --shell [completions|init] [SHELL]", "utilisation"},
	} {
		got := localizeCLIError(test.language, fmt.Errorf("%s", test.message)).Error()
		if !strings.Contains(got, test.want) || got == test.message {
			t.Errorf("localizeCLIError(%q, %q) = %q", test.language, test.message, got)
		}
	}
}

func TestClientShellCompletionsAndInit(t *testing.T) {
	originalStdout := os.Stdout
	capture := func(run func() error) (string, error) {
		reader, writer, err := os.Pipe()
		if err != nil {
			return "", err
		}
		os.Stdout = writer
		err = run()
		_ = writer.Close()
		os.Stdout = originalStdout
		contents, readErr := io.ReadAll(reader)
		_ = reader.Close()
		if err != nil {
			return string(contents), err
		}
		return string(contents), readErr
	}
	for _, test := range []struct {
		shell           string
		want            string
		colorCompletion string
	}{
		{shell: "bash", want: "complete -F", colorCompletion: "compgen -W 'auto on off'"},
		{shell: "zsh", want: "#compdef", colorCompletion: "mode:(auto on off)"},
		{shell: "fish", want: "complete -c", colorCompletion: "-l color -r -a 'auto on off'"},
		{shell: "powershell", want: "Register-ArgumentCompleter", colorCompletion: "'auto','on','off'"},
	} {
		contents, err := capture(func() error { return shellCommand([]string{"completions", test.shell}, "renamed-cli") })
		if err != nil || !strings.Contains(contents, test.want) || !strings.Contains(contents, "articles") || !strings.Contains(contents, "peers") || !strings.Contains(contents, test.colorCompletion) {
			t.Errorf("%s completion = %q, %v", test.shell, contents, err)
		}
	}
	contents, err := capture(func() error { return shellCommand([]string{"init", "fish"}, "renamed-cli") })
	if err != nil || !strings.Contains(contents, "psub") || !strings.Contains(contents, "renamed-cli") {
		t.Fatalf("fish init = %q, %v", contents, err)
	}
	if err := shellCommand([]string{"completions", "dash"}, "usenexus-cli"); err == nil {
		t.Fatal("dash completion was accepted without a programmable completion interface")
	}
	for _, shell := range []string{"sh", "dash", "ksh"} {
		contents, err := capture(func() error { return shellCommand([]string{"init", shell}, "usenexus-cli") })
		if err != nil || !strings.HasPrefix(contents, "#") || strings.Contains(contents, "usenexus-cli --shell") {
			t.Errorf("%s init = %q, %v; want a safe comment-only no-op", shell, contents, err)
		}
		if err := shellCommand([]string{"completions", shell}, "usenexus-cli"); err == nil {
			t.Errorf("%s completions was accepted", shell)
		}
	}
	if err := shellCommand([]string{"completions", "bash", "extra"}, "usenexus-cli"); err == nil {
		t.Fatal("extra shell argument was accepted")
	}
	if err := shellCommand([]string{"missing", "bash"}, "usenexus-cli"); err == nil {
		t.Fatal("unknown shell operation was accepted")
	}
}

func TestDoRequestRetriesServerFailuresAndBoundsRetrySetting(t *testing.T) {
	requests := 0
	requireToken := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		wantLanguage := "en"
		if requireToken {
			wantLanguage = "es"
		}
		if r.Header.Get("Accept-Language") != wantLanguage {
			t.Errorf("Accept-Language = %q, want %q", r.Header.Get("Accept-Language"), wantLanguage)
		}
		if (requireToken && r.Header.Get("Authorization") != "Bearer scoped-token") || (!requireToken && r.Header.Get("Authorization") != "") || r.Header.Get("Accept") != "application/json" {
			t.Errorf("request headers = %v", r.Header)
		}
		if requests == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = fmt.Fprint(w, `{"status":"healthy"}`)
	}))
	defer server.Close()
	body, status, err := doRequest(&http.Client{}, server.URL, apiCommand{method: http.MethodGet, path: "/server/healthz", query: make(url.Values), lang: "es"}, "scoped-token", 1)
	if err != nil || status != http.StatusOK || !strings.Contains(string(body), "healthy") || requests != 2 {
		t.Fatalf("retry response status=%d body=%q requests=%d error=%v", status, body, requests, err)
	}
	requests = 0
	requireToken = false
	body, status, err = doRequest(&http.Client{}, server.URL, apiCommand{method: http.MethodGet, path: "/server/healthz"}, "", 99)
	if err != nil || status != http.StatusServiceUnavailable || len(body) != 0 || requests != 1 {
		t.Fatalf("bounded retry response status=%d body=%q requests=%d error=%v", status, body, requests, err)
	}
}

func TestReadProtectedToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("token-value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	value, err := readProtectedToken(path)
	if err != nil || value != "token-value" {
		t.Fatalf("readProtectedToken() = %q, %v", value, err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readProtectedToken(path); err == nil {
		t.Fatal("insecure token file was accepted")
	}
}

func TestCLIConfigDefaultsAndPersistsTUITheme(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	cfg, err := loadCLIConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TUI.Theme != "dark" || !cfg.TUI.Enabled || !cfg.TUI.Mouse || !cfg.TUI.Unicode {
		t.Fatalf("default TUI settings = %+v", cfg.TUI)
	}
	cfg.TUI.Theme = "light"
	if err := saveCLIConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadCLIConfig(path)
	if err != nil || loaded.TUI.Theme != "light" {
		t.Fatalf("reloaded TUI theme = %q, err = %v", loaded.TUI.Theme, err)
	}
}

func TestSaveTUIDraftUsesPrivateFilesAndPreservesRequest(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "cli.yml")
	if err := saveTUIDraft(configPath, "/groups/comp.test", http.MethodPatch, `{"description":"private draft"}`); err != nil {
		t.Fatalf("save TUI draft: %v", err)
	}
	directory := filepath.Join(filepath.Dir(configPath), "draft")
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0700 {
		t.Fatalf("draft directory mode = %v", info.Mode().Perm())
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 1 {
		t.Fatalf("draft entries = %v, err=%v", entries, err)
	}
	path := filepath.Join(directory, entries[0].Name())
	fileInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fileInfo.Mode().Perm() != 0600 {
		t.Fatalf("draft file mode = %v", fileInfo.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"/groups/comp.test", http.MethodPatch, "private draft"} {
		if !strings.Contains(string(data), value) {
			t.Errorf("draft missing %q: %s", value, data)
		}
	}
}

func TestCLIEnvironmentUsesOnlyDocumentedOverrides(t *testing.T) {
	for _, name := range []string{"USENEXUS_SERVER_PRIMARY", "USENEXUS_SERVER_TIMEOUT", "USENEXUS_OUTPUT_FORMAT", "USENEXUS_OUTPUT_COLOR", "USENEXUS_OUTPUT_EMOJI", "USENEXUS_DEBUG"} {
		t.Setenv(name, "")
	}
	t.Setenv("USENEXUS_SERVER_PRIMARY", "https://env.example.test")
	t.Setenv("USENEXUS_SERVER_TIMEOUT", "45s")
	t.Setenv("USENEXUS_OUTPUT_FORMAT", "json")
	t.Setenv("USENEXUS_OUTPUT_COLOR", "no")
	t.Setenv("USENEXUS_OUTPUT_EMOJI", "off")
	t.Setenv("USENEXUS_DEBUG", "true")
	cfg := clientConfig{}
	cfg.Server.Primary = "https://config.example.test"
	cfg.Server.Timeout = durationValue(30 * time.Second)
	cfg.Output.Format = "table"
	cfg.Output.Color = "auto"
	server, output, color := "", "", ""
	if err := applyCLIEnvironment(&cfg, &server, &output, &color); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Primary != "https://env.example.test" || time.Duration(cfg.Server.Timeout) != 45*time.Second || output != "json" || color != "no" || cfg.Output.Emoji == nil || *cfg.Output.Emoji || !cfg.Debug {
		t.Fatalf("environment overrides = server %q, timeout %s, output %q, color %q, emoji %v, debug %t", cfg.Server.Primary, time.Duration(cfg.Server.Timeout), output, color, cfg.Output.Emoji, cfg.Debug)
	}
	server = "https://flag.example.test"
	cfg.Server.Primary = server
	if err := applyCLIEnvironment(&cfg, &server, &output, &color); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Primary != server {
		t.Fatalf("server flag precedence = %q, want %q", cfg.Server.Primary, server)
	}
	t.Setenv("USENEXUS_SERVER_TIMEOUT", "invalid")
	if err := applyCLIEnvironment(&cfg, &server, &output, &color); err == nil {
		t.Fatal("invalid server timeout environment value was accepted")
	}
}

func TestRunSendsRequestsAndFormatsResponses(t *testing.T) {
	t.Setenv("USENEXUS_TOKEN", "")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"usenexus"}}`)
			return
		}
		if r.Header.Get("Accept-Language") != "es" {
			t.Errorf("Accept-Language = %q, headers=%v", r.Header.Get("Accept-Language"), r.Header)
		}
		if r.Header.Get("User-Agent") != projectName+"-cli/"+Version {
			t.Errorf("User-Agent = %q", r.Header.Get("User-Agent"))
		}
		if r.Header.Get("Authorization") != "Bearer secret-token" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		switch r.URL.Path {
		case "/api/v1/server/healthz":
			_, _ = fmt.Fprint(w, `{"status":"healthy"}`)
		case "/api/v1/groups":
			_, _ = fmt.Fprint(w, `{"data":[{"name":"comp.test"}]}`)
		case "/api/v1":
			_, _ = fmt.Fprint(w, `{"name":"usenexus API"}`)
		case "/api/v1/groups/comp.test/articles":
			_, _ = fmt.Fprint(w, "plain response")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	for _, args := range [][]string{
		{"--lang", "es", "--server", server.URL, "--token", "secret-token", "--json", "status"},
		{"--lang", "es", "--server", server.URL, "--token", "secret-token", "--json", "groups"},
		{"--lang", "es", "--server", server.URL, "--token", "secret-token", "--json", "api"},
		{"--lang", "es", "--server", server.URL, "--token", "secret-token", "groups", "articles", "comp.test"},
	} {
		if err := run(args); err != nil {
			t.Fatalf("run(%v): %v", args, err)
		}
	}
}

func TestRunOneShotOutputRemainsPlainAcrossColorOverrides(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"usenexus"}}`)
			return
		}
		if r.URL.Path != "/api/v1/groups" {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprint(w, `{"data":[{"name":"comp.test"}]}`)
	}))
	defer server.Close()

	for _, test := range []struct {
		name        string
		term        string
		noColor     string
		colorFlag   string
		colorEnv    string
		configColor string
	}{
		{name: "dumb terminal with configured color", term: "dumb", colorEnv: "true", configColor: "true"},
		{name: "NO_COLOR defeats forced color", term: "xterm-256color", noColor: "1", colorFlag: "on", colorEnv: "true", configColor: "true"},
		{name: "pipe defeats explicit color", term: "xterm-256color", colorFlag: "on", configColor: "true"},
		{name: "pipe remains plain when color is disabled", term: "xterm-256color", colorFlag: "off", configColor: "true"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			t.Setenv("USENEXUS_TOKEN", "")
			t.Setenv("USENEXUS_SERVER_PRIMARY", "")
			t.Setenv("USENEXUS_OUTPUT_FORMAT", "")
			t.Setenv("USENEXUS_OUTPUT_COLOR", test.colorEnv)
			t.Setenv("USENEXUS_OUTPUT_EMOJI", "true")
			t.Setenv("NO_COLOR", test.noColor)
			t.Setenv("TERM", test.term)
			t.Setenv("DOMAIN", "")
			t.Setenv("PORT", "")

			configPath := filepath.Join(t.TempDir(), "cli.yml")
			cfg, err := loadCLIConfig(configPath)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Output.Format = "json"
			cfg.Output.Color = test.configColor
			if err := saveCLIConfig(configPath, cfg); err != nil {
				t.Fatal(err)
			}
			args := []string{"--config", configPath, "--server", server.URL, "--output", "json"}
			if test.colorFlag != "" {
				args = append(args, "--color", test.colorFlag)
			}
			args = append(args, "groups")

			var runErr error
			output := captureClientStdout(t, func() { runErr = run(args) })
			if runErr != nil {
				t.Fatalf("run(%v): %v", args, runErr)
			}
			if !strings.Contains(output, `"name": "comp.test"`) {
				t.Fatalf("CLI response missing from output: %q", output)
			}
			if strings.Contains(output, "\x1b[") || strings.Contains(output, "usenexus:") {
				t.Fatalf("one-shot output contains terminal decoration or a startup banner: %q", output)
			}
		})
	}
}

func TestRunRejectsInvalidEndpointsAndHTTPFailures(t *testing.T) {
	for _, args := range [][]string{
		{"--server", "ftp://example.test", "--token", "x", "status"},
		{"--server", "http://127.0.0.1:1", "--token", "x", "status"},
		{"--server", "http://127.0.0.1:1", "--token", "x", "unknown"},
	} {
		if err := run(args); err == nil {
			t.Errorf("run(%v) unexpectedly succeeded", args)
		}
	}
	for status, want := range map[int]string{
		http.StatusUnauthorized:        "authentication failed",
		http.StatusInternalServerError: "server returned HTTP 500",
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/autodiscover" {
				_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"usenexus"}}`)
				return
			}
			w.WriteHeader(status)
			_, _ = fmt.Fprint(w, `{"error":"denied"}`)
		}))
		args := []string{"--server", server.URL, "--token", "x", "status"}
		err := run(args)
		server.Close()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("run status %d error = %v", status, err)
		}
	}
}

func TestResolveTokenSourcesAndUnsafePaths(t *testing.T) {
	t.Setenv("USENEXUS_TOKEN", "")
	t.Setenv("TOKEN", "fallback-token")
	if got, err := resolveToken("flag-token", "missing"); err != nil || got != "flag-token" {
		t.Fatalf("flag token = %q, %v", got, err)
	}
	t.Setenv("USENEXUS_TOKEN", "environment-token")
	if got, err := resolveToken("", ""); err != nil || got != "environment-token" {
		t.Fatalf("project environment token = %q, %v", got, err)
	}
	t.Setenv("USENEXUS_TOKEN", "")
	if got, err := resolveToken("", ""); err != nil || got != "fallback-token" {
		t.Fatalf("fallback environment token = %q, %v", got, err)
	}
	path := filepath.Join(t.TempDir(), "token")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := readProtectedToken(path); err == nil {
		t.Fatal("token directory was accepted")
	}
	if _, err := readProtectedToken(filepath.Join(t.TempDir(), "missing")); err != nil {
		t.Fatalf("missing token should be optional: %v", err)
	}
}

func TestPeerAndGroupOptionValidationBoundaries(t *testing.T) {
	if !validDeliveryModeCLI("realtime") || !validDeliveryModeCLI("digest") || !validDeliveryModeCLI("nomail") || !validDeliveryModeCLI("announcement") {
		t.Fatal("a documented delivery mode was rejected")
	}
	for _, mode := range []string{"", "REALTIME", "none", "weekly"} {
		if validDeliveryModeCLI(mode) {
			t.Errorf("invalid delivery mode %q was accepted", mode)
		}
	}

	peer := map[string]any{}
	if err := applyPeerCLIOptions(peer, []string{"port=65535", "tls=enabled", "enabled=off"}, false); err != nil {
		t.Fatalf("valid peer boundary options rejected: %v", err)
	}
	if peer["port"] != 65535 || peer["tls"] != true || peer["enabled"] != false {
		t.Fatalf("peer options parsed as %+v", peer)
	}
	for _, option := range []string{"port=0", "port=65536", "port=abc", "tls=maybe", "hostname=", "unknown=value", "port"} {
		if err := applyPeerCLIOptions(map[string]any{}, []string{option}, false); err == nil {
			t.Errorf("invalid peer option %q was accepted", option)
		}
	}
	if err := applyPeerCLIOptions(map[string]any{}, []string{"clear_password=true"}, false); err == nil {
		t.Fatal("clear_password was accepted while creating a peer")
	}

	group := map[string]any{}
	if err := applyGroupCLIOptions(group, []string{"peering_enabled=disabled", "visibility=private"}, false); err != nil {
		t.Fatalf("valid group options rejected: %v", err)
	}
	if group["peering_enabled"] != false || group["visibility"] != "private" {
		t.Fatalf("group options parsed as %+v", group)
	}
	for _, option := range []string{"peering_enabled=perhaps", "visibility=", "unknown=value", "description"} {
		if err := applyGroupCLIOptions(map[string]any{}, []string{option}, false); err == nil {
			t.Errorf("invalid group option %q was accepted", option)
		}
	}
	group = map[string]any{}
	if err := applyGroupCLIOptions(group, []string{"A useful group"}, true); err != nil || group["description"] != "A useful group" {
		t.Fatalf("single positional group description = %+v, %v", group, err)
	}
	if err := applyGroupCLIOptions(map[string]any{}, []string{""}, true); err == nil {
		t.Fatal("empty positional group description was accepted")
	}
}

func TestResolveCommandRoutesAndRejectsIncompleteArguments(t *testing.T) {
	cases := []struct {
		args   []string
		method string
		path   string
		admin  bool
	}{
		{[]string{"groups", "list"}, http.MethodGet, "/groups", false},
		{[]string{"groups", "show", "comp/test"}, http.MethodGet, "/groups/" + url.PathEscape("comp/test"), false},
		{[]string{"articles", "show", "<a/b@example.test>"}, http.MethodGet, "/articles/" + url.PathEscape("<a/b@example.test>"), false},
		{[]string{"subscribers", "list", "comp.test"}, http.MethodGet, "/groups/comp.test/subscribers", true},
		{[]string{"moderation", "approve", "comp.test", "<id/1>"}, http.MethodPost, "/groups/comp.test/moderation/" + url.PathEscape("<id/1>"), true},
		{[]string{"config", "reload"}, http.MethodPost, "/server/config/reload", true},
	}
	for _, test := range cases {
		command, err := resolveCommand(test.args)
		if err != nil || command.method != test.method || command.path != test.path || command.serverAdmin != test.admin {
			t.Errorf("resolveCommand(%v) = %+v, %v; want %s %s admin=%t", test.args, command, err, test.method, test.path, test.admin)
		}
	}
	for _, args := range [][]string{
		{},
		{"groups", "update", "comp.test"},
		{"peers", "create"},
		{"peers", "create", "host.example.test"},
		{"groups", "create", "comp.test", "unknown=value"},
		{"subscribers", "add", "comp.test", "delivery_mode=digest"},
		{"moderation", "approve", "comp.test", "<id>", "reason"},
		{"articles", "search", "limit"},
	} {
		if _, err := resolveCommand(args); err == nil {
			t.Errorf("resolveCommand(%v) accepted incomplete or invalid arguments", args)
		}
	}
}

func TestRunRoutesExplicitAndAutoDetectedUserContext(t *testing.T) {
	tests := []struct {
		name  string
		user  string
		paths []string
	}{
		{name: "forced user", user: "@alice", paths: []string{"/api/v1/users/alice/groups"}},
		{name: "forced organization", user: "+acme", paths: []string{"/api/v1/orgs/acme/groups"}},
		{name: "automatic user then organization lookup", user: "alice", paths: []string{"/api/v1/users/alice/groups", "/api/v1/orgs/alice/groups"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			t.Setenv("USENEXUS_TOKEN", "")
			t.Setenv("USENEXUS_SERVER_PRIMARY", "")
			t.Setenv("USENEXUS_OUTPUT_FORMAT", "")
			var paths []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/autodiscover" {
					_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"usenexus"}}`)
					return
				}
				if r.URL.Path != "/api/autodiscover" {
					paths = append(paths, r.URL.Path)
				}
				if len(paths) == 1 && len(test.paths) == 2 {
					http.NotFound(w, r)
					return
				}
				_, _ = fmt.Fprint(w, `{"ok":true,"data":[]}`)
			}))
			defer server.Close()

			args := []string{"--server", server.URL, "--token", "usr_context-token", "--user", test.user, "--output", "json", "groups"}
			if err := run(args); err != nil {
				t.Fatalf("run(%v): %v", args, err)
			}
			if strings.Join(paths, "\n") != strings.Join(test.paths, "\n") {
				t.Fatalf("request paths = %v, want %v", paths, test.paths)
			}
		})
	}
}

func TestResolveServerAddressRequiresProjectDiscovery(t *testing.T) {
	project := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			t.Errorf("discovery path = %q", r.URL.Path)
		}
		_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"usenexus"}}`)
	}))
	defer project.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"another-project"}}`)
	}))
	defer other.Close()

	resolved, tried, err := resolveServerAddress("", "", "", "", other.URL, []string{project.URL}, "")
	if err != nil || resolved != project.URL || len(tried) != 2 {
		t.Fatalf("fallback resolution = %q, tried=%v, err=%v", resolved, tried, err)
	}
	if _, _, err := resolveServerAddress(project.URL, "", "", "", "", nil, ""); err != nil {
		t.Fatalf("explicit project server rejected: %v", err)
	}
	if _, _, err := resolveServerAddress(other.URL, "", "", "", "", []string{project.URL}, ""); err == nil || !strings.Contains(err.Error(), "--server") {
		t.Fatalf("explicit non-project server error = %v", err)
	}
}

func TestResolveServerAddressUsesFullDomainURLAndIgnoresPort(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			t.Errorf("discovery path = %q", r.URL.Path)
		}
		_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"usenexus"}}`)
	}))
	defer server.Close()

	resolved, tried, err := resolveServerAddress("", "", server.URL, "80", "", nil, "")
	if err != nil || resolved != server.URL || len(tried) != 1 {
		t.Fatalf("full DOMAIN URL resolution = %q, tried=%v, err=%v", resolved, tried, err)
	}
}

func TestPrintResponseFormatsEnvelopesAndPreservesRawBodies(t *testing.T) {
	body := []byte("{\"ok\":true,\"data\":[{\"subject\":\"hello, world\",\"count\":2},{\"subject\":\"line\\nbreak\",\"extra\":true}]}")
	jsonOutput := captureClientStdout(t, func() {
		if err := printResponse(body, "json"); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.HasPrefix(jsonOutput, "[\n") || strings.Contains(jsonOutput, `"ok"`) {
		t.Fatalf("JSON output did not unwrap the API envelope: %q", jsonOutput)
	}

	csvOutput := captureClientStdout(t, func() {
		if err := printResponse(body, "csv"); err != nil {
			t.Fatal(err)
		}
	})
	reader := csv.NewReader(strings.NewReader(csvOutput))
	records, err := reader.ReadAll()
	if err != nil || len(records) != 3 || strings.Join(records[0], ",") != "count,extra,subject" || records[1][0] != "2" || records[1][2] != "hello, world" || records[2][1] != "true" || records[2][2] != "line\nbreak" {
		t.Fatalf("CSV output records = %#v, %v", records, err)
	}

	tableOutput := captureClientStdout(t, func() {
		if err := printResponse(body, "table"); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(tableOutput, "count") || !strings.Contains(tableOutput, "subject") || !strings.Contains(tableOutput, "hello, world") {
		t.Fatalf("table output = %q", tableOutput)
	}

	yamlOutput := captureClientStdout(t, func() {
		if err := printResponse(body, "yaml"); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(yamlOutput, "subject: hello, world") || !strings.Contains(yamlOutput, "count: 2") {
		t.Fatalf("YAML output = %q", yamlOutput)
	}

	plainOutput := captureClientStdout(t, func() {
		if err := printResponse([]byte(`{"data":"plain response"}`), "plain"); err != nil {
			t.Fatal(err)
		}
	})
	if plainOutput != "plain response\n" {
		t.Fatalf("plain output = %q", plainOutput)
	}

	rawBody := []byte("not-json\n")
	rawOutput := captureClientStdout(t, func() {
		if err := printResponse(rawBody, "json"); err != nil {
			t.Fatal(err)
		}
	})
	if rawOutput != string(rawBody) {
		t.Fatalf("malformed response body output = %q, want %q", rawOutput, rawBody)
	}

	var outputErr *cliError
	if err := printResponse([]byte(`{}`), "unsupported"); !errors.As(err, &outputErr) || outputErr.code != 2 {
		t.Fatalf("unsupported output format error = %#v; want usage error code 2", err)
	}
}
