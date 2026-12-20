package runtime

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/backup"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type startupEmailCapture struct {
	messages []service.EmailMessage
	err      error
}

func TestStartupURLUsesConfiguredOriginAndListenerScheme(t *testing.T) {
	t.Setenv("DOMAIN", "news.example.com")
	cfg := config.Default()
	cfg.Server.FQDN = "stale.example.test"
	app := server.New(cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	port := listener.Addr().(*net.TCPAddr).Port
	for _, scheme := range []string{"http", "https"} {
		got := startupURL(app, listener, scheme)
		want := scheme + "://news.example.com:" + strconv.Itoa(port)
		if got != want {
			t.Errorf("startupURL(%q) = %q, want %q", scheme, got, want)
		}
	}
}

func TestLogUnresolvedStartupURLWarnsOnceOnlyWhenUnresolved(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	logUnresolvedStartupURL(logger, false)
	logUnresolvedStartupURL(logger, true)
	if got := strings.Count(logs.String(), "public FQDN could not be resolved"); got != 1 {
		t.Fatalf("unresolved URL warning count = %d, want 1: %s", got, logs.String())
	}
}

func TestSMTPListenerDoesNotFallBackWhenConfiguredPortIsUnavailable(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := occupied.Close(); err != nil {
			t.Errorf("close occupied listener: %v", err)
		}
	})
	port := occupied.Addr().(*net.TCPAddr).Port
	listener, err := listenSMTPListener("127.0.0.1", port)
	if err == nil {
		if listener != nil {
			_ = listener.Close()
		}
		t.Fatal("SMTP listener unexpectedly bound while the configured port was occupied")
	}
	if listener != nil {
		_ = listener.Close()
		t.Fatal("SMTP listener returned a fallback listener after the configured port failed")
	}
}

func (sender *startupEmailCapture) Configured() bool { return true }

func (sender *startupEmailCapture) Send(_ context.Context, message service.EmailMessage) error {
	sender.messages = append(sender.messages, message)
	return sender.err
}

func TestNotifySelfHealingExhaustedUsesConfiguredAdminContact(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Contact.Admin.Email = "admin@example.test"
	sender := &startupEmailCapture{}
	if err := notifySelfHealingExhausted(context.Background(), cfg, 4, sender); err != nil {
		t.Fatal(err)
	}
	if len(sender.messages) != 1 {
		t.Fatalf("sent %d recovery exhaustion notices, want one", len(sender.messages))
	}
	message := sender.messages[0]
	if message.To != "admin@example.test" || message.Subject == "" || !strings.Contains(message.Text, "after 4 attempts") || !strings.Contains(message.Text, "restart") {
		t.Fatalf("unexpected recovery exhaustion notice: %+v", message)
	}
}

func TestNotifySelfHealingExhaustedSkipsWhenEmailIsNotConfigured(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Contact.Admin.Email = "admin@example.test"
	sender := &startupEmailCapture{}
	if err := notifySelfHealingExhausted(context.Background(), cfg, 4, nil); err != nil {
		t.Fatal(err)
	}
	if len(sender.messages) != 0 {
		t.Fatalf("sent a recovery exhaustion notice without an email sender: %+v", sender.messages)
	}
	cfg.Server.Contact.Admin.Email = ""
	if err := notifySelfHealingExhausted(context.Background(), cfg, 4, sender); err != nil {
		t.Fatal(err)
	}
	if len(sender.messages) != 0 {
		t.Fatalf("sent a recovery exhaustion notice without an admin recipient: %+v", sender.messages)
	}
}

func TestStartupMaintenanceEmailSenderDoesNotInventLocalhostAddress(t *testing.T) {
	t.Setenv("DOMAIN", "")
	t.Setenv("HOSTNAME", "")
	cfg := config.Default()
	cfg.Server.Notifications.Email.SMTP.Host = "smtp.example.test"
	cfg.Server.Notifications.Email.SMTP.Port = 587
	cfg.Server.FQDN = "internal.example.test"
	cfg.Server.PublicOrigin = ""
	if sender := startupMaintenanceEmailSender(cfg); sender.Configured() {
		t.Fatalf("startup maintenance email sender invented a From address: %+v", sender.Config)
	}
}

func TestNotifyMaintenanceRecoveredUsesConfiguredTemplate(t *testing.T) {
	t.Setenv("DOMAIN", "")
	cfg := config.Default()
	cfg.Server.Contact.Admin.Email = "admin@example.test"
	cfg.Server.FQDN = "internal.example.test"
	cfg.Server.PublicOrigin = "https://usenexus.example.com"
	configDir := t.TempDir()
	sender := &startupEmailCapture{}
	if err := notifyMaintenanceRecovered(context.Background(), cfg, configDir, 90*time.Second, "self_healing", "healthy", sender, nil); err != nil {
		t.Fatal(err)
	}
	if len(sender.messages) != 1 {
		t.Fatalf("sent %d recovery notices, want one", len(sender.messages))
	}
	message := sender.messages[0]
	for _, want := range []string{"Maintenance Recovered", "self_healing", "1m30s", "https://usenexus.example.com", "healthy"} {
		if !strings.Contains(message.Subject+"\n"+message.Text, want) {
			t.Errorf("maintenance recovery email missing %q: %+v", want, message)
		}
	}
	if message.To != "admin@example.test" {
		t.Fatalf("unexpected recovery notice: %+v", message)
	}
}

func TestNotifyMaintenanceRecoveredSkipsEmailWithoutPublicOrigin(t *testing.T) {
	t.Setenv("DOMAIN", "")
	cfg := config.Default()
	cfg.Server.Contact.Admin.Email = "admin@example.test"
	cfg.Server.FQDN = "internal.example.test"
	sender := &startupEmailCapture{}
	if err := notifyMaintenanceRecovered(context.Background(), cfg, t.TempDir(), time.Minute, "self_healing", "healthy", sender, nil); err != nil {
		t.Fatal(err)
	}
	if len(sender.messages) != 0 {
		t.Fatalf("sent recovery email without a public origin: %+v", sender.messages)
	}
}

func TestMaintenanceIncidentPersistsPrivatelyAndClassifiesRecoveryCause(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "maintenance-recovery.json")
	status := &databaseRecoveryStatus{markerPath: path}
	if err := status.recordFailure(1, false, time.Second); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("maintenance incident permissions = %o, want 600", info.Mode().Perm())
	}
	prior, err := readMaintenanceIncident(path)
	if err != nil || prior.IsZero() {
		t.Fatalf("read persisted incident = %s, %v", prior, err)
	}
	operatorCause, duration := maintenanceRecoveryDetails(recoverySnapshot{}, prior, prior.Add(2*time.Minute))
	if operatorCause != "operator_restart" || duration != 2*time.Minute {
		t.Fatalf("operator recovery details = %q/%s, want operator_restart/2m0s", operatorCause, duration)
	}
	selfHealingCause, _ := maintenanceRecoveryDetails(recoverySnapshot{since: prior, attempts: 1}, prior, prior.Add(time.Minute))
	if selfHealingCause != "self_healing" {
		t.Fatalf("self-healing recovery cause = %q, want self_healing", selfHealingCause)
	}
	if err := clearMaintenanceIncident(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cleared maintenance incident stat error = %v, want not-exist", err)
	}
}

func TestRunServesHealthAndShutsDownOnCancellation(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	t.Setenv("TERM", "dumb")
	httpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := httpListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("close HTTP listener: %v", err)
		}
	})

	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	nntpReservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nntpPort := nntpReservation.Addr().(*net.TCPAddr).Port
	if err := nntpReservation.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.HTTPSPort = 0
	cfg.Server.OperatorToken = "adm_0123456789abcdef0123456789abcdef"
	cfg.Server.OperatorTokenGenerated = true
	outputEnabled := true
	cfg.Output.Color = &outputEnabled
	cfg.Output.Emoji = &outputEnabled
	cfg.NNTP.Address = "127.0.0.1"
	cfg.NNTP.Port = nntpPort
	cfg.NNTP.TLSPort = 0
	cfg.NNTP.Mode = "feeder"
	cfg.SMTPIn.Port = 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runResult := make(chan error, 1)
	setupTokenOutput := &bytes.Buffer{}
	go func() {
		runResult <- Run(ctx, cfg, Options{
			ConfigDir:        configDir,
			DataDir:          filepath.Join(root, "app-data"),
			LogDir:           filepath.Join(root, "logs"),
			DatabasePath:     filepath.Join(root, "data"),
			SpoolDir:         filepath.Join(root, "spool"),
			Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
			HTTPListener:     httpListener,
			SetupTokenOutput: setupTokenOutput,
		})
	}()

	client := &http.Client{Timeout: 250 * time.Millisecond}
	endpoint := "http://" + httpListener.Addr().String() + "/server/healthz"
	deadline := time.Now().Add(5 * time.Second)
	var response *http.Response
	for time.Now().Before(deadline) {
		response, err = client.Get(endpoint)
		if err == nil && response.StatusCode == http.StatusOK {
			break
		}
		if response != nil {
			_ = response.Body.Close()
			response = nil
		}
		select {
		case runErr := <-runResult:
			t.Fatalf("server stopped before becoming ready: %v", runErr)
		case <-time.After(20 * time.Millisecond):
		}
	}
	if err != nil || response == nil {
		t.Fatalf("server did not become ready: %v", err)
	}
	if err := response.Body.Close(); err != nil {
		t.Errorf("close health response: %v", err)
	}
	startupOutput := setupTokenOutput.String()
	if !strings.Contains(startupOutput, "usenexus: ") || !strings.Contains(startupOutput, "token: "+cfg.Server.OperatorToken+" (shown once)") {
		t.Fatalf("startup banner or first-run admin token missing: %q", startupOutput)
	}
	tokenIndex := strings.Index(startupOutput, "token: "+cfg.Server.OperatorToken)
	startedIndex := strings.Index(startupOutput, "started on ")
	if tokenIndex < 0 || startedIndex < 0 || tokenIndex > startedIndex {
		t.Fatalf("startup disclosures are out of order: %q", startupOutput)
	}
	if strings.Contains(startupOutput, "listening on: ") || strings.Contains(startupOutput, "Setup URL: ") {
		t.Fatalf("startup output included a URL without a resolved public origin: %q", startupOutput)
	}
	if strings.Contains(startupOutput, "Initial usenexus setup token:") {
		t.Fatal("server disclosed the setup token without an interactive operator TTY")
	}
	for _, decoration := range []string{"\x1b[", "🚀", "🔒", "👤", "📡", "🌐", "🔑", "✅", "╭", "╮", "╰", "╯"} {
		if strings.Contains(startupOutput, decoration) {
			t.Errorf("TERM=dumb/NO_COLOR startup output contains %q: %q", decoration, startupOutput)
		}
	}
	nntpConnection, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(nntpPort)), time.Second)
	if err != nil {
		t.Fatalf("feeder NNTP listener unavailable: %v", err)
	}
	_ = nntpConnection.SetDeadline(time.Now().Add(time.Second))
	nntpReader := bufio.NewReader(nntpConnection)
	if greeting, readErr := nntpReader.ReadString('\n'); readErr != nil || !strings.HasPrefix(greeting, "200 ") {
		_ = nntpConnection.Close()
		t.Fatalf("feeder NNTP greeting = %q, %v", greeting, readErr)
	}
	if _, err := nntpConnection.Write([]byte("GROUP example.group\r\n")); err != nil {
		_ = nntpConnection.Close()
		t.Fatal(err)
	}
	if response, readErr := nntpReader.ReadString('\n'); readErr != nil || !strings.HasPrefix(response, "502 command is unavailable in feeder mode") {
		_ = nntpConnection.Close()
		t.Fatalf("feeder reader command response = %q, %v", response, readErr)
	}
	_ = nntpConnection.Close()

	cancel()
	select {
	case err := <-runResult:
		if err != nil {
			t.Fatalf("run after cancellation = %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("server did not shut down after context cancellation")
	}
}

func TestDatabaseStartupMaintenanceHandlerExposesHealthAndGatesApplication(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Mode = "debug"
	cfg.Server.DebugEnabled = true
	cfg.Server.I18N.DefaultLanguage = "es"
	status := &databaseRecoveryStatus{}
	if err := status.recordFailure(2, false, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	handler := databaseStartupMaintenanceHandler(cfg, "test-version", time.Now().Add(-time.Minute), status, func() int64 { return 7 })
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	healthRequest, err := http.NewRequest(http.MethodGet, server.URL+"/server/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	healthRequest.Header.Set("Accept", "application/json")
	response, err := server.Client().Do(healthRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Errorf("close health response body: %v", err)
		}
	}()
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("health status = %d, want 503", response.StatusCode)
	}
	var health map[string]any
	if err := json.NewDecoder(response.Body).Decode(&health); err != nil {
		t.Fatal(err)
	}
	if health["status"] != "maintenance" || health["mode"] != "debug [debugging]" || health["version"] != "test-version" {
		t.Fatalf("maintenance health payload = %#v", health)
	}
	stats, ok := health["stats"].(map[string]any)
	if !ok || stats["active_connections"] != float64(7) {
		t.Fatalf("startup active connection metric = %#v", health["stats"])
	}
	maintenance, ok := health["maintenance"].(map[string]any)
	if !ok || maintenance["reason"] != "database_connection" {
		t.Fatalf("maintenance details = %#v", health["maintenance"])
	}
	selfHealing, ok := maintenance["self_healing"].(map[string]any)
	if !ok || selfHealing["attempts"] != float64(2) || selfHealing["enabled"] != true || selfHealing["next_attempt"] == nil {
		t.Fatalf("startup self-healing telemetry = %#v", maintenance["self_healing"])
	}

	browserRequest, err := http.NewRequest(http.MethodGet, server.URL+"/server/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	browserRequest.Header.Set("Accept", "text/html")
	browserResponse, err := server.Client().Do(browserRequest)
	if err != nil {
		t.Fatal(err)
	}
	browserHTML, readErr := io.ReadAll(browserResponse.Body)
	_ = browserResponse.Body.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if browserResponse.StatusCode != http.StatusServiceUnavailable || !strings.Contains(browserResponse.Header.Get("Content-Type"), "text/html") || !strings.Contains(browserResponse.Header.Get("Content-Security-Policy"), "default-src 'none'") || !strings.Contains(string(browserHTML), `name="viewport"`) || !strings.Contains(string(browserHTML), `lang="es"`) || !strings.Contains(string(browserHTML), "Estado de mantenimiento") {
		t.Fatalf("browser maintenance page response = status %d headers %#v body %q", browserResponse.StatusCode, browserResponse.Header, browserHTML)
	}

	request, err := http.NewRequest(http.MethodPost, server.URL+"/api/v1/example", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err = server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Errorf("close API response body: %v", err)
		}
	}()
	if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("X-Maintenance-Mode") != "true" || response.Header.Get("Retry-After") == "" {
		t.Fatalf("gated API response = status %d headers %#v", response.StatusCode, response.Header)
	}
	var body map[string]any
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["error"] != "MAINTENANCE" {
		t.Fatalf("maintenance API error = %#v", body)
	}

	pageResponse, err := server.Client().Get(server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = pageResponse.Body.Close()
	if pageResponse.StatusCode != http.StatusServiceUnavailable || !strings.HasPrefix(pageResponse.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("gated page response = status %d, content type %q", pageResponse.StatusCode, pageResponse.Header.Get("Content-Type"))
	}

	dashboardPath := "/server/" + cfg.Server.AdminPath + "/maintenance"
	dashboardResponse, err := server.Client().Get(server.URL + dashboardPath)
	if err != nil {
		t.Fatal(err)
	}
	dashboardHTML, readErr := io.ReadAll(dashboardResponse.Body)
	_ = dashboardResponse.Body.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if dashboardResponse.StatusCode != http.StatusOK || !strings.HasPrefix(dashboardResponse.Header.Get("Content-Type"), "text/html") || !strings.Contains(string(dashboardHTML), `lang="es"`) {
		t.Fatalf("maintenance dashboard response = status %d, content type %q", dashboardResponse.StatusCode, dashboardResponse.Header.Get("Content-Type"))
	}

	if err := status.recordFailure(3, true, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	exhaustedRequest, err := http.NewRequest(http.MethodGet, server.URL+"/api/v1/server/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	exhaustedRequest.Header.Set("Accept", "application/json")
	exhaustedResponse, err := server.Client().Do(exhaustedRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := exhaustedResponse.Body.Close(); err != nil {
			t.Errorf("close exhausted recovery response body: %v", err)
		}
	}()
	var exhaustedHealth map[string]any
	if err := json.NewDecoder(exhaustedResponse.Body).Decode(&exhaustedHealth); err != nil {
		t.Fatal(err)
	}
	exhaustedMaintenance, _ := exhaustedHealth["maintenance"].(map[string]any)
	exhaustedSelfHealing, _ := exhaustedMaintenance["self_healing"].(map[string]any)
	if exhaustedSelfHealing["enabled"] != false || exhaustedSelfHealing["exhausted"] != true || exhaustedSelfHealing["next_attempt"] != nil || exhaustedResponse.Header.Get("Retry-After") != "" {
		t.Fatalf("exhausted recovery was not reported accurately: health=%#v headers=%#v", exhaustedSelfHealing, exhaustedResponse.Header)
	}
}

func TestRunRecoversDatabaseAndHandsOffTheSameHTTPListener(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	httpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := httpListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("close HTTP listener: %v", err)
		}
	}()
	nntpReservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nntpPort := nntpReservation.Addr().(*net.TCPAddr).Port
	if err := nntpReservation.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.HTTPSPort = 0
	cfg.Server.Maintenance.SelfHealing.RetryInterval = "200ms"
	cfg.Server.OperatorToken = "adm_0123456789abcdef0123456789abcdef"
	cfg.Server.OperatorTokenGenerated = true
	cfg.NNTP.Address = "127.0.0.1"
	cfg.NNTP.Port = nntpPort
	cfg.NNTP.TLSPort = 0
	cfg.NNTP.Mode = "feeder"
	cfg.SMTPIn.Port = 0
	var openAttempts atomic.Int32
	openStore := func(ctx context.Context, driver, dsn, path string) (*store.Store, error) {
		if openAttempts.Add(1) == 1 {
			return nil, errors.New("simulated temporary database outage")
		}
		return store.Open(ctx, driver, dsn, path)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runResult := make(chan error, 1)
	setupTokenOutput := &bytes.Buffer{}
	go func() {
		runResult <- Run(ctx, cfg, Options{
			ConfigDir: configDir, DataDir: filepath.Join(root, "app-data"),
			LogDir: filepath.Join(root, "logs"), DatabasePath: filepath.Join(root, "data"),
			SpoolDir: filepath.Join(root, "spool"), Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
			HTTPListener: httpListener, OpenStore: openStore, SetupTokenOutput: setupTokenOutput,
		})
	}()

	client := &http.Client{Timeout: time.Second}
	endpoint := "http://" + httpListener.Addr().String() + "/server/healthz"
	deadline := time.Now().Add(5 * time.Second)
	maintenanceSeen := false
	healthySeen := false
	var activeConnections int64
	for time.Now().Before(deadline) && !healthySeen {
		request, requestBuildErr := http.NewRequest(http.MethodGet, endpoint, nil)
		if requestBuildErr != nil {
			t.Fatal(requestBuildErr)
		}
		request.Header.Set("Accept", "application/json")
		response, requestErr := client.Do(request)
		if requestErr == nil {
			switch response.StatusCode {
			case http.StatusServiceUnavailable:
				maintenanceSeen = true
			case http.StatusOK:
				healthySeen = true
				var health map[string]any
				if err := json.NewDecoder(response.Body).Decode(&health); err != nil {
					_ = response.Body.Close()
					t.Fatal(err)
				}
				stats, _ := health["stats"].(map[string]any)
				if active, ok := stats["active_connections"].(float64); ok {
					activeConnections = int64(active)
				}
			default:
				_ = response.Body.Close()
				t.Fatalf("unexpected health status during recovery: %d", response.StatusCode)
			}
			_ = response.Body.Close()
		}
		select {
		case runErr := <-runResult:
			t.Fatalf("server stopped during database recovery: %v", runErr)
		default:
		}
		if !healthySeen {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if !maintenanceSeen || !healthySeen || openAttempts.Load() < 2 || activeConnections < 1 {
		t.Fatalf("database recovery handoff incomplete: maintenance=%t healthy=%t opens=%d active_connections=%d", maintenanceSeen, healthySeen, openAttempts.Load(), activeConnections)
	}
	cancel()
	select {
	case runErr := <-runResult:
		if runErr != nil {
			t.Fatalf("Run after recovered database shutdown = %v", runErr)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("server did not stop after cancellation")
	}
}

func TestRunRecordsDatabaseRecoveryExhaustionInAuditLog(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	logDir := filepath.Join(root, "logs")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	httpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := httpListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("close HTTP listener: %v", err)
		}
	}()
	cfg := config.Default()
	cfg.Server.HTTPSPort = 0
	cfg.Server.Maintenance.SelfHealing.RetryInterval = "1s"
	cfg.Server.Maintenance.SelfHealing.MaxAttempts = 1
	cfg.Server.Logs.Audit.Enabled = true
	cfg.Server.Logs.Audit.Events.Server = true
	openStore := func(context.Context, string, string, string) (*store.Store, error) {
		return nil, errors.New("simulated persistent database outage")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runResult := make(chan error, 1)
	go func() {
		runResult <- Run(ctx, cfg, Options{
			ConfigDir: configDir, DataDir: filepath.Join(root, "app-data"), LogDir: logDir,
			DatabasePath: filepath.Join(root, "data"), SpoolDir: filepath.Join(root, "spool"),
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), HTTPListener: httpListener, OpenStore: openStore,
		})
	}()

	request, err := http.NewRequest(http.MethodGet, "http://"+httpListener.Addr().String()+"/server/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(5 * time.Second)
	var response *http.Response
	for time.Now().Before(deadline) {
		response, err = client.Do(request)
		if err == nil {
			break
		}
		select {
		case runErr := <-runResult:
			t.Fatalf("server stopped before reporting database maintenance: %v", runErr)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err != nil {
		t.Fatalf("maintenance health request failed: %v", err)
	}
	var health map[string]any
	if err := json.NewDecoder(response.Body).Decode(&health); err != nil {
		_ = response.Body.Close()
		t.Fatal(err)
	}
	_ = response.Body.Close()
	maintenance, _ := health["maintenance"].(map[string]any)
	selfHealing, _ := maintenance["self_healing"].(map[string]any)
	if response.StatusCode != http.StatusServiceUnavailable || selfHealing["exhausted"] != true || selfHealing["enabled"] != false {
		t.Fatalf("exhausted maintenance health = %#v, status %d", health, response.StatusCode)
	}
	cancel()
	select {
	case runErr := <-runResult:
		if runErr != nil {
			t.Fatalf("Run after exhausted recovery cancellation = %v", runErr)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("server did not stop after cancellation")
	}

	auditData, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var exhaustedEvent map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(auditData)), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("decode audit entry: %v", err)
		}
		if entry["event"] == "server.self_healing_exhausted" {
			exhaustedEvent = entry
			break
		}
	}
	if exhaustedEvent == nil {
		t.Fatalf("self-healing exhaustion event missing from audit log: %s", auditData)
	}
	details, _ := exhaustedEvent["details"].(map[string]any)
	if details["reason"] != "database_connection" || details["attempts"] != float64(1) {
		t.Fatalf("self-healing exhaustion audit details = %#v", details)
	}
}

func TestOpenStoreWithRecoveryRetriesUntilDatabaseOpens(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Maintenance.SelfHealing.RetryInterval = "1ms"
	state := &databaseRecoveryStatus{}
	var attempts atomic.Int32
	open := func(ctx context.Context, driver, dsn, path string) (*store.Store, error) {
		if attempts.Add(1) == 1 {
			return nil, errors.New("temporary database outage")
		}
		return store.Open(ctx, driver, dsn, path)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	database, err := openStoreWithRecovery(context.Background(), cfg, "", filepath.Join(t.TempDir(), "data"), logger, state, make(chan error), open, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if database == nil {
		t.Fatal("database recovery returned a nil store")
	}
	defer func() {
		if err := database.Close(); err != nil {
			t.Errorf("close recovered database: %v", err)
		}
	}()
	if attempts.Load() != 2 {
		t.Fatalf("database open attempts = %d, want 2", attempts.Load())
	}
	snapshot := startupRecoverySnapshot(state)
	if snapshot.attempts != 1 || snapshot.exhausted {
		t.Fatalf("recovery state after success = %+v", snapshot)
	}
}

func TestOpenStoreWithRecoveryRetriesPostOpenInitialization(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Maintenance.SelfHealing.RetryInterval = "1ms"
	state := &databaseRecoveryStatus{}
	var initializations atomic.Int32
	initialize := func(context.Context, *store.Store) error {
		if initializations.Add(1) == 1 {
			return errors.New("temporary schema initialization failure")
		}
		return nil
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	database, err := openStoreWithRecovery(context.Background(), cfg, "", filepath.Join(t.TempDir(), "data"), logger, state, make(chan error), store.Open, initialize, nil)
	if err != nil {
		t.Fatal(err)
	}
	if database == nil {
		t.Fatal("database initialization recovery returned a nil store")
	}
	defer func() {
		if err := database.Close(); err != nil {
			t.Errorf("close recovered database: %v", err)
		}
	}()
	if initializations.Load() != 2 || startupRecoverySnapshot(state).attempts != 1 {
		t.Fatalf("post-open initialization attempts = %d, state = %+v", initializations.Load(), startupRecoverySnapshot(state))
	}
}

func TestOpenStoreWithRecoveryExhaustsAttemptsAndWaitsForRestart(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Maintenance.SelfHealing.RetryInterval = "1ms"
	cfg.Server.Maintenance.SelfHealing.MaxAttempts = 2
	state := &databaseRecoveryStatus{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var attempts atomic.Int32
	var auditEvents atomic.Int32
	open := func(context.Context, string, string, string) (*store.Store, error) {
		attempts.Add(1)
		return nil, errors.New("database remains unavailable")
	}
	result := make(chan error, 1)
	go func() {
		database, err := openStoreWithRecovery(ctx, cfg, "", t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)), state, make(chan error), open, nil, func(context.Context, int) error {
			auditEvents.Add(1)
			return nil
		})
		if database != nil {
			_ = database.Close()
		}
		result <- err
	}()
	deadline := time.Now().Add(time.Second)
	for !startupRecoverySnapshot(state).exhausted && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	snapshot := startupRecoverySnapshot(state)
	if !snapshot.exhausted || snapshot.attempts != 2 || attempts.Load() != 2 {
		t.Fatalf("self-healing did not stop at its configured limit: state=%+v calls=%d", snapshot, attempts.Load())
	}
	time.Sleep(10 * time.Millisecond)
	if attempts.Load() != 2 {
		t.Fatalf("self-healing retried after exhaustion: %d attempts", attempts.Load())
	}
	if auditEvents.Load() != 1 {
		t.Fatalf("self-healing exhaustion audit events = %d, want 1", auditEvents.Load())
	}
	cancel()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("recovery shutdown error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("exhausted recovery did not stop after context cancellation")
	}
}

func TestRunReportsHTTPListenerFailure(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.HTTPSPort = 0
	cfg.NNTP.Mode = "feeder"
	err := Run(context.Background(), cfg, Options{
		ConfigDir:    configDir,
		DataDir:      filepath.Join(root, "app-data"),
		LogDir:       filepath.Join(root, "logs"),
		DatabasePath: filepath.Join(root, "data"),
		SpoolDir:     filepath.Join(root, "spool"),
		HTTPListener: failingListener{},
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err == nil || !strings.Contains(err.Error(), "HTTP listener failed") {
		t.Fatalf("Run with closed HTTP listener error = %v", err)
	}
}

type setupTokenWriteFailure struct {
	writes int
}

func (writer *setupTokenWriteFailure) Write(value []byte) (int, error) {
	writer.writes++
	if writer.writes > 1 {
		return 0, errors.New("injected setup token output failure")
	}
	return len(value), nil
}

func TestRunReportsSetupTokenOutputFailure(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.HTTPSPort = 0
	cfg.NNTP.Mode = "feeder"
	err := Run(context.Background(), cfg, Options{
		ConfigDir:             configDir,
		DataDir:               filepath.Join(root, "app-data"),
		LogDir:                filepath.Join(root, "logs"),
		DatabasePath:          filepath.Join(root, "data"),
		SpoolDir:              filepath.Join(root, "spool"),
		SetupTokenOutput:      &setupTokenWriteFailure{},
		SetupTokenOutputIsTTY: true,
		Logger:                slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err == nil || !strings.Contains(err.Error(), "write initial setup token") {
		t.Fatalf("Run with failing setup token output error = %v", err)
	}
}

type failingListener struct{}

func (failingListener) Accept() (net.Conn, error) { return nil, errors.New("injected accept failure") }
func (failingListener) Close() error              { return nil }
func (failingListener) Addr() net.Addr            { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

func TestNNTPBindFailureLeavesHTTPAvailable(t *testing.T) {
	httpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := httpListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("close HTTP listener: %v", err)
		}
	})
	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reserved.Close(); err != nil {
			t.Errorf("close reserved NNTP listener: %v", err)
		}
	})
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.HTTPSPort = 0
	cfg.Server.Address = "127.0.0.1"
	cfg.NNTP.Address = "127.0.0.1"
	cfg.NNTP.Port = reserved.Addr().(*net.TCPAddr).Port
	cfg.NNTP.TLSPort = 0
	cfg.SMTPIn.Port = 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- Run(ctx, cfg, Options{
			ConfigDir:    configDir,
			DataDir:      filepath.Join(root, "app-data"),
			LogDir:       filepath.Join(root, "logs"),
			DatabasePath: filepath.Join(root, "data"),
			SpoolDir:     filepath.Join(root, "spool"),
			HTTPListener: httpListener,
			Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
	}()
	client := &http.Client{Timeout: time.Second}
	endpoint := "http://" + httpListener.Addr().String() + "/server/healthz"
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		response, requestErr := client.Get(endpoint)
		if requestErr == nil {
			status := response.StatusCode
			if err := response.Body.Close(); err != nil {
				t.Errorf("close health response after listener failure: %v", err)
			}
			if status == http.StatusServiceUnavailable {
				select {
				case runErr := <-result:
					t.Fatalf("HTTP stopped during startup after NNTP bind failure: %v", runErr)
				case <-time.After(20 * time.Millisecond):
				}
				continue
			}
			if status != http.StatusOK {
				cancel()
				t.Fatalf("health status = %d", status)
			}
			cancel()
			if err := <-result; err != nil {
				t.Fatalf("Run after HTTP check = %v", err)
			}
			return
		}
		select {
		case runErr := <-result:
			t.Fatalf("HTTP stopped after NNTP bind failure: %v", runErr)
		case <-time.After(20 * time.Millisecond):
		}
	}
	cancel()
	t.Fatal("HTTP listener did not become available after NNTP bind failure")
}

func TestAdminRestartAPIGracefullyStopsRuntimeForServiceRestart(t *testing.T) {
	httpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := httpListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("close HTTP listener for admin restart test: %v", err)
		}
	})
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.HTTPSPort = 0
	cfg.Server.OperatorToken = "adm_runtime-restart-token"
	cfg.NNTP.Mode = "feeder"
	cfg.NNTP.Port = 0
	cfg.NNTP.TLSPort = 0
	cfg.SMTPIn.Port = 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runResult := make(chan error, 1)
	go func() {
		runResult <- Run(ctx, cfg, Options{
			ConfigDir:    configDir,
			DataDir:      filepath.Join(root, "app-data"),
			LogDir:       filepath.Join(root, "logs"),
			DatabasePath: filepath.Join(root, "data"),
			SpoolDir:     filepath.Join(root, "spool"),
			Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
			HTTPListener: httpListener,
			Supervised:   true,
		})
	}()
	client := &http.Client{Timeout: 2 * time.Second}
	endpoint := "http://" + httpListener.Addr().String() + "/api/v1/server/administration/restart"
	deadline := time.Now().Add(5 * time.Second)
	accepted := false
	for time.Now().Before(deadline) {
		request, requestErr := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(`{"confirm":"RESTART"}`))
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+cfg.Server.OperatorToken)
		response, requestErr := client.Do(request)
		if requestErr == nil {
			status := response.StatusCode
			maintenance := response.Header.Get("X-Maintenance-Mode") == "true"
			if closeErr := response.Body.Close(); closeErr != nil {
				t.Fatalf("close restart response: %v", closeErr)
			}
			if status == http.StatusServiceUnavailable && maintenance {
				select {
				case runErr := <-runResult:
					t.Fatalf("runtime stopped during startup before restart request: %v", runErr)
				case <-time.After(20 * time.Millisecond):
				}
				continue
			}
			if status != http.StatusAccepted {
				t.Fatalf("restart response status = %d", status)
			}
			accepted = true
			break
		}
		select {
		case runErr := <-runResult:
			t.Fatalf("runtime stopped before restart request: %v", runErr)
		case <-time.After(20 * time.Millisecond):
		}
	}
	if !accepted {
		t.Fatal("restart endpoint did not become available")
	}
	select {
	case runErr := <-runResult:
		var coded interface{ ExitCode() int }
		if !errors.As(runErr, &coded) || coded.ExitCode() != 75 {
			t.Fatalf("runtime restart result = %v, want exit code 75", runErr)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("runtime did not shut down after administrator restart request")
	}
}

func TestSupervisedRestoreRestartsWithRestoredConfiguration(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	backupDir := filepath.Join(root, "backups")
	for _, directory := range []string{configDir, backupDir} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  branding:\n    title: Current title\ndatabase:\n  driver: sqlite\n"), 0600); err != nil {
		t.Fatal(err)
	}
	operatorToken := "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	if err := config.SaveServerOperatorToken(configPath, operatorToken); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Server.HTTPSPort = 0
	cfg.NNTP.Port = 0
	cfg.NNTP.TLSPort = 0
	cfg.SMTPIn.Port = 0

	createdAt := time.Now().UTC().Truncate(time.Second)
	archive, _, err := backup.Create(backup.CreateOptions{
		Version: "1", AppVersion: "test", CreatedAt: createdAt, SnapshotAt: createdAt,
		CreatedBy: "runtime test",
		Files: []backup.InputFile{
			{Path: "server.yml", Data: []byte("server:\n  branding:\n    title: Restored title\ndatabase:\n  driver: sqlite\n")},
			{Path: "app_secrets.json", Data: []byte("[]")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	archiveName, err := backup.FullFilename("usenexus", createdAt, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupDir, archiveName), archive, 0600); err != nil {
		t.Fatal(err)
	}

	restartCalled := false
	start := func(runConfig config.Config) (string, context.CancelFunc, <-chan error) {
		t.Helper()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		result := make(chan error, 1)
		finished := make(chan struct{})
		go func() {
			result <- Run(ctx, runConfig, Options{
				ConfigDir: configDir, DataDir: filepath.Join(root, "data"),
				DatabasePath: filepath.Join(root, "data", "db"), SpoolDir: filepath.Join(root, "spool"),
				LogDir: filepath.Join(root, "logs"), BackupDir: backupDir, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
				HTTPListener: listener, Supervised: true, SetupTokenOutput: io.Discard,
				RestartSelf: func() error {
					connection, err := net.DialTimeout("tcp", listener.Addr().String(), 100*time.Millisecond)
					if err == nil {
						_ = connection.Close()
						return errors.New("HTTP listener remained open before restart")
					}
					restartCalled = true
					return nil
				},
			})
			close(finished)
		}()
		t.Cleanup(func() {
			cancel()
			select {
			case <-finished:
			case <-time.After(20 * time.Second):
				t.Error("supervised runtime did not stop during test cleanup")
			}
			_ = listener.Close()
		})
		return "http://" + listener.Addr().String(), cancel, result
	}
	waitReady := func(baseURL string, result <-chan error) {
		t.Helper()
		client := &http.Client{Timeout: time.Second}
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			response, requestErr := client.Get(baseURL + "/server/healthz")
			if requestErr == nil {
				_ = response.Body.Close()
				if response.StatusCode == http.StatusOK {
					return
				}
			}
			select {
			case runErr := <-result:
				t.Fatalf("runtime stopped before becoming ready: %v", runErr)
			case <-time.After(20 * time.Millisecond):
			}
		}
		t.Fatal("supervised runtime did not become ready")
	}

	firstURL, _, firstResult := start(cfg)
	waitReady(firstURL, firstResult)
	request, err := http.NewRequest(http.MethodPost, firstURL+"/api/v1/server/administration/backup/restore", strings.NewReader(`{"backup_file":"`+archiveName+`","confirm":"RESTORE"}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+operatorToken)
	response, err := (&http.Client{Timeout: 5 * time.Second}).Do(request)
	if err != nil {
		t.Fatalf("submit supervised restore: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		t.Fatalf("restore acceptance status = %d, want %d", response.StatusCode, http.StatusAccepted)
	}
	select {
	case runErr := <-firstResult:
		if runErr != nil {
			t.Fatalf("runtime restore result = %v, want a clean exit after starting the restored process", runErr)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("runtime did not exit after starting the restored process")
	}
	if !restartCalled {
		t.Fatal("runtime exited without invoking the in-place restart mechanism")
	}

	restoredConfig, err := config.Load(configPath)
	if err != nil {
		t.Fatalf("supervisor reload restored configuration: %v", err)
	}
	if restoredConfig.Server.Branding.Title != "Restored title" || restoredConfig.Server.OperatorToken != operatorToken {
		t.Fatalf("restored configuration after restart = title %q, operator token preserved = %t", restoredConfig.Server.Branding.Title, restoredConfig.Server.OperatorToken == operatorToken)
	}
	secondURL, stopSecond, secondResult := start(restoredConfig)
	waitReady(secondURL, secondResult)
	brandingRequest, err := http.NewRequest(http.MethodGet, secondURL+"/api/v1/server/administration/branding", nil)
	if err != nil {
		t.Fatal(err)
	}
	brandingRequest.Header.Set("Accept", "application/json")
	brandingRequest.Header.Set("Authorization", "Bearer "+operatorToken)
	brandingResponse, err := (&http.Client{Timeout: 2 * time.Second}).Do(brandingRequest)
	if err != nil {
		t.Fatalf("request restored branding after supervisor restart: %v", err)
	}
	brandingBody, readErr := io.ReadAll(brandingResponse.Body)
	_ = brandingResponse.Body.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if brandingResponse.StatusCode != http.StatusOK || !strings.Contains(string(brandingBody), `"Title":"Restored title"`) {
		t.Fatalf("restarted server did not use restored branding: HTTP %d %s", brandingResponse.StatusCode, brandingBody)
	}
	stopSecond()
	select {
	case runErr := <-secondResult:
		if runErr != nil {
			t.Fatalf("stop restarted server: %v", runErr)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("restarted server did not stop after cancellation")
	}
}

func TestRunRequiresFilesystemPaths(t *testing.T) {
	base := Options{ConfigDir: t.TempDir(), DataDir: t.TempDir(), LogDir: t.TempDir(), DatabasePath: t.TempDir(), SpoolDir: t.TempDir()}
	for name, options := range map[string]Options{
		"config directory": {DataDir: base.DataDir, LogDir: base.LogDir, DatabasePath: base.DatabasePath, SpoolDir: base.SpoolDir},
		"data directory":   {ConfigDir: base.ConfigDir, LogDir: base.LogDir, DatabasePath: base.DatabasePath, SpoolDir: base.SpoolDir},
		"log directory":    {ConfigDir: base.ConfigDir, DataDir: base.DataDir, DatabasePath: base.DatabasePath, SpoolDir: base.SpoolDir},
		"database path":    {ConfigDir: base.ConfigDir, DataDir: base.DataDir, LogDir: base.LogDir, SpoolDir: base.SpoolDir},
		"spool directory":  {ConfigDir: base.ConfigDir, DataDir: base.DataDir, LogDir: base.LogDir, DatabasePath: base.DatabasePath},
	} {
		t.Run(name, func(t *testing.T) {
			if err := Run(context.Background(), config.Default(), options); err == nil {
				t.Fatal("Run succeeded without a required path")
			}
		})
	}
}
