package logdelivery

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
)

func TestLokiDeliveryBatchesAndReportsStatus(t *testing.T) {
	type requestCapture struct {
		contentType   string
		tenant        string
		authorization string
		body          lokiRequest
	}
	captured := make(chan requestCapture, 1)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		defer func() {
			if err := request.Body.Close(); err != nil {
				t.Errorf("close Loki request body: %v", err)
			}
		}()
		var body lokiRequest
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			http.Error(writer, "bad JSON", http.StatusBadRequest)
			return
		}
		captured <- requestCapture{contentType: request.Header.Get("Content-Type"), tenant: request.Header.Get("X-Scope-OrgID"), authorization: request.Header.Get("Authorization"), body: body}
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	settings := config.DefaultRemoteLogsConfig()
	settings.Loki.Enabled = true
	settings.Loki.PushURL = server.URL + "/loki/api/v1/push"
	settings.Loki.TenantID = "tenant-a"
	settings.Loki.Auth = config.LokiAuthConfig{Type: "basic", Username: "user", Password: "password"}
	settings.Loki.BatchSize = 1
	settings.Loki.QueueCapacity = 2
	settings.Loki.FlushInterval = "100ms"
	delivery, err := New(context.Background(), settings, t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer delivery.Close()
	delivery.Send(event{Time: time.Unix(1, 2).UTC(), Level: "INFO", Message: "ready"})

	select {
	case request := <-captured:
		if request.contentType != "application/json" || request.tenant != "tenant-a" || request.authorization != "Basic dXNlcjpwYXNzd29yZA==" {
			t.Fatalf("unexpected Loki headers: %+v", request)
		}
		if len(request.body.Streams) != 1 || request.body.Streams[0].Stream["service"] != "usenexus" || request.body.Streams[0].Stream["level"] != "info" || len(request.body.Streams[0].Values) != 1 || request.body.Streams[0].Values[0][0] != "1000000002" {
			t.Fatalf("unexpected Loki payload: %+v", request.body)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Loki batch was not delivered")
	}
	waitFor(t, func() bool { return delivery.LokiStatus().LastSuccessAt != nil })
	status := delivery.LokiStatus()
	if !status.Enabled || status.State != "idle" || status.LastSuccessAt == nil || status.LastFailureCode != nil {
		t.Fatalf("unexpected Loki status: %+v", status)
	}
}

func TestLokiDeliveryReportsSanitizedClientError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		http.Error(writer, "secret response body", http.StatusBadRequest)
	}))
	defer server.Close()
	settings := config.DefaultRemoteLogsConfig()
	settings.Loki.Enabled = true
	settings.Loki.PushURL = server.URL + "/loki/api/v1/push"
	settings.Loki.BatchSize = 1
	settings.Loki.FlushInterval = "100ms"
	delivery, err := New(context.Background(), settings, t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer delivery.Close()
	delivery.Send(event{Time: time.Now(), Level: "INFO", Message: "event"})
	waitFor(t, func() bool { return delivery.LokiStatus().State == "error" })
	status := delivery.LokiStatus()
	if status.LastFailureCode == nil || *status.LastFailureCode != "http_4xx" || strings.Contains(strings.Join([]string{status.State, *status.LastFailureCode}, " "), "secret") {
		t.Fatalf("unexpected sanitized Loki error status: %+v", status)
	}
}

func TestLokiTransientFailureRetries(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) == 1 {
			http.Error(writer, "temporary", http.StatusServiceUnavailable)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	settings := config.DefaultRemoteLogsConfig()
	settings.Loki.Enabled = true
	settings.Loki.PushURL = server.URL + "/loki/api/v1/push"
	settings.Loki.BatchSize = 1
	settings.Loki.FlushInterval = "100ms"
	delivery, err := New(context.Background(), settings, t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	delivery.Send(event{Time: time.Now(), Level: "INFO", Message: "retry"})
	waitFor(t, func() bool { return delivery.LokiStatus().LastSuccessAt != nil })
	status := delivery.LokiStatus()
	delivery.Close()
	if attempts.Load() != 2 || status.State != "idle" || status.LastFailureCode != nil {
		t.Fatalf("transient delivery did not recover: attempts=%d status=%+v", attempts.Load(), status)
	}
}

func TestDeliveryCloseFlushesQueuedBatch(t *testing.T) {
	received := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		defer func() {
			if err := request.Body.Close(); err != nil {
				t.Errorf("close Loki request body: %v", err)
			}
		}()
		_, _ = io.Copy(io.Discard, request.Body)
		received <- struct{}{}
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	settings := config.DefaultRemoteLogsConfig()
	settings.Loki.Enabled = true
	settings.Loki.PushURL = server.URL + "/loki/api/v1/push"
	settings.Loki.BatchSize = 10
	settings.Loki.FlushInterval = "5m"
	delivery, err := New(context.Background(), settings, t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	delivery.Send(event{Time: time.Now(), Level: "INFO", Message: "shutdown"})
	delivery.Close()
	select {
	case <-received:
	case <-time.After(time.Second):
		t.Fatal("shutdown did not flush queued log event")
	}
}

func TestSyslogUDPUsesRFC5424(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close syslog UDP listener: %v", err)
		}
	}()
	settings := config.DefaultRemoteLogsConfig().Syslog
	settings.Enabled = true
	settings.Address = listener.LocalAddr().String()
	sender, err := makeSyslogSender(settings, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := sender(context.Background(), []event{{Time: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC), Level: "ERROR", Message: "failed"}}); err != nil {
		t.Fatal(err)
	}
	if err := listener.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 4096)
	count, _, err := listener.ReadFrom(buffer)
	if err != nil {
		t.Fatal(err)
	}
	message := string(buffer[:count])
	if !strings.HasPrefix(message, "<11>1 2026-12-02T12:00:00Z ") || !strings.Contains(message, " usenexus ") || !strings.Contains(message, `[usenexus category="application"]`) || !strings.Contains(message, `"msg":"failed"`) {
		t.Fatalf("invalid RFC 5424 message: %s", message)
	}
}

func TestRFC5424SecuritySeverityAndStructuredEscaping(t *testing.T) {
	securityMessage := formatRFC5424("user", "usenexus", event{Level: "INFO", Message: "security", Fields: map[string]any{"category": "security"}})
	if !strings.HasPrefix(securityMessage, `<12>1 - `) {
		t.Fatalf("security event severity was not raised: %s", securityMessage)
	}
	escapedMessage := formatRFC5424("user", "usenexus", event{Level: "INFO", Message: "escape", Fields: map[string]any{"category": `security"]host="injected`}})
	if !strings.HasPrefix(escapedMessage, `<14>1 - `) || !strings.Contains(escapedMessage, `[usenexus category="security\"\]host=\"injected"]`) {
		t.Fatalf("structured data was not escaped: %s", escapedMessage)
	}
	if got := escapeStructuredValue(`a\b"c]d`); got != `a\\b\"c\]d` {
		t.Fatalf("structured data escaping = %q", got)
	}
	unicodeMessage := formatRFC5424("user", "usenexus", event{Level: "INFO", Message: "café"})
	if !strings.Contains(unicodeMessage, " \ufeff{\"time\"") {
		t.Fatalf("UTF-8 syslog message did not include its BOM: %s", unicodeMessage)
	}
}

func TestDeliveryFailureClassification(t *testing.T) {
	for _, test := range []struct {
		status    int
		code      string
		transient bool
	}{
		{http.StatusMovedPermanently, "http_3xx", false},
		{http.StatusBadRequest, "http_4xx", false},
		{http.StatusTooManyRequests, "http_429", true},
		{http.StatusServiceUnavailable, "http_5xx", true},
	} {
		failure := &statusError{status: test.status}
		if got := failureCode(failure); got != test.code {
			t.Errorf("failureCode(%d) = %q, want %q", test.status, got, test.code)
		}
		if got := isTransient(failure); got != test.transient {
			t.Errorf("isTransient(%d) = %t, want %t", test.status, got, test.transient)
		}
	}
	for code, want := range map[string]bool{"network": true, "write": true, "udp_write": false, "tls": false} {
		if got := isTransient(errors.New(code)); got != want {
			t.Errorf("isTransient(%q) = %t, want %t", code, got, want)
		}
		if got := failureCode(errors.New(code)); got != code {
			t.Errorf("failureCode(%q) = %q", code, got)
		}
	}
	if (&statusError{status: http.StatusBadRequest}).Error() == "" || failureCode(nil) != "unknown" {
		t.Fatal("failure helpers did not provide safe fallback values")
	}
}

func TestHandlerRedactsAndQueueDropsNewest(t *testing.T) {
	queue := &sinkQueue{name: "loki", queue: make(chan event, 1), logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	delivery := &Delivery{queues: []*sinkQueue{queue}}
	handler := NewHandler(slog.NewTextHandler(io.Discard, nil), delivery, []string{"credential-value"}, false)
	logger := slog.New(handler)
	logger.Info("sending credential-value", "token", "credential-value", "configuration", map[string]any{"password": "unconfigured-password", "note": "credential-value"})
	received := <-queue.queue
	configuration, ok := received.Fields["configuration"].(map[string]any)
	if received.Message != "sending [REDACTED]" || received.Fields["token"] != "[REDACTED]" || !ok || configuration["password"] != "[REDACTED]" || configuration["note"] != "[REDACTED]" {
		t.Fatalf("remote record was not redacted: %+v", received)
	}
	delivery.Send(event{Message: "first"})
	delivery.Send(event{Message: "newest"})
	if delivery.DroppedEvents() != 1 {
		t.Fatalf("dropped events = %d, want 1", delivery.DroppedEvents())
	}
	if got := (<-queue.queue).Message; got != "first" {
		t.Fatalf("queue retained %q, want first event", got)
	}
}

func TestDeliveryDebugForwardingIsIndependentPerSink(t *testing.T) {
	defaultQueue := &sinkQueue{name: "default", queue: make(chan event, 2), logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	debugQueue := &sinkQueue{name: "debug", forwardDebug: true, queue: make(chan event, 2), logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	delivery := &Delivery{queues: []*sinkQueue{defaultQueue, debugQueue}}
	delivery.Send(event{Level: "DEBUG", Message: "debug", Fields: map[string]any{"category": "debug"}})
	if len(defaultQueue.queue) != 0 || len(debugQueue.queue) != 1 {
		t.Fatalf("debug queue depths = default %d, enabled %d; want 0, 1", len(defaultQueue.queue), len(debugQueue.queue))
	}
	delivery.Send(event{Level: "INFO", Message: "ordinary", Fields: map[string]any{"category": "server"}})
	if len(defaultQueue.queue) != 1 || len(debugQueue.queue) != 2 {
		t.Fatalf("ordinary queue depths = default %d, enabled %d; want 1, 2", len(defaultQueue.queue), len(debugQueue.queue))
	}
}

func TestHandlerPreservesWithAttrsAndWithGroupScope(t *testing.T) {
	queue := &sinkQueue{name: "loki", queue: make(chan event, 1), logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	delivery := &Delivery{queues: []*sinkQueue{queue}}
	logger := slog.New(NewHandler(slog.NewTextHandler(io.Discard, nil), delivery, nil, true))
	logger.With("outside", "outer").WithGroup("request").With("inside", "inner").Info("message", "id", 7)
	got := <-queue.queue
	if got.Fields["outside"] != "outer" || got.Fields["request.inside"] != "inner" || got.Fields["request.id"] != int64(7) {
		t.Fatalf("attribute group scopes were not preserved: %#v", got.Fields)
	}
}

func TestSendLogAtRedactsAuditFields(t *testing.T) {
	queue := &sinkQueue{name: "loki", queue: make(chan event, 1), logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	delivery := &Delivery{queues: []*sinkQueue{queue}, secrets: []string{"configured-token"}}
	when := time.Date(2026, 12, 2, 12, 30, 0, 0, time.UTC)
	delivery.SendLogAt("audit", "INFO", "audit configured-token", when, map[string]any{
		"audit_category": "users", "details": map[string]any{"password": "inline-secret", "note": "configured-token"},
	})
	record := <-queue.queue
	details, ok := record.Fields["details"].(map[string]any)
	if record.Time != when || record.Level != "INFO" || record.Message != "audit [REDACTED]" || record.Fields["category"] != "audit" || !ok || details["password"] != "[REDACTED]" || details["note"] != "[REDACTED]" {
		t.Fatalf("audit event was not sanitized or timestamped: %+v", record)
	}
}

func TestSendLogUsesCurrentUTCAndAddsCategory(t *testing.T) {
	queue := &sinkQueue{name: "loki", queue: make(chan event, 1), logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	delivery := &Delivery{queues: []*sinkQueue{queue}}
	delivery.SendLog("security", "warn", "key expired", map[string]any{"fingerprint": "0123"})
	record := <-queue.queue
	if record.Time.IsZero() || record.Time.Location() != time.UTC || record.Level != "WARN" || record.Message != "key expired" || record.Fields["category"] != "security" || record.Fields["fingerprint"] != "0123" {
		t.Fatalf("structured log event is incomplete: %+v", record)
	}
	if (*Delivery)(nil).DroppedEvents() != 0 {
		t.Fatal("nil delivery reported dropped events")
	}
}

func TestSendLogUsesUTCAndPreservesCallerFields(t *testing.T) {
	queue := &sinkQueue{name: "loki", queue: make(chan event, 1), logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	delivery := &Delivery{queues: []*sinkQueue{queue}}
	fields := map[string]any{"actor": "admin", "category": "original"}
	when := time.Date(2026, 12, 2, 7, 30, 0, 0, time.FixedZone("offset", -5*60*60))
	delivery.SendLogAt("audit", "warn", "changed setting", when, fields)
	record := <-queue.queue
	if record.Time.Location() != time.UTC || !record.Time.Equal(when) || record.Level != "WARN" || record.Fields["category"] != "audit" || record.Fields["actor"] != "admin" {
		t.Fatalf("structured log event was not normalized: %+v", record)
	}
	if fields["category"] != "original" {
		t.Fatalf("SendLogAt mutated caller fields: %#v", fields)
	}
	if got := (&Delivery{}).LokiStatus(); got.Enabled || got.State != "disabled" {
		t.Fatalf("disabled delivery status = %+v", got)
	}
	if got := (*Delivery)(nil).LokiStatus(); got.Enabled || got.State != "disabled" {
		t.Fatalf("nil delivery status = %+v", got)
	}
}

func TestSecretValuesIncludesNestedAndMapCredentials(t *testing.T) {
	settings := config.Default()
	settings.Server.Notifications.Email.SMTP.Password = "smtp-password"
	settings.Server.Metrics.Auth.Tokens = map[string]string{"prometheus": "metrics-token"}
	settings.Server.Logs.Remote.Loki.Auth.Username = "loki-user"
	settings.Database.URL = "postgres://db-user:db-password@database.example/test?authToken=db-token"
	secrets := SecretValues(settings)
	joined := strings.Join(secrets, "|")
	for _, expected := range []string{"smtp-password", "metrics-token", "loki-user", "db-user", "db-password", "db-token"} {
		if !strings.Contains(joined, expected) {
			t.Errorf("secret value %q was not collected: %v", expected, secrets)
		}
	}
}

func waitFor(t *testing.T, predicate func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if predicate() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition did not become true before timeout")
}
