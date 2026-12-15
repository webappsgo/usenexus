package blocklist

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
)

func TestParseSkipsInvalidAndUnsafeIPEntries(t *testing.T) {
	parsed, err := parse(strings.NewReader("# header\n203.0.113.8\n10.1.2.3\nnot-an-ip\n198.51.100.0/24 description\n"), "ip", nil)
	if err != nil {
		t.Fatalf("parse returned error: %v", err)
	}
	if len(parsed.prefixes) != 2 || parsed.skipped != 2 {
		t.Fatalf("got %d prefixes and %d skipped entries", len(parsed.prefixes), parsed.skipped)
	}
}

func TestParseRejectsMappedPrefixBroaderThanIPv4(t *testing.T) {
	parsed, err := parse(strings.NewReader("::ffff:0:0/80\n"), "ip", nil)
	if err == nil || len(parsed.prefixes) != 0 {
		t.Fatalf("broad mapped prefix should be discarded, got %+v, %v", parsed, err)
	}
}

func TestParseSkipsPublicSuffixWildcards(t *testing.T) {
	parsed, err := parse(strings.NewReader("*.com\n*.example.com\n"), "domain", nil)
	if err != nil {
		t.Fatalf("parse returned error: %v", err)
	}
	if len(parsed.domains) != 1 || parsed.domains[0] != "*.example.com" || parsed.skipped != 1 {
		t.Fatalf("unexpected parsed domain rules: %+v", parsed)
	}
}

func TestParseFormatRequiresCIDRForCIDRSource(t *testing.T) {
	parsed, err := parseFormat(strings.NewReader("203.0.113.8\n203.0.113.0/24\n"), "ip", "cidr", nil)
	if err != nil || len(parsed.prefixes) != 1 || parsed.skipped != 1 {
		t.Fatalf("unexpected CIDR parsing result: %+v, %v", parsed, err)
	}
}

func TestParseFormatAcceptsHostsLayout(t *testing.T) {
	parsed, err := parseFormat(strings.NewReader("203.0.113.8 example.test\n"), "ip", "hosts", nil)
	if err != nil || len(parsed.prefixes) != 1 {
		t.Fatalf("unexpected hosts parsing result: %+v, %v", parsed, err)
	}
}

func TestDomainMatchingUsesURLTargetsButNotHost(t *testing.T) {
	manager := &Manager{domains: map[string]string{"blocked.example": "source", "*.blocked.example": "source"}}
	request := httptest.NewRequest("POST", "https://service.example/submit?target=https%3A%2F%2Fsub.blocked.example%2F", strings.NewReader(`{"email":"user@blocked.example"}`))
	request.Host = "blocked.example"
	request.Header.Set("Content-Type", "application/json")
	matched, sources := manager.requestDomainMatch(request)
	if matched != "sub.blocked.example" || len(sources) != 1 || sources[0] != "source" {
		t.Fatalf("got matched domain %q from %v", matched, sources)
	}
	if request.Body == nil {
		t.Fatal("request body was not restored")
	}
}

func TestUnsafePrefixDropsTrustedOverlap(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	if !unsafePrefix(netip.MustParsePrefix("203.0.113.64/26"), trusted) {
		t.Fatal("prefix overlapping a trusted proxy range was retained")
	}
}

func TestBlockedTodayUsesBoundedMinuteBuckets(t *testing.T) {
	manager := &Manager{}
	for i := 0; i < 10000; i++ {
		manager.recordBlocked()
	}
	if got := manager.Stats().BlockedToday; got != 10000 {
		t.Fatalf("blocked today = %d, want 10000", got)
	}
	if len(manager.blocked) != 1441 {
		t.Fatalf("blocked counter storage has %d buckets, want 1441", len(manager.blocked))
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (fn roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func TestReconfigureWaitsForActiveUpdateBeforeRemovingSource(t *testing.T) {
	directory := t.TempDir()
	settings := config.BlocklistsConfig{Enabled: true, AutoUpdate: true, Action: "reject", ExtraSources: []config.BlocklistSource{{ID: "test_list", Type: "ip", URL: "https://lists.example.test/list", Enabled: true}}}
	manager, err := NewManager(directory, settings, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}

	entered, release := make(chan struct{}), make(chan struct{})
	manager.client = &http.Client{Transport: roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		close(entered)
		<-release
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("203.0.113.8\n")), Request: request}, nil
	})}
	updateDone := make(chan error, 1)
	go func() { updateDone <- manager.Update(context.Background(), "test_list") }()
	<-entered
	reconfigured := make(chan error, 1)
	started := make(chan struct{})
	go func() {
		close(started)
		reconfigured <- manager.Reconfigure(config.BlocklistsConfig{Enabled: true, AutoUpdate: true, Action: "reject"})
	}()
	<-started
	select {
	case err := <-reconfigured:
		if err != nil {
			t.Errorf("reconfigure failed: %v", err)
		}
		t.Fatal("reconfigure completed while source update was still in flight")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-updateDone; err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if err := <-reconfigured; err != nil {
		t.Fatalf("reconfigure failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(directory, "security", "blocklists", "test_list.txt")); !os.IsNotExist(err) {
		t.Fatalf("removed source data remains: %v", err)
	}
	if matches, _ := manager.CheckIP(netip.MustParseAddr("203.0.113.8")); len(matches) != 0 {
		t.Fatalf("removed source rules remain active: %v", matches)
	}
}

func TestReconfigureRejectsInvalidFormatChangeAndKeepsRules(t *testing.T) {
	directory := t.TempDir()
	settings := config.BlocklistsConfig{Action: "reject", ExtraSources: []config.BlocklistSource{{ID: "format_list", Type: "ip", URL: "https://lists.example.test/list", Format: "cidr", Enabled: true}}}
	manager, err := NewManager(directory, settings, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "security", "blocklists", "format_list.txt")
	if err := os.WriteFile(path, []byte("203.0.113.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	updatedAt := path[:len(path)-len(".txt")] + ".last_updated"
	if err := os.WriteFile(updatedAt, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := manager.loadSaved("format_list"); err != nil {
		t.Fatal(err)
	}
	updated := settings
	updated.ExtraSources = []config.BlocklistSource{{ID: "format_list", Type: "ip", URL: "https://lists.example.test/list", Format: "plain", Enabled: true}}
	if err := manager.Reconfigure(updated); err == nil {
		t.Fatal("format change accepted a saved list with no valid plain entries")
	}
	if matches, _ := manager.CheckIP(netip.MustParseAddr("203.0.113.8")); len(matches) != 1 || matches[0] != "format_list" {
		t.Fatalf("prior rules were not retained after rejected format change: %v", matches)
	}
}

func TestMiddlewareAllowlistSkipAndDomainRejection(t *testing.T) {
	manager := &Manager{
		settings: config.BlocklistsConfig{Enabled: true, Action: "reject"},
		logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		domains:  map[string]string{"blocked.example": "domains"},
	}
	handler := manager.Middleware(func(*http.Request) string { return "203.0.113.8" }, nil, nil, func(_ *http.Request, key string) string {
		if key == "errors.forbidden" {
			return "translated"
		}
		return ""
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))

	request := httptest.NewRequest(http.MethodPost, "https://service.example/submit", strings.NewReader(`{"email":"person@blocked.example"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "translated") {
		t.Fatalf("domain request response = %d %q", response.Code, response.Body.String())
	}
	if got := manager.Stats().BlockedToday; got != 1 {
		t.Fatalf("blocked counter = %d, want 1", got)
	}

	allowlisted := manager.Middleware(func(*http.Request) string { return "203.0.113.8" }, func(*http.Request, netip.Addr) bool { return true }, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	response = httptest.NewRecorder()
	allowlisted.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://service.example/", nil))
	if response.Code != http.StatusNoContent {
		t.Fatalf("allowlisted response = %d", response.Code)
	}

	skipped := manager.Middleware(nil, nil, func(*http.Request) bool { return true })(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	response = httptest.NewRecorder()
	skipped.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://service.example/", nil))
	if response.Code != http.StatusNoContent {
		t.Fatalf("skipped response = %d", response.Code)
	}

	manager.settings.Enabled = false
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "https://service.example/submit", strings.NewReader(`{"email":"person@blocked.example"}`)))
	if response.Code != http.StatusNoContent {
		t.Fatalf("disabled blocklist response = %d", response.Code)
	}
}

func TestBlocklistHealthFreshnessAndDisabled(t *testing.T) {
	now := time.Now().UTC()
	manager := &Manager{settings: config.BlocklistsConfig{Enabled: true}, sources: map[string]SourceStats{
		"fresh":  {ID: "fresh", RuleCount: 1, LastUpdated: &now},
		"stale":  {ID: "stale", RuleCount: 1, LastUpdated: ptrTime(now.Add(-MaxAge - time.Second))},
		"failed": {ID: "failed", RuleCount: 1, LastUpdated: &now, LastError: "network"},
		"empty":  {ID: "empty"},
	}}
	got := manager.Health()
	if got["blocklist_fresh"] != "ok" || got["blocklist_stale"] != "degraded" || got["blocklist_failed"] != "degraded" || got["blocklist_empty"] != "degraded" {
		t.Fatalf("unexpected blocklist health: %#v", got)
	}
	manager.settings.Enabled = false
	if got := manager.Health(); len(got) != 0 {
		t.Fatalf("disabled blocklists exposed health: %#v", got)
	}
}

func ptrTime(value time.Time) *time.Time { return &value }

func TestSafeDialContextRejectsNonPublicAddress(t *testing.T) {
	_, err := safeDialContext(context.Background(), "tcp", "127.0.0.1:443")
	if err == nil || !strings.Contains(err.Error(), "non-public") {
		t.Fatalf("private address error = %v", err)
	}
	if _, err := safeDialContext(context.Background(), "tcp", "malformed"); err == nil {
		t.Fatal("malformed address was accepted")
	}
}

func TestReadUpdatedParsesRFC3339AndRejectsInvalidMarker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updated")
	want := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	if err := os.WriteFile(path, []byte(want.Format(time.RFC3339)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readUpdated(path)
	if err != nil || !got.Equal(want) {
		t.Fatalf("readUpdated = %v, %v; want %v", got, err, want)
	}
	if err := os.WriteFile(path, []byte("not-a-time\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readUpdated(path); err == nil {
		t.Fatal("invalid freshness marker was accepted")
	}
}
