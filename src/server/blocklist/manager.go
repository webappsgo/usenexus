package blocklist

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const (
	// DefaultSourceID is the always-enabled built-in FireHOL source.
	DefaultSourceID = "firehol_level1"
	// DefaultSourceURL is the authoritative FireHOL source URL.
	DefaultSourceURL = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"
	// MaxSourceBytes bounds downloaded and decompressed blocklist bodies.
	MaxSourceBytes = 64 << 20
	// MaxAge is the shared freshness limit for every blocklist source.
	MaxAge = 72 * time.Hour
)

// SourceStats describes update state and active rules for one source.
type SourceStats struct {
	ID          string     `json:"id"`
	Type        string     `json:"type"`
	Format      string     `json:"format"`
	URL         string     `json:"url"`
	Enabled     bool       `json:"enabled"`
	RuleCount   int        `json:"rule_count"`
	LastUpdated *time.Time `json:"last_updated,omitempty"`
	LastError   string     `json:"last_error"`
	FileSize    int64      `json:"file_size"`
	BuiltIn     bool       `json:"built_in"`
}

// Stats is the live aggregate blocklist status.
type Stats struct {
	Enabled       bool          `json:"enabled"`
	Action        string        `json:"action"`
	AutoUpdate    bool          `json:"auto_update"`
	TotalSources  int           `json:"total_sources"`
	ActiveSources int           `json:"active_sources"`
	TotalRules    int           `json:"total_rules"`
	BlockedToday  int           `json:"blocked_today"`
	LastUpdated   *time.Time    `json:"last_updated,omitempty"`
	Sources       []SourceStats `json:"sources"`
}

type parsedSource struct {
	prefixes []netip.Prefix
	domains  []string
	skipped  int
}
type blockedCounter struct {
	minute int64
	count  int
}

// Manager maintains last-known-good downloaded rules and enforces them on requests.
type Manager struct {
	operationMu sync.Mutex
	mu          sync.RWMutex
	dir         string
	settings    config.BlocklistsConfig
	trusted     []netip.Prefix
	client      *http.Client
	logger      *slog.Logger
	sources     map[string]SourceStats
	prefixes    map[netip.Prefix]string
	domains     map[string]string
	blocked     [1441]blockedCounter
}

// NewManager loads every available last-known-good file. Missing lists fail open and remain degraded.
func NewManager(dataDir string, settings config.BlocklistsConfig, trusted []netip.Prefix, logger *slog.Logger) (*Manager, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("blocklist data directory is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	dir := filepath.Join(dataDir, "security", "blocklists")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create blocklist directory: %w", err)
	}
	transport := &http.Transport{DialContext: safeDialContext, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second, IdleConnTimeout: 30 * time.Second}
	manager := &Manager{dir: dir, settings: settings, trusted: append([]netip.Prefix(nil), trusted...), logger: logger, sources: make(map[string]SourceStats), prefixes: make(map[netip.Prefix]string), domains: make(map[string]string), client: &http.Client{Timeout: 45 * time.Second, Transport: transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return errors.New("blocklist redirect must remain HTTPS")
		}
		if len(via) >= 5 {
			return errors.New("too many blocklist redirects")
		}
		return nil
	}}}
	if err := config.ValidateBlocklistSettings(settings); err != nil {
		return nil, err
	}
	manager.sources[DefaultSourceID] = SourceStats{ID: DefaultSourceID, Type: "ip", URL: DefaultSourceURL, Enabled: true, BuiltIn: true}
	for _, source := range settings.ExtraSources {
		manager.sources[source.ID] = SourceStats{ID: source.ID, Type: source.Type, Format: blocklistFormat(source.Format), URL: source.URL, Enabled: source.Enabled}
	}
	for id := range manager.sources {
		if err := manager.loadSaved(id); err != nil {
			manager.logger.Warn("blocklist unavailable; requests will fail open", "source", id, "error", err)
		}
	}
	return manager, nil
}

// Reconfigure applies validated settings while retaining the manager's usable parsed copies.
func (m *Manager) Reconfigure(settings config.BlocklistsConfig) error {
	if err := config.ValidateBlocklistSettings(settings); err != nil {
		return err
	}
	m.operationMu.Lock()
	defer m.operationMu.Unlock()
	m.mu.RLock()
	previous := m.sources
	m.mu.RUnlock()
	for _, source := range settings.ExtraSources {
		old, exists := previous[source.ID]
		if !exists || (old.Type == source.Type && blocklistFormat(old.Format) == blocklistFormat(source.Format)) {
			continue
		}
		file, err := os.Open(filepath.Join(m.dir, source.ID+".txt"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("open saved blocklist source %s: %w", source.ID, err)
		}
		_, parseErr := parseFormat(file, source.Type, blocklistFormat(source.Format), m.trusted)
		closeErr := file.Close()
		if parseErr != nil {
			return fmt.Errorf("revalidate saved blocklist source %s: %w", source.ID, parseErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close saved blocklist source %s: %w", source.ID, closeErr)
		}
	}
	m.mu.Lock()
	next := map[string]SourceStats{DefaultSourceID: {ID: DefaultSourceID, Type: "ip", URL: DefaultSourceURL, Enabled: true, BuiltIn: true}}
	for _, source := range settings.ExtraSources {
		stats := previous[source.ID]
		stats.ID, stats.Type, stats.Format, stats.URL, stats.Enabled = source.ID, source.Type, blocklistFormat(source.Format), source.URL, source.Enabled
		next[source.ID] = stats
	}
	for id := range previous {
		if _, exists := next[id]; !exists {
			for prefix, owner := range m.prefixes {
				if owner == id {
					delete(m.prefixes, prefix)
				}
			}
			for domain, owner := range m.domains {
				if owner == id {
					delete(m.domains, domain)
				}
			}
			for _, suffix := range []string{".txt", ".last_updated"} {
				if err := os.Remove(filepath.Join(m.dir, id+suffix)); err != nil && !errors.Is(err, os.ErrNotExist) {
					m.logger.Warn("remove deleted blocklist source data", "source", id, "error", err)
				}
			}
		}
	}
	for id, source := range next {
		if old, exists := previous[id]; exists && (old.Type != source.Type || old.Format != source.Format) {
			for prefix, owner := range m.prefixes {
				if owner == id {
					delete(m.prefixes, prefix)
				}
			}
			for domain, owner := range m.domains {
				if owner == id {
					delete(m.domains, domain)
				}
			}
			source.RuleCount = 0
			source.LastUpdated = nil
			source.LastError = ""
			next[id] = source
		}
	}
	m.sources, m.settings = next, settings
	m.mu.Unlock()
	for id := range next {
		if err := m.loadSaved(id); err != nil {
			m.logger.Warn("blocklist unavailable after configuration reload; requests will fail open", "source", id, "error", err)
		}
	}
	return nil
}

func (m *Manager) loadSaved(id string) (resultErr error) {
	m.mu.RLock()
	source, exists := m.sources[id]
	m.mu.RUnlock()
	if !exists {
		return fmt.Errorf("unknown blocklist source %q", id)
	}
	path := filepath.Join(m.dir, id+".txt")
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() {
		if err := file.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close saved blocklist: %w", err))
		}
	}()
	parsed, err := parseFormat(file, source.Type, source.Format, m.trusted)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		return err
	}
	updated, err := readUpdated(filepath.Join(m.dir, id+".last_updated"))
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	current, exists := m.sources[id]
	if !exists {
		return fmt.Errorf("blocklist source %q was removed during load", id)
	}
	if current.Type != source.Type {
		return fmt.Errorf("blocklist source %q changed type during load", id)
	}
	m.installLocked(id, parsed)
	stats := m.sources[id]
	stats.RuleCount = len(parsed.prefixes) + len(parsed.domains)
	stats.FileSize = info.Size()
	stats.LastUpdated = &updated
	stats.LastError = ""
	m.sources[id] = stats
	return nil
}

// Update downloads, validates, and atomically installs one source without disturbing its last good copy.
func (m *Manager) Update(ctx context.Context, id string) (resultErr error) {
	m.operationMu.Lock()
	defer m.operationMu.Unlock()
	m.mu.RLock()
	stats, ok := m.sources[id]
	m.mu.RUnlock()
	if !ok {
		return fmt.Errorf("unknown blocklist source %q", id)
	}
	if stats.BuiltIn && id != DefaultSourceID {
		return errors.New("invalid built-in blocklist")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, stats.URL, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept-Encoding", "identity")
	response, err := m.client.Do(request)
	if err != nil {
		return m.recordFailure(id, err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close blocklist response: %w", err))
		}
	}()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return m.recordFailure(id, fmt.Errorf("blocklist download returned HTTP %d", response.StatusCode))
	}
	if response.Request.URL.Scheme != "https" {
		return m.recordFailure(id, errors.New("blocklist response URL is not HTTPS"))
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxSourceBytes+1))
	if err != nil {
		return m.recordFailure(id, fmt.Errorf("read blocklist response: %w", err))
	}
	if len(body) == 0 || len(body) > MaxSourceBytes {
		return m.recordFailure(id, errors.New("blocklist response is empty or exceeds 64 MiB"))
	}
	if strings.EqualFold(response.Header.Get("Content-Encoding"), "gzip") || strings.HasSuffix(strings.ToLower(response.Request.URL.Path), ".gz") || bytes.HasPrefix(body, []byte{0x1f, 0x8b}) {
		reader, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return m.recordFailure(id, fmt.Errorf("open compressed blocklist: %w", err))
		}
		expanded, readErr := io.ReadAll(io.LimitReader(reader, MaxSourceBytes+1))
		closeErr := reader.Close()
		if readErr != nil {
			return m.recordFailure(id, fmt.Errorf("decompress blocklist: %w", readErr))
		}
		if closeErr != nil {
			return m.recordFailure(id, fmt.Errorf("close compressed blocklist: %w", closeErr))
		}
		if len(expanded) == 0 || len(expanded) > MaxSourceBytes {
			return m.recordFailure(id, errors.New("decompressed blocklist is empty or exceeds 64 MiB"))
		}
		body = expanded
	}
	parsed, err := parseFormat(bytes.NewReader(body), stats.Type, stats.Format, m.trusted)
	if err != nil {
		return m.recordFailure(id, err)
	}
	previousBody, previousErr := os.ReadFile(filepath.Join(m.dir, id+".txt"))
	if previousErr != nil && !errors.Is(previousErr, os.ErrNotExist) {
		return m.recordFailure(id, fmt.Errorf("read previous blocklist: %w", previousErr))
	}
	tmp, err := os.CreateTemp(m.dir, "."+id+"-*.tmp")
	if err != nil {
		return m.recordFailure(id, fmt.Errorf("create blocklist update: %w", err))
	}
	tmpName := tmp.Name()
	defer func() {
		if err := os.Remove(tmpName); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove temporary blocklist: %w", err))
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return m.recordFailure(id, err)
	}
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return m.recordFailure(id, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return m.recordFailure(id, err)
	}
	if err := tmp.Close(); err != nil {
		return m.recordFailure(id, err)
	}
	dataPath := filepath.Join(m.dir, id+".txt")
	if err := os.Rename(tmpName, dataPath); err != nil {
		return m.recordFailure(id, fmt.Errorf("install blocklist: %w", err))
	}
	now := time.Now().UTC()
	if err := atomicWrite(filepath.Join(m.dir, id+".last_updated"), []byte(now.Format(time.RFC3339)+"\n"), 0600); err != nil {
		if previousErr == nil {
			if restoreErr := atomicWrite(dataPath, previousBody, 0600); restoreErr != nil {
				m.logger.Error("restore prior blocklist after timestamp write failure", "source", id, "error", restoreErr)
			}
		} else if removeErr := os.Remove(dataPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			m.logger.Error("remove failed first blocklist update", "source", id, "error", removeErr)
		}
		return m.recordFailure(id, fmt.Errorf("save blocklist update time: %w", err))
	}
	m.mu.Lock()
	m.installLocked(id, parsed)
	stats = m.sources[id]
	stats.RuleCount = len(parsed.prefixes) + len(parsed.domains)
	stats.FileSize = int64(len(body))
	stats.LastUpdated = &now
	stats.LastError = ""
	m.sources[id] = stats
	m.mu.Unlock()
	if parsed.skipped > 0 {
		m.logger.Warn("invalid or unsafe blocklist entries skipped", "source", id, "count", parsed.skipped)
	}
	return nil
}

// UpdateAll refreshes every enabled source and returns combined source failures.
func (m *Manager) UpdateAll(ctx context.Context) error {
	m.mu.RLock()
	ids := make([]string, 0, len(m.sources))
	for id, source := range m.sources {
		if source.Enabled {
			ids = append(ids, id)
		}
	}
	m.mu.RUnlock()
	sort.Strings(ids)
	var failures []error
	for _, id := range ids {
		if err := m.Update(ctx, id); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", id, err))
		}
	}
	return errors.Join(failures...)
}

// UpdateMissing performs the first-run fetch for enabled sources with no usable copy.
func (m *Manager) UpdateMissing(ctx context.Context) error {
	m.mu.RLock()
	ids := make([]string, 0)
	for id, source := range m.sources {
		if source.Enabled && source.RuleCount == 0 {
			ids = append(ids, id)
		}
	}
	m.mu.RUnlock()
	sort.Strings(ids)
	var failures []error
	for _, id := range ids {
		if err := m.Update(ctx, id); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", id, err))
		}
	}
	return errors.Join(failures...)
}

func (m *Manager) recordFailure(id string, err error) error {
	m.mu.Lock()
	stats := m.sources[id]
	stats.LastError = err.Error()
	m.sources[id] = stats
	m.mu.Unlock()
	m.logger.Warn("blocklist update failed; keeping last good copy", "source", id, "error", err)
	return err
}

func (m *Manager) installLocked(id string, parsed parsedSource) {
	for prefix, owner := range m.prefixes {
		if owner == id {
			delete(m.prefixes, prefix)
		}
	}
	for domain, owner := range m.domains {
		if owner == id {
			delete(m.domains, domain)
		}
	}
	for _, prefix := range parsed.prefixes {
		m.prefixes[prefix] = id
	}
	for _, domain := range parsed.domains {
		m.domains[domain] = id
	}
}

// Stats returns a snapshot of current source status.
func (m *Manager) Stats() Stats {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := Stats{Enabled: m.settings.Enabled, Action: m.settings.Action, AutoUpdate: m.settings.AutoUpdate, BlockedToday: m.blockedTodayLocked()}
	for _, source := range m.sources {
		out.TotalSources++
		if source.Enabled {
			out.ActiveSources++
		}
		out.TotalRules += source.RuleCount
		if source.LastUpdated != nil && (out.LastUpdated == nil || source.LastUpdated.After(*out.LastUpdated)) {
			t := *source.LastUpdated
			out.LastUpdated = &t
		}
		out.Sources = append(out.Sources, source)
	}
	sort.Slice(out.Sources, func(i, j int) bool {
		if out.Sources[i].BuiltIn {
			return true
		}
		if out.Sources[j].BuiltIn {
			return false
		}
		return out.Sources[i].ID < out.Sources[j].ID
	})
	return out
}

func (m *Manager) blockedTodayLocked() int {
	cutoff := (time.Now().UTC().Add(-24 * time.Hour)).Unix() / 60
	n := 0
	for _, bucket := range m.blocked {
		if bucket.count > 0 && bucket.minute >= cutoff {
			n += bucket.count
		}
	}
	return n
}

// CheckIP returns the matching source IDs and one matching prefix.
func (m *Manager) CheckIP(ip netip.Addr) ([]string, string) {
	ip = ip.Unmap()
	m.mu.RLock()
	defer m.mu.RUnlock()
	var ids []string
	matched := ""
	for prefix, id := range m.prefixes {
		if prefix.Contains(ip) {
			ids = append(ids, id)
			if matched == "" {
				matched = prefix.String()
			}
		}
	}
	sort.Strings(ids)
	return ids, matched
}

// CheckDomain returns sources that match a normalized domain.
func (m *Manager) CheckDomain(domain string) []string {
	normalized, ok := normalizeDomain(domain)
	if !ok {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var ids []string
	for rule, id := range m.domains {
		if domainMatches(rule, normalized) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

func (m *Manager) recordBlocked() {
	m.mu.Lock()
	defer m.mu.Unlock()
	minute := time.Now().UTC().Unix() / 60
	index := int(minute % int64(len(m.blocked)))
	bucket := &m.blocked[index]
	if bucket.minute != minute {
		bucket.minute = minute
		bucket.count = 0
	}
	bucket.count++
}

// Middleware enforces IP and submitted-domain rules. The caller supplies resolved client identity and allowlist/Tor decisions.
func (m *Manager) Middleware(clientIP func(*http.Request) string, allowlisted func(*http.Request, netip.Addr) bool, skip func(*http.Request) bool, translate ...func(*http.Request, string) string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			m.mu.RLock()
			enabled, settings := m.settings.Enabled, m.settings
			m.mu.RUnlock()
			if !enabled || (skip != nil && skip(r)) {
				next.ServeHTTP(w, r)
				return
			}
			if clientIP != nil {
				if ip, err := netip.ParseAddr(clientIP(r)); err == nil {
					ip = ip.Unmap()
					if allowlisted != nil && allowlisted(r, ip) {
						next.ServeHTTP(w, r)
						return
					}
					ids, rng := m.CheckIP(ip)
					if len(ids) > 0 {
						m.recordBlocked()
						m.reject(w, r, settings, "ip", strings.Join(ids, ","), ip.String(), rng, translatedForbidden(r, translate))
						return
					}
				}
			}
			if domain, ids := m.requestDomainMatch(r); len(ids) > 0 {
				m.recordBlocked()
				m.reject(w, r, settings, "domain", strings.Join(ids, ","), domain, "", translatedForbidden(r, translate))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (m *Manager) requestDomainMatch(r *http.Request) (string, []string) {
	origin := r.Header.Get("Origin")
	if origin == "" {
		origin = r.Header.Get("Referer")
	}
	if origin != "" {
		if parsed, err := url.Parse(origin); err == nil {
			host := parsed.Hostname()
			if ids := m.CheckDomain(host); len(ids) > 0 {
				return host, ids
			}
		}
	}
	for _, values := range r.URL.Query() {
		for _, value := range values {
			if domain, ids := m.matchSubmittedValue(value); len(ids) > 0 {
				return domain, ids
			}
		}
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return "", nil
	}
	if contentType != "application/x-www-form-urlencoded" && contentType != "application/json" && contentType != "multipart/form-data" {
		return "", nil
	}
	const maxBody = 10 << 20
	if r.ContentLength > maxBody {
		return "", nil
	}
	body, readErr := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), r.Body))
	if readErr != nil || len(body) > maxBody {
		return "", nil
	}
	values := make([]string, 0)
	switch contentType {
	case "application/x-www-form-urlencoded":
		parsed, err := url.ParseQuery(string(body))
		if err == nil {
			for _, items := range parsed {
				values = append(values, items...)
			}
		}
	case "application/json":
		var value any
		if json.Unmarshal(body, &value) == nil {
			collectStrings(value, &values)
		}
	case "multipart/form-data":
		_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err == nil {
			reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
			for {
				part, err := reader.NextPart()
				if err != nil {
					break
				}
				if strings.HasPrefix(part.Header.Get("Content-Type"), "text/") || part.Header.Get("Content-Type") == "" {
					data, _ := io.ReadAll(io.LimitReader(part, 1<<20))
					values = append(values, string(data))
				}
				_ = part.Close()
			}
		}
	}
	for _, value := range values {
		if domain, ids := m.matchSubmittedValue(value); len(ids) > 0 {
			return domain, ids
		}
	}
	return "", nil
}

func collectStrings(value any, out *[]string) {
	switch typed := value.(type) {
	case string:
		*out = append(*out, typed)
	case []any:
		for _, item := range typed {
			collectStrings(item, out)
		}
	case map[string]any:
		for _, item := range typed {
			collectStrings(item, out)
		}
	}
}

func (m *Manager) matchSubmittedValue(value string) (string, []string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if address, err := mail.ParseAddress(value); err == nil {
		if at := strings.LastIndex(address.Address, "@"); at >= 0 {
			domain := address.Address[at+1:]
			if ids := m.CheckDomain(domain); len(ids) > 0 {
				return domain, ids
			}
		}
	}
	parsed, err := url.Parse(value)
	if err == nil && parsed.Scheme != "" && parsed.Hostname() != "" {
		domain := parsed.Hostname()
		if ids := m.CheckDomain(domain); len(ids) > 0 {
			return domain, ids
		}
	}
	return "", nil
}

func (m *Manager) reject(w http.ResponseWriter, r *http.Request, settings config.BlocklistsConfig, kind, list, value, matched, fallback string) {
	if settings.LogBlocked {
		m.logger.Warn("request blocked by blocklist", "kind", kind, "source", list, "value", value, "path", r.URL.Path)
	}
	if settings.Action == "drop" {
		if hijacker, ok := w.(http.Hijacker); ok {
			conn, _, err := hijacker.Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		}
	}
	message := settings.RejectMessage
	if message == "" {
		message = fallback
	}
	if message == "" {
		message = "Forbidden"
	}
	http.Error(w, message, http.StatusForbidden)
}

func translatedForbidden(r *http.Request, translate []func(*http.Request, string) string) string {
	if len(translate) > 0 && translate[0] != nil {
		return translate[0](r, "errors.forbidden")
	}
	return ""
}

// Health reports the per-source freshness state for the health registry.
func (m *Manager) Health() map[string]string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := time.Now().UTC()
	checks := make(map[string]string, len(m.sources))
	if !m.settings.Enabled {
		return checks
	}
	for id, stats := range m.sources {
		health := "degraded"
		if stats.LastUpdated != nil && now.Sub(*stats.LastUpdated) <= MaxAge && stats.RuleCount > 0 && stats.LastError == "" {
			health = "ok"
		}
		checks["blocklist_"+id] = health
	}
	return checks
}

func readUpdated(path string) (time.Time, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
}

func atomicWrite(path string, data []byte, mode os.FileMode) (resultErr error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".blocklist-meta-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() {
		if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove temporary blocklist metadata: %w", err))
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func parse(reader io.Reader, kind string, trusted []netip.Prefix) (parsedSource, error) {
	return parseFormat(reader, kind, "auto", trusted)
}

func blocklistFormat(format string) string {
	if format == "" {
		return "auto"
	}
	return format
}

func parseFormat(reader io.Reader, kind, format string, trusted []netip.Prefix) (parsedSource, error) {
	var result parsedSource
	seenPrefix := map[netip.Prefix]struct{}{}
	seenDomain := map[string]struct{}{}
	scanner := bufio.NewScanner(io.LimitReader(reader, MaxSourceBytes+1))
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if i := strings.IndexAny(line, " \t;"); i >= 0 {
			if format == "hosts" && kind == "ip" {
				if _, err := netip.ParseAddr(line[:i]); err != nil {
					result.skipped++
					continue
				}
			}
			line = line[:i]
		}
		if line == "" {
			continue
		}
		switch kind {
		case "ip":
			var prefix netip.Prefix
			var err error
			if format == "cidr" && !strings.Contains(line, "/") {
				err = errors.New("CIDR entry required")
			}
			if format == "plain" && strings.Contains(line, "/") {
				err = errors.New("plain IP entry required")
			}
			if err != nil {
				result.skipped++
				continue
			}
			if strings.Contains(line, "/") {
				prefix, err = netip.ParsePrefix(line)
				if err == nil {
					prefix = prefix.Masked()
				}
			} else {
				var ip netip.Addr
				ip, err = netip.ParseAddr(line)
				if err == nil {
					ip = ip.Unmap()
					prefix = netip.PrefixFrom(ip, ip.BitLen())
				}
			}
			if err != nil {
				result.skipped++
				continue
			}
			if prefix.Addr().Is4In6() {
				bits := prefix.Bits() - 96
				if bits < 0 {
					bits = 0
				}
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), bits)
			}
			if unsafePrefix(prefix, trusted) {
				result.skipped++
				continue
			}
			if _, exists := seenPrefix[prefix]; !exists {
				seenPrefix[prefix] = struct{}{}
				result.prefixes = append(result.prefixes, prefix)
			}
		case "domain":
			domain, ok := normalizeDomain(line)
			if !ok {
				result.skipped++
				continue
			}
			if strings.HasPrefix(domain, "*.") {
				suffix := strings.TrimPrefix(domain, "*.")
				if _, err := publicsuffix.EffectiveTLDPlusOne(suffix); err != nil {
					result.skipped++
					continue
				}
			}
			if _, exists := seenDomain[domain]; !exists {
				seenDomain[domain] = struct{}{}
				result.domains = append(result.domains, domain)
			}
		default:
			return parsedSource{}, errors.New("blocklist source has an unsupported type")
		}
	}
	if err := scanner.Err(); err != nil {
		return parsedSource{}, fmt.Errorf("read blocklist: %w", err)
	}
	if len(result.prefixes)+len(result.domains) == 0 {
		return parsedSource{}, errors.New("blocklist contains no valid entries")
	}
	return result, nil
}

func unsafePrefix(candidate netip.Prefix, trusted []netip.Prefix) bool {
	unsafe := []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10"}
	for _, value := range unsafe {
		if candidate.Overlaps(netip.MustParsePrefix(value)) {
			return true
		}
	}
	for _, prefix := range trusted {
		if candidate.Overlaps(prefix) {
			return true
		}
	}
	return false
}

func normalizeDomain(value string) (string, bool) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		return "", false
	}
	wildcard := strings.HasPrefix(value, "*.")
	if wildcard {
		value = strings.TrimPrefix(value, "*.")
	}
	if parsed, err := url.Parse("//" + value); err == nil && parsed.Hostname() != "" {
		value = parsed.Hostname()
	}
	value = strings.TrimSuffix(value, ".")
	if net.ParseIP(value) != nil {
		return "", false
	}
	ascii, err := idna.Lookup.ToASCII(value)
	if err != nil || ascii == "" || strings.Contains(ascii, "/") {
		return "", false
	}
	if wildcard {
		return "*." + ascii, true
	}
	return ascii, true
}

func domainMatches(rule, domain string) bool {
	if rule == domain {
		return true
	}
	if strings.HasPrefix(rule, "*.") {
		suffix := strings.TrimPrefix(rule, "*.")
		return strings.HasSuffix(domain, "."+suffix)
	}
	return false
}

func safeDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ips := []net.IPAddr{}
	if ip := net.ParseIP(host); ip != nil {
		ips = append(ips, net.IPAddr{IP: ip})
	} else {
		ips, err = net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("blocklist host did not resolve")
	}
	for _, candidate := range ips {
		addr, ok := netip.AddrFromSlice(candidate.IP)
		if !ok {
			return nil, errors.New("invalid blocklist host address")
		}
		addr = addr.Unmap()
		if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast() || (addr.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(addr)) {
			return nil, errors.New("blocklist URL resolves to a non-public address")
		}
	}
	var lastErr error
	for _, candidate := range ips {
		connection, dialErr := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, net.JoinHostPort(candidate.IP.String(), port))
		if dialErr == nil {
			return connection, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}
