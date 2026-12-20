package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestDefaultConfigValidates(t *testing.T) {
	cfg := Default()
	if cfg.Debug != DefaultDebugConfig() {
		t.Fatalf("unexpected debug defaults: %+v", cfg.Debug)
	}
	if !cfg.Server.Notifications.Email.Events["welcome"] || cfg.Server.Notifications.Email.Events["update_available"] || !cfg.Server.Notifications.Email.Events["backup_failed"] {
		t.Fatalf("unexpected notification email event defaults: %+v", cfg.Server.Notifications.Email.Events)
	}
	if cfg.Server.Session.Admin.CookieName != "admin_session" || cfg.Server.Session.Admin.MaxAge != "30d" || cfg.Server.Session.Admin.IdleTimeout != "24h" || cfg.Server.Session.User.CookieName != "user_session" || cfg.Server.Session.User.MaxAge != "7d" || cfg.Server.Session.User.IdleTimeout != "24h" || !cfg.Server.Session.ExtendOnActivity || cfg.Server.Session.Secure != "auto" || !cfg.Server.Session.HTTPOnly || cfg.Server.Session.SameSite != "strict" {
		t.Fatalf("unexpected session defaults: %+v", cfg.Server.Session)
	}
	if cfg.Server.Cache.Type != "memory" || cfg.Server.Cache.Host != "localhost" || cfg.Server.Cache.Port != 6379 || cfg.Server.Cache.TLS != nil || cfg.Server.Cache.TLSSkipVerify != nil || cfg.Server.Cache.PoolSize != 10 || cfg.Server.Cache.MinIdle != 2 || cfg.Server.Cache.Timeout != "5s" || cfg.Server.Cache.Prefix != "usenexus:" || cfg.Server.Cache.TTL != "1h" || cfg.Server.Cache.Cluster || len(cfg.Server.Cache.ClusterNodes) != 0 {
		t.Fatalf("unexpected cache defaults: %+v", cfg.Server.Cache)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default configuration is invalid: %v", err)
	}
	if !cfg.NNTP.AuthRequiredForPost {
		t.Fatal("NNTP posting must require authentication by default")
	}
	if cfg.SMTPIn.Port != 25 || cfg.SMTPIn.MaxMessageSize != 10<<20 || cfg.SMTPIn.MaxRecipients != 50 || cfg.SMTPIn.MaxConnections != 256 {
		t.Fatalf("unexpected inbound SMTP defaults: %+v", cfg.SMTPIn)
	}
	if cfg.SMTPIn.RequireSTARTTLS || cfg.SMTPIn.AuthEnabled || cfg.SMTPIn.RequireAuth {
		t.Fatalf("inbound SMTP security flags must be disabled by default: %+v", cfg.SMTPIn)
	}
	if cfg.Users.PasswordResetTTL != "1h" {
		t.Fatalf("unexpected password reset TTL default: %q", cfg.Users.PasswordResetTTL)
	}
	if cfg.Users.Registration.EmailVerifyTTL != "48h" {
		t.Fatalf("unexpected email verification TTL default: %q", cfg.Users.Registration.EmailVerifyTTL)
	}
	if cfg.Auth.PartialSessionTTL != "5m" {
		t.Fatalf("unexpected partial-session TTL default: %q", cfg.Auth.PartialSessionTTL)
	}
	if cfg.Server.SEO.Feed.MaxItems != 50 || cfg.Server.SEO.Feed.Title != "" {
		t.Fatalf("unexpected feed defaults: %+v", cfg.Server.SEO.Feed)
	}
	if cfg.Server.Tor.MaxCircuits != 32 || cfg.Server.Tor.VirtualPort != 80 || !cfg.Server.Tor.AllowUserPreference {
		t.Fatalf("unexpected Tor defaults: %+v", cfg.Server.Tor)
	}
	if cfg.Server.I2P.SAMAddress != "127.0.0.1:7656" || cfg.Server.I2P.VirtualPort != 80 || cfg.Server.I2P.SignatureType != 7 {
		t.Fatalf("unexpected I2P defaults: %+v", cfg.Server.I2P)
	}
	if cfg.Server.RateLimit.Read != (RateLimitClassConfig{Requests: 120, Window: 60}) || cfg.Server.RateLimit.Write != (RateLimitClassConfig{Requests: 10, Window: 60}) || cfg.Server.RateLimit.GlobalBurst != 240 || cfg.Server.RateLimit.Auth.PasswordReset.Requests != 3 {
		t.Fatalf("unexpected rate limit defaults: %+v", cfg.Server.RateLimit)
	}
	if !cfg.Server.Metrics.Enabled || !cfg.Server.Metrics.Root.Enabled || cfg.Server.Metrics.Auth.AllowUnauthenticated {
		t.Fatalf("metrics must default enabled with authenticated access: %+v", cfg.Server.Metrics)
	}
	if !cfg.Server.GeoIP.Enabled || len(cfg.Server.GeoIP.DenyCountries) != 0 || len(cfg.Server.GeoIP.AllowCountries) != 0 || len(cfg.Server.GeoIP.Presets) != 0 {
		t.Fatalf("GeoIP must default enabled without country blocking or presets: %+v", cfg.Server.GeoIP)
	}
	if cfg.Scheduler.Timezone != "America/New_York" || cfg.Scheduler.CatchUpWindow != "1h" || cfg.Scheduler.Tasks["session_cleanup"].Schedule != "@every 15m" || cfg.Scheduler.Tasks["healthcheck_self"].Schedule != "@every 5m" || cfg.Scheduler.Tasks["custom_domain_verification"].Schedule != "*/15 * * * *" || cfg.Scheduler.Tasks["custom_domain_ssl_renewal"].Schedule != "0 4 * * *" || cfg.Scheduler.Tasks["custom_domain_cleanup"].Schedule != "0 5 * * *" || cfg.Scheduler.Tasks["database_check"].Schedule != "@every 1m" || cfg.Scheduler.Tasks["disk_check"].Schedule != "@every 5m" {
		t.Fatalf("unexpected scheduler defaults: %+v", cfg.Scheduler)
	}
	cfg.SMTPIn.Port = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("disabled inbound SMTP listener is invalid: %v", err)
	}
	cfg.SMTPIn.Port = 25
	cfg.Server.SEO.Feed.MaxItems = 201
	if err := cfg.Validate(); err == nil {
		t.Fatal("feed item limit above the configured maximum was accepted")
	}
	cfg.Server.SEO.Feed.MaxItems = 50
	cfg.Server.SEO.Feed.Title = strings.Repeat("x", 141)
	if err := cfg.Validate(); err == nil {
		t.Fatal("feed title above the configured maximum was accepted")
	}
	cfg.Server.SEO.Feed.Title = ""
	cfg.Server.RateLimit.Write.Requests = 0
	if err := cfg.Validate(); err == nil {
		t.Fatal("zero write request limit was accepted")
	}
	cfg.Server.RateLimit = DefaultRateLimitConfig()
	cfg.NNTP.Mode = "invalid"
	if err := cfg.Validate(); err == nil {
		t.Fatal("invalid NNTP mode was accepted")
	}
}

func TestLoadNormalizesInvalidDebugSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("debug:\n  max_body_log_size: invalid\n  block_profile_rate: -1\n  mutex_profile_fraction: 100001\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Debug != DefaultDebugConfig() {
		t.Fatalf("invalid debug values did not fall back independently: %+v", cfg.Debug)
	}
}

func TestLoadBoundsDebugBodyLogSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("debug:\n  max_body_log_size: 20MB\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Debug.MaxBodyLogSize != "10KB" || !strings.Contains(strings.Join(cfg.Warnings, "\n"), "excessive debug.max_body_log_size") {
		t.Fatalf("excessive body log limit was not bounded with a warning: value=%q warnings=%v", cfg.Debug.MaxBodyLogSize, cfg.Warnings)
	}
}

func TestNormalizeWebIgnoresInvalidAccentWithWarning(t *testing.T) {
	cfg := Default()
	cfg.Web.UI.Accent = "blue"
	cfg.normalizeWeb()
	if cfg.Web.UI.Accent != "" {
		t.Fatalf("invalid accent was retained: %q", cfg.Web.UI.Accent)
	}
	if !strings.Contains(strings.Join(cfg.Warnings, "\n"), "invalid web.ui.accent") {
		t.Fatalf("invalid accent warning missing: %#v", cfg.Warnings)
	}
}

func TestDefaultSchedulerIncludesArticleExpiryTask(t *testing.T) {
	settings, exists := Default().Scheduler.Tasks["article_expiry"]
	if !exists || !settings.Enabled || settings.Schedule != "0 1 * * *" {
		t.Fatalf("article expiry scheduler default = %+v, exists=%v", settings, exists)
	}
	for task, schedule := range map[string]string{"database_check": "@every 1m", "disk_check": "@every 5m"} {
		settings, exists := Default().Scheduler.Tasks[task]
		if !exists || !settings.Enabled || settings.Schedule != schedule {
			t.Errorf("%s scheduler default = %+v, exists=%v; want enabled at %s", task, settings, exists, schedule)
		}
	}
	path := filepath.Join(t.TempDir(), "server.yml")
	if _, err := EnsureFile(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), `article_expiry: {schedule: "0 1 * * *", enabled: true}`) {
		t.Fatalf("generated default server.yml omitted article expiry task: %s", contents)
	}
	if strings.Contains(string(contents), "tasks:") || strings.Contains(string(contents), "server:\n  scheduler:") {
		t.Fatalf("generated default server.yml used a noncanonical scheduler shape: %s", contents)
	}
	for _, expected := range []string{`database_check: {schedule: "@every 1m", enabled: true}`, `disk_check: {schedule: "@every 5m", enabled: true}`} {
		if !strings.Contains(string(contents), expected) {
			t.Errorf("generated default server.yml omitted %s", expected)
		}
	}
	partialPath := filepath.Join(t.TempDir(), "server.yml")
	partial := "scheduler:\n  security_cleanup: {schedule: \"30 3 * * *\", enabled: oui}\n"
	if err := os.WriteFile(partialPath, []byte(partial), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(partialPath)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Scheduler.Tasks["security_cleanup"].Enabled {
		t.Fatal("extended YAML boolean vocabulary was not applied to scheduler task settings")
	}
	if settings, exists := loaded.Scheduler.Tasks["article_expiry"]; !exists || !settings.Enabled || settings.Schedule != "0 1 * * *" {
		t.Fatalf("partial scheduler configuration did not inherit article expiry: %+v, exists=%v", settings, exists)
	}
	for task, schedule := range map[string]string{"database_check": "@every 1m", "disk_check": "@every 5m"} {
		settings, exists := loaded.Scheduler.Tasks[task]
		if !exists || !settings.Enabled || settings.Schedule != schedule {
			t.Errorf("partial scheduler configuration did not inherit %s: %+v, exists=%v", task, settings, exists)
		}
	}
}

func TestUserRoleConfigurationValidation(t *testing.T) {
	cfg := Default()
	cfg.Users.Roles.Available = []string{"admin", "moderator", "user", "readonly"}
	cfg.Users.Roles.Default = "readonly"
	cfg.Users.Roles.Permissions = map[string][]string{"readonly": {"read"}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid custom role configuration: %v", err)
	}
	invalid := []UserRolesConfig{
		{Available: []string{"admin", "moderator", "user", "bad name"}, Default: "user"},
		{Available: []string{"admin", "moderator", "user", "user"}, Default: "user"},
		{Available: []string{"admin", "moderator", "user"}, Default: "unknown"},
		{Available: []string{"admin", "moderator", "user"}, Default: "user", Permissions: map[string][]string{"admin": {"read"}}},
		{Available: []string{"admin", "moderator", "user", "custom"}, Default: "user", Permissions: map[string][]string{"custom": {"execute"}}},
	}
	for _, roles := range invalid {
		cfg := Default()
		cfg.Users.Roles = roles
		if err := cfg.Validate(); err == nil {
			t.Errorf("invalid role configuration was accepted: %+v", roles)
		}
	}
}

func TestConsentConfigurationDefaultsAndMessageSelection(t *testing.T) {
	cfg := Default().Server.Privacy
	if !cfg.Consent.ShowUntilAcknowledged || !cfg.Consent.ShowPreferences || cfg.Consent.Policy.Version != "1" || cfg.Consent.Policy.URL != "/server/privacy" {
		t.Fatalf("unexpected consent defaults: %+v", cfg.Consent)
	}
	if !cfg.Cookies.Analytics.Enabled {
		t.Fatal("analytics consent category must be offered by default")
	}
	if got := cfg.GetConsentMessage(); !strings.Contains(got, "never sold") {
		t.Fatalf("default consent message = %q", got)
	}
	cfg.Data.Sold = true
	if got := cfg.GetConsentMessage(); !strings.Contains(got, "may be shared with or sold") {
		t.Fatalf("sold-data consent message = %q", got)
	}
}

func TestAnnouncementDefaultsAndValidation(t *testing.T) {
	settings := Default().Web.Announcements
	if !settings.Enabled || len(settings.Messages) != 0 {
		t.Fatalf("unexpected web announcement defaults: %+v", settings)
	}
	valid := WebAnnouncementsConfig{Enabled: true, Messages: []AnnouncementMessage{{
		ID: "maintenance-2026-12", Type: "warning", Title: "Scheduled maintenance",
		Message: "The server will be unavailable briefly.", Start: "2026-12-03T02:00:00Z",
		End: "2026-12-03T04:00:00Z", Dismissible: true,
	}}}
	if err := ValidateAnnouncements(valid); err != nil {
		t.Fatalf("valid announcement settings rejected: %v", err)
	}
	invalid := []WebAnnouncementsConfig{
		{Messages: []AnnouncementMessage{{ID: "Not-a-slug", Type: "info", Title: "Notice", Message: "Text"}}},
		{Messages: []AnnouncementMessage{{ID: "same", Type: "info", Title: "Notice", Message: "Text"}, {ID: "same", Type: "info", Title: "Another", Message: "Text"}}},
		{Messages: []AnnouncementMessage{{ID: "notice", Type: "fatal", Title: "Notice", Message: "Text"}}},
		{Messages: []AnnouncementMessage{{ID: "notice", Type: "info", Message: "Text"}}},
		{Messages: []AnnouncementMessage{{ID: "notice", Type: "info", Title: "Notice"}}},
		{Messages: []AnnouncementMessage{{ID: "notice", Type: "info", Title: "Notice", Message: "Text", Start: "2026-12-03T02:00:00-05:00"}}},
		{Messages: []AnnouncementMessage{{ID: "notice", Type: "info", Title: "Notice", Message: "Text", Start: "2026-12-03T04:00:00Z", End: "2026-12-03T02:00:00Z"}}},
	}
	for _, settings := range invalid {
		if err := ValidateAnnouncements(settings); err == nil {
			t.Errorf("invalid announcement settings were accepted: %+v", settings)
		}
	}
}

func TestAnnouncementSettingsSaveLoadAndConfigStartup(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := WebAnnouncementsConfig{Enabled: true, Messages: []AnnouncementMessage{{
		ID: "release-notice", Type: "success", Title: "Update available", Message: "A new release is ready.",
		Start: "2026-12-03T02:00:00Z", End: "2026-12-10T02:00:00Z", Dismissible: false,
	}}}
	if err := SaveAnnouncementSettings(configPath, settings); err != nil {
		t.Fatalf("save announcement settings: %v", err)
	}
	webPath := configPath
	info, err := os.Stat(webPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("web.yml permissions = %v, %v; want 0600", info, err)
	}
	contents, err := os.ReadFile(webPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "announcements:") {
		t.Fatalf("server.yml omitted saved announcement settings: %s", contents)
	}
	loadedSettings, err := LoadAnnouncementSettings(configPath)
	if err != nil || len(loadedSettings.Messages) != 1 || loadedSettings.Messages[0] != settings.Messages[0] {
		t.Fatalf("LoadAnnouncementSettings() = %+v, %v", loadedSettings, err)
	}
	loaded, err := Load(configPath)
	if err != nil || len(loaded.Web.Announcements.Messages) != 1 || loaded.Web.Announcements.Messages[0] != settings.Messages[0] {
		t.Fatalf("configuration startup did not load canonical announcements: %+v, %v", loaded.Web.Announcements, err)
	}
	if !strings.Contains(string(mustReadFile(t, webPath)), "port: 8080") {
		t.Fatal("saving announcements did not preserve unrelated server settings")
	}
}

func TestAnnouncementSettingsRejectInvalidInputWithoutOverwritingFile(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	webPath := filepath.Join(filepath.Dir(configPath), "server.d", "web.yml")
	if err := os.MkdirAll(filepath.Dir(webPath), 0700); err != nil {
		t.Fatal(err)
	}
	original := []byte("web:\n  cors: \"*\"\n")
	if err := os.WriteFile(webPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	invalid := WebAnnouncementsConfig{Enabled: true, Messages: []AnnouncementMessage{{ID: "bad id", Type: "warning", Title: "Notice", Message: "Text"}}}
	if err := SaveAnnouncementSettings(configPath, invalid); err == nil {
		t.Fatal("invalid announcement settings were saved")
	}
	contents, err := os.ReadFile(webPath)
	if err != nil || string(contents) != string(original) {
		t.Fatalf("invalid save changed web.yml: %q, %v", contents, err)
	}
	if err := os.WriteFile(webPath, []byte("web:\n  announcements:\n    enabled: true\n    messages:\n      - id: notice\n        type: warning\n        title: Notice\n        message: Text\n        unknown: value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAnnouncementSettings(configPath); err == nil {
		t.Fatal("unknown announcement setting was accepted")
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return contents
}

func TestValidateCORSOrigins(t *testing.T) {
	for _, value := range []string{"*", "", "https://example.test", "http://a.example.test:8080,https://b.example.test"} {
		if err := validateCORS(value); err != nil {
			t.Errorf("validateCORS(%q): %v", value, err)
		}
	}
	for _, value := range []string{"example.test", "https://example.test/path", "https://user@example.test", "https://a.test,not-an-origin"} {
		if err := validateCORS(value); err == nil {
			t.Errorf("validateCORS(%q) unexpectedly succeeded", value)
		}
	}
}

func TestSessionConfigurationRejectsInvalidDurationsAndCookiePolicy(t *testing.T) {
	for _, update := range []func(*SessionConfig){
		func(s *SessionConfig) { s.Admin.MaxAge = "0s" },
		func(s *SessionConfig) { s.User.IdleTimeout = "forever" },
		func(s *SessionConfig) { s.Secure = "sometimes" },
		func(s *SessionConfig) { s.SameSite = "none"; s.Secure = "false" },
		func(s *SessionConfig) { s.Admin.CookieName = "invalid;cookie" },
		func(s *SessionConfig) { s.User.CookieName = s.Admin.CookieName },
	} {
		cfg := Default()
		update(&cfg.Server.Session)
		if err := cfg.Validate(); err == nil {
			t.Fatalf("invalid session settings were accepted: %+v", cfg.Server.Session)
		}
	}
}

func TestTorBandwidthAndMonthlyLimitsValidateBeforeTorrcGeneration(t *testing.T) {
	for _, test := range []struct {
		name   string
		update func(*TorConfig)
		want   string
	}{
		{name: "invalid rate directive", update: func(tor *TorConfig) { tor.BandwidthRate = "1 MB\nControlPort 0.0.0.0:1" }, want: "bandwidth_rate"},
		{name: "burst below rate", update: func(tor *TorConfig) { tor.BandwidthRate = "2 MB"; tor.BandwidthBurst = "1 MB" }, want: "bandwidth_burst"},
		{name: "invalid monthly directive", update: func(tor *TorConfig) { tor.MaxMonthlyBandwidth = "1 GB\nHiddenServiceVersion 1" }, want: "max_monthly_bandwidth"},
		{name: "unlimited monthly bandwidth", update: func(tor *TorConfig) { tor.MaxMonthlyBandwidth = "unlimited" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := Default()
			test.update(&cfg.Server.Tor)
			err := cfg.Validate()
			if test.want == "" {
				if err != nil {
					t.Fatalf("valid Tor config rejected: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("invalid Tor config error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestGeoIPConfigValidation(t *testing.T) {
	cases := []struct {
		name   string
		config GeoIPConfig
	}{
		{name: "lowercase deny code", config: GeoIPConfig{Enabled: true, DenyCountries: []string{"us"}}},
		{name: "invalid allow code", config: GeoIPConfig{Enabled: true, AllowCountries: []string{"USA"}}},
		{name: "invalid preset name", config: GeoIPConfig{Enabled: true, Presets: map[string][]string{"../blocked": {"US"}}}},
		{name: "invalid preset code", config: GeoIPConfig{Enabled: true, Presets: map[string][]string{"north_america": {"us"}}}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			cfg := Default()
			cfg.Server.GeoIP = testCase.config
			if err := cfg.Validate(); err == nil {
				t.Fatal("invalid GeoIP configuration was accepted")
			}
		})
	}
	valid := Default()
	valid.Server.GeoIP.DenyCountries = []string{"CN", "RU"}
	valid.Server.GeoIP.Presets = map[string][]string{"reviewed": {"CN", "RU"}}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid GeoIP configuration was rejected: %v", err)
	}
}

func TestSecurityAllowlistValidation(t *testing.T) {
	cfg := Default()
	cfg.Server.Security.Allowlist = []IPAllowlistEntry{
		{CIDR: "10.0.0.0/8", Description: "Internal network"},
		{CIDR: "2001:db8::1", Description: "Monitor"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid allowlist was rejected: %v", err)
	}
	cfg.Server.Security.Allowlist[0].CIDR = "10.0.0.0/999"
	if err := cfg.Validate(); err == nil {
		t.Fatal("invalid allowlist prefix was accepted")
	}
	cfg.Server.Security.Allowlist[0] = IPAllowlistEntry{CIDR: "10.0.0.1", Description: strings.Repeat("x", 201)}
	if err := cfg.Validate(); err == nil {
		t.Fatal("overlong allowlist description was accepted")
	}
}

func TestLoadRateLimitSettings(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  rate_limit:\n    read:\n      requests: 42\n      window: 30\n    global_burst: 84\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.RateLimit.Read != (RateLimitClassConfig{Requests: 42, Window: 30}) || cfg.Server.RateLimit.Write != (RateLimitClassConfig{Requests: 10, Window: 60}) || cfg.Server.RateLimit.GlobalBurst != 84 {
		t.Fatalf("loaded rate limits did not preserve configured/default values: %+v", cfg.Server.RateLimit)
	}
}

func TestLoadGeneratesAndPersistsMetricsServiceTokens(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  metrics:\n    enabled: true\n    root:\n      enabled: true\n    auth:\n      allow_unauthenticated: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	first, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Server.OperatorTokenGenerated || !validPrefixedToken(first.Server.OperatorToken, "adm_") {
		t.Fatalf("operator token was not generated in the expected format: generated=%t", first.Server.OperatorTokenGenerated)
	}
	for _, name := range []string{"prometheus", "grafana", "loki"} {
		token := first.Server.Metrics.Auth.Tokens[name]
		if len(token) != 36 || !strings.HasPrefix(token, "mtr_") {
			t.Fatalf("unexpected %s token format", name)
		}
		for _, character := range token[4:] {
			if !strings.ContainsRune("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", character) {
				t.Fatalf("%s token contains a non-base62 character", name)
			}
		}
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	if info, err := os.Stat(secretsPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("metrics secrets file permissions are not 0600: %v", err)
	}
	second, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if second.Server.OperatorTokenGenerated || first.Server.OperatorToken != second.Server.OperatorToken {
		t.Fatal("operator token was not persisted and reused")
	}
	for _, name := range []string{"prometheus", "grafana", "loki"} {
		if first.Server.Metrics.Auth.Tokens[name] != second.Server.Metrics.Auth.Tokens[name] {
			t.Fatalf("%s token changed between loads", name)
		}
	}
}

func TestLoadMalformedOperatorTokenFailsClosedWithoutStoppingStartup(t *testing.T) {
	for _, test := range []struct {
		name          string
		serverToken   string
		secretToken   string
		wantTokenKind yaml.Kind
		wantValue     string
	}{
		{name: "secret scalar", secretToken: "not-an-operator-token", wantTokenKind: yaml.ScalarNode, wantValue: "not-an-operator-token"},
		{name: "secret sequence", secretToken: "[not-an-operator-token]", wantTokenKind: yaml.SequenceNode},
		{name: "server scalar", serverToken: "not-an-operator-token", wantTokenKind: yaml.ScalarNode, wantValue: "not-an-operator-token"},
		{name: "server sequence", serverToken: "[not-an-operator-token]", wantTokenKind: yaml.SequenceNode},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			configPath := filepath.Join(directory, "server.yml")
			serverValue := "server: {}\n"
			if test.serverToken != "" {
				serverValue = "server:\n  token: " + test.serverToken + "\n"
			}
			if err := os.WriteFile(configPath, []byte(serverValue), 0600); err != nil {
				t.Fatal(err)
			}
			if test.secretToken != "" {
				secretPath := filepath.Join(directory, "secrets.yml")
				if err := os.WriteFile(secretPath, []byte("server:\n  token: "+test.secretToken+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			loaded, err := Load(configPath)
			if err != nil {
				t.Fatalf("malformed token stopped startup: %v", err)
			}
			if !loaded.Server.OperatorTokenInvalid || loaded.Server.OperatorToken != "" || loaded.Server.OperatorTokenGenerated {
				t.Fatalf("malformed token did not fail closed: invalid=%t generated=%t", loaded.Server.OperatorTokenInvalid, loaded.Server.OperatorTokenGenerated)
			}
			if !strings.Contains(strings.Join(loaded.Warnings, "\n"), "server.token") {
				t.Fatalf("malformed token warning is missing: %v", loaded.Warnings)
			}
			if warningCount := strings.Count(strings.Join(loaded.Warnings, "\n"), "server.token"); warningCount != 1 {
				t.Fatalf("malformed token should produce one warning, got %d: %v", warningCount, loaded.Warnings)
			}
			secretData, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
			if err != nil {
				t.Fatal(err)
			}
			var document yaml.Node
			if err := yaml.Unmarshal(secretData, &document); err != nil {
				t.Fatal(err)
			}
			token := yamlMapNode(yamlMapNode(document.Content[0], "server"), "token")
			if token == nil || token.Kind != test.wantTokenKind || token.Value != test.wantValue {
				t.Fatalf("malformed token was not preserved: %#v", token)
			}
		})
	}
}

func TestLoadMovesMetricsTokensFromServerConfigToSecrets(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  metrics:\n    auth:\n      tokens:\n        prometheus: mtr_operator_supplied_token\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Metrics.Auth.Tokens["prometheus"] != "mtr_operator_supplied_token" {
		t.Fatal("configured Prometheus token was not retained")
	}
	serverContents, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverContents), "mtr_operator_supplied_token") {
		t.Fatal("metrics token remained in server.yml")
	}
	secretContents, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil || !strings.Contains(string(secretContents), "mtr_operator_supplied_token") {
		t.Fatal("metrics token was not migrated into secrets.yml")
	}
}

func TestEnsureSetupTokenStoresOnlyDigest(t *testing.T) {
	dir := t.TempDir()
	digest, path, token, err := EnsureSetupToken(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != 32 || len(digest) != 64 {
		t.Fatalf("unexpected setup token and digest lengths: %d, %d", len(token), len(digest))
	}
	want := sha256.Sum256([]byte(token))
	if digest != hex.EncodeToString(want[:]) {
		t.Fatal("stored digest does not match generated token")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) == token+"\n" {
		t.Fatal("setup token was stored in plaintext")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("setup digest permissions are not 0600: %v", err)
	}
	secondDigest, secondPath, secondToken, err := EnsureSetupToken(dir)
	if err != nil {
		t.Fatal(err)
	}
	if secondDigest != digest || secondPath != path || secondToken != "" {
		t.Fatal("existing setup digest was not reused safely")
	}
}

func TestRotateSetupTokenReplacesDigestAtomically(t *testing.T) {
	dir := t.TempDir()
	oldDigest, path, oldToken, err := EnsureSetupToken(dir)
	if err != nil {
		t.Fatal(err)
	}
	newToken, err := RotateSetupToken(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(newToken) != 32 || newToken == oldToken {
		t.Fatalf("rotation did not produce a fresh token: %q", newToken)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	newDigest := sha256.Sum256([]byte(newToken))
	if string(contents) != hex.EncodeToString(newDigest[:])+"\n" || string(contents) == oldDigest+"\n" {
		t.Fatal("setup token digest was not replaced")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("replacement digest permissions are not 0600: %v", err)
	}
}

func TestSetupRecoveryMarkerLoadsAndRotationPreservesScope(t *testing.T) {
	for _, test := range []struct {
		name  string
		value string
		scope string
	}{{name: "restore", value: "recovery:restore:", scope: "restore"}, {name: "legacy restore", value: "recovery:", scope: "restore"}, {name: "credentials", value: "recovery:credentials:", scope: "credentials"}} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "setup_token.txt")
			const digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			if err := os.WriteFile(path, []byte(test.value+digest+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			gotDigest, gotPath, gotScope, err := ReadSetupToken(dir)
			if err != nil || gotDigest != digest || gotPath != path || gotScope != test.scope {
				t.Fatalf("ReadSetupToken() = %q, %q, %q, %v", gotDigest, gotPath, gotScope, err)
			}
			if ensured, ensuredPath, disclosure, err := EnsureSetupToken(dir); err != nil || ensured != digest || ensuredPath != path || disclosure != "" {
				t.Fatalf("EnsureSetupToken() changed a recovery marker: %q, %q, %q, %v", ensured, ensuredPath, disclosure, err)
			}
			newToken, err := RotateSetupToken(dir)
			if err != nil {
				t.Fatal(err)
			}
			_, gotPath, gotScope, err = ReadSetupToken(dir)
			if err != nil || gotPath != path || gotScope != test.scope || len(newToken) != 32 {
				t.Fatalf("rotation changed recovery scope: path=%q scope=%q token=%q err=%v", gotPath, gotScope, newToken, err)
			}
		})
	}
}

func TestReadAndRemoveLegacyInstallationSecret(t *testing.T) {
	dir := t.TempDir()
	want := make([]byte, 32)
	for index := range want {
		want[index] = byte(index + 1)
	}
	path := filepath.Join(dir, "installation.secret")
	if err := os.WriteFile(path, []byte(base64.RawStdEncoding.EncodeToString(want)+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	got, exists, err := ReadLegacyInstallationSecret(dir)
	if err != nil || !exists || !bytes.Equal(got, want) {
		t.Fatalf("legacy secret read = %x, exists=%t, err=%v", got, exists, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("legacy installation secret permissions are not 0600: %v", err)
	}
	if err := RemoveLegacyInstallationSecret(dir, want); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy secret file remains after verified migration: %v", err)
	}
	if err := RemoveLegacyInstallationSecret(dir, want); err != nil {
		t.Fatalf("removing an absent legacy secret should succeed: %v", err)
	}
}

func TestLoadAndEnvironmentOverrides(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "server:\n  address: 0.0.0.0\n  port: 8080\n  ssl:\n    enabled: true\n  notifications:\n    email:\n      smtp:\n        host: file-relay.example.test\n        port: 587\n        username: file-user\n        password: file-secret\n        tls: auto\n      from:\n        name: File Sender\n        email: file@example.test\nnntp:\n  address: 0.0.0.0\n  port: 119\n  tls_port: 563\n  mode: both\nsmtp_in:\n  address: 0.0.0.0\n  port: 25\n  max_message_size: 10485760\n  max_recipients: 50\n  max_connections: 256\ndatabase:\n  driver: sqlite\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]string{
		"ADDRESS":                  "127.0.0.9",
		"PORT":                     "9090",
		"LISTEN":                   "127.0.0.1",
		"NNTP_ADDRESS":             "127.0.0.2",
		"NNTP_PORT":                "1119",
		"NNTPS_PORT":               "1563",
		"SMTP_IN_PORT":             "2525",
		"SMTP_IN_ADDRESS":          "127.0.0.3",
		"SMTP_IN_REQUIRE_STARTTLS": "true",
		"SMTP_IN_AUTH_ENABLED":     "true",
		"SMTP_IN_REQUIRE_AUTH":     "true",
		"SMTP_IN_MAX_MESSAGE_SIZE": "20971520",
		"SMTP_IN_MAX_RECIPIENTS":   "75",
		"SMTP_IN_MAX_CONNECTIONS":  "512",
		"SMTP_HOST":                "mail.example.test",
		"SMTP_PORT":                "465",
		"SMTP_USERNAME":            "mailer",
		"SMTP_PASSWORD":            "mailer-secret",
		"SMTP_TLS":                 "TLS",
		"SMTP_FROM_NAME":           "usenexus",
		"SMTP_FROM_EMAIL":          "no-reply@example.test",
		"NNTP_MODE":                "READER",
		"DATABASE_URL":             "postgres://db.example.test/usenexus",
	} {
		t.Setenv(key, value)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Address != "127.0.0.1" || cfg.Server.Port != 9090 || cfg.NNTP.Address != "0.0.0.0" || cfg.NNTP.Port != 1119 || cfg.NNTP.TLSPort != 1563 || cfg.SMTPIn.Port != 2525 || cfg.SMTPIn.Address != "0.0.0.0" || cfg.SMTPIn.RequireSTARTTLS || cfg.SMTPIn.AuthEnabled || cfg.SMTPIn.RequireAuth || cfg.SMTPIn.MaxMessageSize != 10485760 || cfg.SMTPIn.MaxRecipients != 50 || cfg.SMTPIn.MaxConnections != 256 || cfg.NNTP.Mode != "both" || cfg.Database.Driver != "sqlite" || cfg.Database.DSN != "" || cfg.Server.Notifications.Email.SMTP.Host != "file-relay.example.test" || cfg.Server.Notifications.Email.SMTP.Port != 587 || cfg.Server.Notifications.Email.SMTP.Username != "file-user" || cfg.Server.Notifications.Email.SMTP.Password != "file-secret" || cfg.Server.Notifications.Email.SMTP.TLS != "auto" || cfg.Server.Notifications.Email.From.Name != "File Sender" || cfg.Server.Notifications.Email.From.Email != "file@example.test" {
		t.Fatalf("every-start values or init-only environment rules were not applied: %+v", cfg)
	}
	missing, err := Load(filepath.Join(t.TempDir(), "missing.yml"))
	if err != nil || len(missing.Warnings) == 0 {
		t.Fatalf("missing config should use defaults with a warning: cfg=%+v error=%v", missing, err)
	}
	malformed := filepath.Join(t.TempDir(), "malformed.yml")
	if err := os.WriteFile(malformed, []byte("server: ["), 0600); err != nil {
		t.Fatal(err)
	}
	malformedConfig, err := Load(malformed)
	if err != nil || len(malformedConfig.Warnings) == 0 {
		t.Fatalf("malformed config should use defaults with a warning: cfg=%+v error=%v", malformedConfig, err)
	}
}

func TestLoadMalformedConfigurationRetainsLastGoodCopyAndMergesDropIns(t *testing.T) {
	t.Setenv("PORT", "")
	directory := t.TempDir()
	path := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: 8123\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	dropIn := filepath.Join(dropInDir, "maintenance.yml")
	if err := os.WriteFile(dropIn, []byte("server:\n  restore:\n    max_files: 55\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil || loaded.Server.Port != 8123 || loaded.Server.Restore.MaxFiles != 55 {
		t.Fatalf("initial configuration = port %d, max_files %d, error %v", loaded.Server.Port, loaded.Server.Restore.MaxFiles, err)
	}
	if err := os.WriteFile(path, []byte("server: ["), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropIn, []byte("server:\n  restore:\n    max_files: 66\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err = Load(path)
	if err != nil || loaded.Server.Port != 8123 || loaded.Server.Restore.MaxFiles != 66 || len(loaded.Warnings) == 0 {
		t.Fatalf("malformed reload did not retain its last good file and merge current drop-ins: port=%d max_files=%d warnings=%v error=%v", loaded.Server.Port, loaded.Server.Restore.MaxFiles, loaded.Warnings, err)
	}
}

func TestLoadInvalidPortUsesConfiguredRandomFallback(t *testing.T) {
	t.Setenv("PORT", "")
	for _, invalidPort := range []string{"not-a-number", "[8080]"} {
		t.Run(invalidPort, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "server.yml")
			if err := os.WriteFile(path, []byte("server:\n  port: "+invalidPort+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			loaded, err := Load(path)
			if err != nil || loaded.Server.Port < 64000 || loaded.Server.Port > 64999 || len(loaded.Warnings) == 0 {
				t.Fatalf("invalid port did not use the documented random fallback: port=%d warnings=%v error=%v", loaded.Server.Port, loaded.Warnings, err)
			}
			if !strings.Contains(strings.Join(loaded.Warnings, "\n"), path+":2 server.port") {
				t.Fatalf("invalid port warning does not identify file, line, and key: %v", loaded.Warnings)
			}
		})
	}
}

func TestMalformedOutboundSMTPSettingsFallBackToDefaults(t *testing.T) {
	t.Setenv("SMTP_PORT", "")
	t.Setenv("SMTP_TLS", "")
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "server:\n  notifications:\n    email:\n      smtp:\n        port: 70000\n        tls: opportunistic-maybe\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Notifications.Email.SMTP.Port != 587 || cfg.Server.Notifications.Email.SMTP.TLS != "auto" || len(cfg.Warnings) != 2 {
		t.Fatalf("invalid SMTP values did not fall back with warnings: %+v", cfg.Server.Notifications.Email.SMTP)
	}
}

func TestLoadNotificationEmailEventDefaults(t *testing.T) {
	t.Setenv("SMTP_HOST", "")
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "server:\n  notifications:\n    email:\n      events:\n        update_available: true\n        backup_failed: false\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	events := cfg.Server.Notifications.Email.Events
	if !events["update_available"] || events["backup_failed"] || !events["login_alert"] {
		t.Fatalf("email event defaults were not loaded and merged: %+v", events)
	}
}

func TestSaveSMTPSettingsUsesCanonicalPathAndValidatesInput(t *testing.T) {
	for _, key := range []string{"SMTP_HOST", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_TLS", "SMTP_FROM_NAME", "SMTP_FROM_EMAIL"} {
		t.Setenv(key, "")
	}
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("database:\n  driver: sqlite\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveSMTPSettings(path, "mail.example.test", 465, "relay-user", "relay-secret", "tls", "usenexus", "no-reply@example.test"); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	settings := cfg.Server.Notifications.Email
	if settings.SMTP.Host != "mail.example.test" || settings.SMTP.Port != 465 || settings.SMTP.Username != "relay-user" || settings.SMTP.Password != "relay-secret" || settings.SMTP.TLS != "tls" || settings.From.Name != "usenexus" || settings.From.Email != "no-reply@example.test" {
		t.Fatalf("unexpected persisted SMTP settings: %+v", settings)
	}
	if cfg.Database.Driver != "sqlite" {
		t.Fatal("saving SMTP settings changed unrelated configuration")
	}
	serverConfig, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(serverConfig), "notify:") || strings.Contains(string(serverConfig), "relay-secret") {
		t.Fatalf("SMTP settings were not written to server.yml without credentials: %s (%v)", serverConfig, err)
	}
	if strings.Contains(string(serverConfig), "smtp_host: mail.example.test") == false {
		t.Fatalf("notification settings are missing from server.yml: %s", serverConfig)
	}
	if info, err := os.Stat(filepath.Join(filepath.Dir(path), "secrets.yml")); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("SMTP secrets permissions are not 0600: %v, %v", info, err)
	}
	secretConfig, err := os.ReadFile(filepath.Join(filepath.Dir(path), "secrets.yml"))
	if err != nil || !strings.Contains(string(secretConfig), "relay-secret") {
		t.Fatalf("SMTP password was not written to secrets.yml: %s (%v)", secretConfig, err)
	}
	for _, test := range []struct {
		name, host string
		port       int
		tls        string
	}{
		{name: "port", host: "relay.example.test", port: 65536, tls: "auto"},
		{name: "tls", host: "relay.example.test", port: 587, tls: "opportunistic"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := SaveSMTPSettings(path, test.host, test.port, "", "", test.tls, "", ""); err == nil {
				t.Fatal("invalid SMTP settings were accepted")
			}
		})
	}
	if err := SaveSMTPSettings(filepath.Join(t.TempDir(), "missing.yml"), "", 0, "", "", "auto", "", ""); err == nil {
		t.Fatal("missing configuration file was accepted")
	}
	malformed := filepath.Join(t.TempDir(), "malformed.yml")
	if err := os.WriteFile(malformed, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	malformedArea := filepath.Join(filepath.Dir(malformed), "server.d", "notifications.yml")
	if err := os.MkdirAll(filepath.Dir(malformedArea), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(malformedArea, []byte("server: ["), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveSMTPSettings(malformed, "", 0, "", "", "auto", "", ""); err == nil {
		t.Fatal("malformed notification settings were accepted")
	}
}

func TestSaveRateLimitSettingsPreservesUnrelatedConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("database:\n  driver: sqlite\nserver:\n  fqdn: news.example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := DefaultRateLimitConfig()
	settings.Read = RateLimitClassConfig{Requests: 42, Window: 30}
	settings.GlobalBurst = 84
	if err := SaveRateLimitSettings(path, settings); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.Driver != "sqlite" || cfg.Server.FQDN != "news.example.test" || cfg.Server.RateLimit.Read != settings.Read || cfg.Server.RateLimit.GlobalBurst != 84 {
		t.Fatalf("rate limit save changed unrelated settings or lost values: %+v", cfg)
	}
	invalid := settings
	invalid.Write.Window = 0
	if err := SaveRateLimitSettings(path, invalid); err == nil {
		t.Fatal("invalid rate limit settings were accepted")
	}
}

func TestPublicOriginIgnoresUndocumentedEnvironmentVariable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("database:\n  driver: sqlite\nserver:\n  public_origin: https://configured.example.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PUBLIC_ORIGIN", "")
	configured, err := Load(path)
	if err != nil || configured.Server.PublicOrigin != "https://configured.example.com" {
		t.Fatalf("configured public origin = %q, %v", configured.Server.PublicOrigin, err)
	}
	t.Setenv("PUBLIC_ORIGIN", "https://environment.example.com")
	fromEnvironment, err := Load(path)
	if err != nil || fromEnvironment.Server.PublicOrigin != "https://configured.example.com" {
		t.Fatalf("undocumented environment variable changed public origin to %q, %v", fromEnvironment.Server.PublicOrigin, err)
	}
}

func TestSaveGeoIPSettingsPreservesUnrelatedConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("database:\n  driver: sqlite\nserver:\n  fqdn: news.example.test\n  geoip:\n    enabled: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := GeoIPConfig{Enabled: true, DenyCountries: []string{"CN", "RU"}, AllowCountries: []string{}, Presets: map[string][]string{"reviewed": {"CN", "RU"}}}
	if err := SaveGeoIPSettings(path, settings); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Database.Driver != "sqlite" || loaded.Server.FQDN != "news.example.test" || !loaded.Server.GeoIP.Enabled || strings.Join(loaded.Server.GeoIP.DenyCountries, ",") != "CN,RU" || loaded.Server.GeoIP.Presets["reviewed"][1] != "RU" {
		t.Fatalf("GeoIP save changed unrelated settings or lost values: %+v", loaded)
	}
	invalid := settings
	invalid.DenyCountries = []string{"cn"}
	if err := SaveGeoIPSettings(path, invalid); err == nil {
		t.Fatal("invalid country code was saved")
	}
}

func TestSaveSMTPSettingsDoesNotPersistEnvironmentOverrides(t *testing.T) {
	for _, key := range []string{"SMTP_PORT", "SMTP_USERNAME", "SMTP_TLS", "SMTP_FROM_NAME", "SMTP_FROM_EMAIL"} {
		t.Setenv(key, "")
	}
	t.Setenv("SMTP_HOST", "env-relay.example.test")
	t.Setenv("SMTP_PASSWORD", "env-secret")
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  notifications:\n    email:\n      smtp:\n        host: file-relay.example.test\n        password: file-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	if err := SaveSMTPSettings(path, "form-relay.example.test", 587, "form-user", "form-secret", "auto", "usenexus", "no-reply@example.test"); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(contents), "password:") || strings.Contains(string(contents), "env-secret") || strings.Contains(string(contents), "form-secret") {
		t.Fatalf("environment or form secrets were persisted in server.yml: %s", contents)
	}
	if strings.Contains(string(contents), "env-secret") || strings.Contains(string(contents), "form-secret") || strings.Contains(string(contents), "password:") {
		t.Fatalf("environment or form SMTP credentials were persisted in server.yml: %s (%v)", contents, err)
	}
	secretContents, err := os.ReadFile(filepath.Join(filepath.Dir(path), "secrets.yml"))
	if err != nil || !strings.Contains(string(secretContents), "form-secret") || strings.Contains(string(secretContents), "env-secret") {
		t.Fatalf("saved SMTP secret was not written to secrets.yml: %s (%v)", secretContents, err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Notifications.Email.SMTP.Host != "form-relay.example.test" || cfg.Server.Notifications.Email.SMTP.Password != "form-secret" {
		t.Fatalf("init-only environment variables overrode saved SMTP settings: %+v", cfg.Server.Notifications.Email.SMTP)
	}
}

func TestSaveSMTPSettingsUpdatesSupplyingDropInLayer(t *testing.T) {
	for _, key := range []string{"SMTP_HOST", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_TLS", "SMTP_FROM_NAME", "SMTP_FROM_EMAIL"} {
		t.Setenv(key, "")
	}
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(directory, "server.d", "custom.yml")
	if err := os.MkdirAll(filepath.Dir(dropInPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropInPath, []byte("server:\n  notifications:\n    email:\n      smtp:\n        host: drop-in-relay.example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveSMTPSettings(configPath, "saved-relay.example.test", 2525, "relay-user", "relay-secret", "starttls", "Saved Sender", "saved@example.test"); err != nil {
		t.Fatal(err)
	}
	dropIn, err := os.ReadFile(dropInPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(dropIn), "smtp_host: saved-relay.example.test") {
		t.Fatalf("SMTP host was not saved to the arbitrary drop-in that supplied it: %s", dropIn)
	}
	base, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(base), "mode: production") || strings.Contains(string(base), "smtp_host:") {
		t.Fatal("saving SMTP settings changed the base layer instead of the drop-in that supplied them")
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	settings := loaded.Server.Notifications.Email
	if settings.SMTP.Host != "saved-relay.example.test" || settings.SMTP.Port != 2525 || settings.SMTP.Username != "relay-user" || settings.SMTP.Password != "relay-secret" || settings.SMTP.TLS != "starttls" || settings.From.Name != "Saved Sender" || settings.From.Email != "saved@example.test" {
		merged, mergeErr := mergedConfigurationDocument(configPath)
		if mergeErr != nil {
			t.Fatal(mergeErr)
		}
		mergedHost := yamlPathValue(merged, "server", "notifications", "email", "smtp", "host")
		t.Fatalf("saved SMTP settings did not win after merge: host=%q merged_host=%q warnings=%v", settings.SMTP.Host, mergedHost, loaded.Warnings)
	}
}

func TestSaveSMTPSettingsUsesClusterSharedWriters(t *testing.T) {
	for _, key := range []string{"SMTP_HOST", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_TLS", "SMTP_FROM_NAME", "SMTP_FROM_EMAIL"} {
		t.Setenv(key, "")
	}
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	areaWritten := false
	secretWritten := false
	removeAreaWriter := RegisterSharedAreaWriter(configPath, func(_ string, filename string, _, current []byte) error {
		areaWritten = true
		if filename != "server.yml" {
			return errors.New("unexpected shared SMTP configuration filename")
		}
		values, err := AreaValues(filename, current)
		if err != nil {
			return err
		}
		if values["notify.email.smtp_host"] != `"cluster-relay.example.test"` || values["notify.email.smtp_port"] != "2526" {
			return errors.New("shared SMTP settings were not sent to the database writer")
		}
		if _, exists := values["notify.email.smtp_password"]; exists {
			return errors.New("SMTP password was included in shared configuration values")
		}
		return nil
	})
	defer removeAreaWriter()
	removeSecretWriter := RegisterSharedSecretWriter(configPath, func(_ string, _, current []byte) error {
		secretWritten = true
		values, err := SharedSecretValuesFromData(current)
		if err != nil {
			return err
		}
		if values["notify.email.smtp_password"] != `"cluster-secret"` {
			return errors.New("SMTP password was not sent to the shared secrets writer")
		}
		return nil
	})
	defer removeSecretWriter()
	if err := SaveSMTPSettings(configPath, "cluster-relay.example.test", 2526, "cluster-user", "cluster-secret", "auto", "Cluster Sender", "cluster@example.test"); err != nil {
		t.Fatal(err)
	}
	if !areaWritten || !secretWritten {
		t.Fatalf("cluster persistence hooks called: area=%t secret=%t", areaWritten, secretWritten)
	}
}

func TestLoadMigratesLegacySMTPPasswordToSecretsFile(t *testing.T) {
	for _, key := range []string{"SMTP_HOST", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_TLS", "SMTP_FROM_NAME", "SMTP_FROM_EMAIL"} {
		t.Setenv(key, "")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  notifications:\n    email:\n      smtp:\n        password: legacy-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(dir, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("server:\n  token: adm_0123456789ABCDEFGHIJKLMNOPQRSTUV\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil || cfg.Server.Notifications.Email.SMTP.Password != "legacy-secret" {
		t.Fatalf("legacy SMTP password was not loaded: %+v, %v", cfg.Server.Notifications.Email.SMTP, err)
	}
	serverContents, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(serverContents), "legacy-secret") || strings.Contains(string(serverContents), "password:") {
		t.Fatalf("legacy SMTP password remained in server.yml: %s (%v)", serverContents, err)
	}
	secretContents, err := os.ReadFile(secretsPath)
	if err != nil || !strings.Contains(string(secretContents), "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV") || !strings.Contains(string(secretContents), "legacy-secret") {
		t.Fatalf("SMTP password migration damaged or omitted secrets.yml data: %s (%v)", secretContents, err)
	}
	if info, err := os.Stat(secretsPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secrets file permissions are not 0600: %v, %v", info, err)
	}
}

func TestLoadMigratesSMTPPasswordFromDropInsToSecretsFile(t *testing.T) {
	for _, key := range []string{"SMTP_HOST", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_TLS", "SMTP_FROM_NAME", "SMTP_FROM_EMAIL"} {
		t.Setenv(key, "")
	}
	for _, test := range []struct {
		name   string
		config string
	}{
		{name: "legacy nested path", config: "server:\n  notifications:\n    email:\n      smtp:\n        password: drop-in-secret\n"},
		{name: "canonical path", config: "notify:\n  email:\n    smtp_password: drop-in-secret\n"},
		{name: "legacy server email path", config: "server:\n  email:\n    smtp:\n      password: drop-in-secret\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "server.yml")
			if err := os.WriteFile(path, []byte("server: {}\n"), 0600); err != nil {
				t.Fatal(err)
			}
			dropInDir := filepath.Join(dir, "server.d")
			if err := os.Mkdir(dropInDir, 0700); err != nil {
				t.Fatal(err)
			}
			dropInPath := filepath.Join(dropInDir, "mail.yml")
			if err := os.WriteFile(dropInPath, []byte(test.config), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(path)
			if err != nil || cfg.Server.Notifications.Email.SMTP.Password != "drop-in-secret" {
				t.Fatalf("drop-in SMTP password was not loaded: %+v, %v", cfg.Server.Notifications.Email.SMTP, err)
			}
			contents, err := os.ReadFile(dropInPath)
			if err != nil || strings.Contains(string(contents), "drop-in-secret") || strings.Contains(string(contents), "password:") || strings.Contains(string(contents), "smtp_password:") {
				t.Fatalf("inline SMTP password remained in drop-in: %s (%v)", contents, err)
			}
			secretContents, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
			if err != nil || !strings.Contains(string(secretContents), "smtp_password: drop-in-secret") {
				t.Fatalf("SMTP password was not stored at the canonical secret path: %s (%v)", secretContents, err)
			}
		})
	}
}

func TestLoadSMTPSecretPrecedenceAcrossConfigurationLayers(t *testing.T) {
	for _, key := range []string{"SMTP_HOST", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_TLS", "SMTP_FROM_NAME", "SMTP_FROM_EMAIL"} {
		t.Setenv(key, "")
	}
	for _, test := range []struct {
		name   string
		secret string
		want   string
	}{
		{name: "highest drop-in wins over base", want: "drop-in-secret"},
		{name: "existing secret wins over every file", secret: "operator-secret", want: "operator-secret"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "server.yml")
			base := []byte("notify:\n  email:\n    smtp_password: base-secret\n")
			if err := os.WriteFile(path, base, 0600); err != nil {
				t.Fatal(err)
			}
			dropInDir := filepath.Join(dir, "server.d")
			if err := os.Mkdir(dropInDir, 0700); err != nil {
				t.Fatal(err)
			}
			dropInPath := filepath.Join(dropInDir, "20-mail.yml")
			if err := os.WriteFile(dropInPath, []byte("notify:\n  email:\n    smtp_password: drop-in-secret\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if test.secret != "" {
				if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("notify:\n  email:\n    smtp_password: "+test.secret+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cfg, err := Load(path)
			if err != nil || cfg.Server.Notifications.Email.SMTP.Password != test.want {
				t.Fatalf("effective SMTP password = %q, %v; want %q", cfg.Server.Notifications.Email.SMTP.Password, err, test.want)
			}
		})
	}
}

func TestConfigValidationRejectsInvalidSettings(t *testing.T) {
	invalid := map[string]func(*Config){
		"HTTP port":                 func(cfg *Config) { cfg.Server.Port = -1 },
		"HTTPS port":                func(cfg *Config) { cfg.Server.HTTPSPort = 65536 },
		"trusted proxy":             func(cfg *Config) { cfg.Server.TrustedProxies.Additional = []string{"https://proxy.example"} },
		"trusted proxy header":      func(cfg *Config) { cfg.Server.TrustedProxies.ClientIPHeader = "x-forwarded-host" },
		"NNTP port":                 func(cfg *Config) { cfg.NNTP.Port = 65536 },
		"NNTPS port":                func(cfg *Config) { cfg.NNTP.TLSPort = -1 },
		"SMTP port":                 func(cfg *Config) { cfg.SMTPIn.Port = 65536 },
		"outbound SMTP port":        func(cfg *Config) { cfg.Server.Notifications.Email.SMTP.Port = 65536 },
		"outbound SMTP TLS":         func(cfg *Config) { cfg.Server.Notifications.Email.SMTP.TLS = "ssl-maybe" },
		"SMTP message size":         func(cfg *Config) { cfg.SMTPIn.MaxMessageSize = 0 },
		"SMTP recipient limit":      func(cfg *Config) { cfg.SMTPIn.MaxRecipients = 0 },
		"SMTP connection limit":     func(cfg *Config) { cfg.SMTPIn.MaxConnections = 0 },
		"connection limit":          func(cfg *Config) { cfg.NNTP.MaxConnections = 0 },
		"per-IP connection cap":     func(cfg *Config) { cfg.NNTP.MaxConnectionsPerIP = 0 },
		"peer article age":          func(cfg *Config) { cfg.NNTP.PeerMaxAge = "unbounded" },
		"peer article rate":         func(cfg *Config) { cfg.NNTP.PeerArticlesPerMinute = 0 },
		"admin path":                func(cfg *Config) { cfg.Server.AdminPath = "admin/other" },
		"reserved preferences path": func(cfg *Config) { cfg.Server.AdminPath = "preferences" },
		"TLS minimum":               func(cfg *Config) { cfg.Server.SSL.MinVersion = "TLS1.1" },
		"TLS key pair":              func(cfg *Config) { cfg.Server.SSL.Cert = "server.crt" },
		"database driver":           func(cfg *Config) { cfg.Database.Driver = "" },
		"database mirror interval":  func(cfg *Config) { cfg.Database.Cache.SyncInterval = "0s" },
		"database mirror max age":   func(cfg *Config) { cfg.Database.Cache.MaxAge = "invalid" },
		"database mirror path":      func(cfg *Config) { cfg.Database.Cache.Path = " " },
		"password reset TTL":        func(cfg *Config) { cfg.Users.PasswordResetTTL = "0s" },
		"partial-session TTL":       func(cfg *Config) { cfg.Auth.PartialSessionTTL = "invalid" },
		"scheduler catch-up window": func(cfg *Config) { cfg.Scheduler.CatchUpWindow = "bad" },
		"scheduler retry delay": func(cfg *Config) {
			cfg.Scheduler.Tasks["blocklist_update"] = SchedulerTaskConfig{Schedule: "0 4 * * *", Enabled: true, RetryOnFail: true, RetryDelay: "0s"}
		},
	}
	for name, change := range invalid {
		t.Run(name, func(t *testing.T) {
			cfg := Default()
			change(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("invalid setting was accepted")
			}
		})
	}
}

func TestClusterConfigurationRequiresExternalCache(t *testing.T) {
	cfg := Default()
	cfg.Server.Cluster.ID = "node-1"
	if err := cfg.Validate(); err == nil {
		t.Fatal("cluster configuration accepted the in-process cache")
	}
	cfg.Server.Cache.Type = "valkey"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cluster configuration rejected external cache: %v", err)
	}
	cfg.Server.Cache.Type = "none"
	if err := cfg.Validate(); err == nil {
		t.Fatal("cluster configuration accepted disabled caching")
	}
}

func TestEnsureFileCreatesAndPreservesConfig(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	path, err := EnsureFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("default config permissions = %v, %v", info, err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("generated config is invalid: %v", err)
	}
	if !loaded.Server.Privacy.Data.StoredOnServer || loaded.Server.Privacy.Retention.Period == "" || len(loaded.Server.Branding.Content.Terms.Body) != 0 {
		t.Fatalf("generated privacy and branding defaults are missing: %+v", loaded.Server)
	}
	if !loaded.Server.Users.Enabled || !loaded.Users.Enabled {
		t.Fatalf("generated root user configuration is missing: server=%+v alias=%+v", loaded.Server.Users, loaded.Users)
	}
	if loaded.Users.PasswordResetTTL != "1h" || loaded.Users.Registration.EmailVerifyTTL != "48h" {
		t.Fatalf("generated user link lifetimes are missing: %+v", loaded.Users)
	}
	if loaded.Server.Database.Driver != "sqlite" || loaded.Database.Driver != "sqlite" {
		t.Fatalf("generated nested database configuration is missing: server=%+v alias=%+v", loaded.Server.Database, loaded.Database)
	}
	if loaded.Server.Database.Cache.Path != "{data_dir}/db/cache.db" || loaded.Database.Cache.SyncInterval != "30s" || loaded.Database.Cache.MaxAge != "1h" {
		t.Fatalf("generated database mirror defaults are incomplete: %+v", loaded.Server.Database.Cache)
	}
	if loaded.Server.Cache.Type != "memory" || loaded.Server.Cache.TLS != nil || loaded.Server.Cache.TLSSkipVerify != nil || loaded.Server.Cache.PoolSize != 10 || loaded.Server.Cache.MinIdle != 2 || loaded.Server.Cache.Timeout != "5s" || loaded.Server.Cache.Prefix != "usenexus:" || loaded.Server.Cache.TTL != "1h" || len(loaded.Server.Cache.ClusterNodes) != 0 {
		t.Fatalf("generated cache configuration is incomplete: %+v", loaded.Server.Cache)
	}
	if loaded.Scheduler.Tasks["cluster_heartbeat"].Schedule != "@every 30s" || loaded.Scheduler.Tasks["backup_hourly"].Enabled || loaded.Server.HTTPSPort != 443 || loaded.Server.TrustedProxies.ClientIPHeader != "auto" {
		t.Fatalf("generated scheduler defaults are missing: %+v", loaded.Scheduler)
	}
	if loaded.Scheduler.Tasks["custom_domain_verification"].Schedule != "*/15 * * * *" {
		t.Fatalf("generated custom-domain schedule is missing: %+v", loaded.Scheduler.Tasks)
	}
	if !loaded.Server.GeoIP.Enabled || len(loaded.Server.GeoIP.DenyCountries) != 0 || len(loaded.Server.GeoIP.AllowCountries) != 0 || len(loaded.Server.GeoIP.Presets) != 0 {
		t.Fatalf("generated GeoIP configuration is missing: %+v", loaded.Server.GeoIP)
	}
	if len(loaded.Server.Security.Allowlist) != 0 {
		t.Fatalf("generated IP allowlist must be empty: %+v", loaded.Server.Security.Allowlist)
	}
	if loaded.Healthz.Root.Enabled {
		t.Fatal("the optional root health alias must be disabled by default")
	}
	if loaded.Server.Logs.Remote.Loki.Enabled || loaded.Server.Logs.Remote.Loki.Auth.Type != "none" || loaded.Server.Logs.Remote.Loki.QueueCapacity != 10000 || loaded.Server.Logs.Remote.Syslog.Enabled || loaded.Server.Logs.Remote.Syslog.Transport != "udp" || loaded.Server.Logs.Remote.Syslog.TLS.VerifyPeer == nil || !*loaded.Server.Logs.Remote.Syslog.TLS.VerifyPeer {
		t.Fatalf("generated remote logging defaults are incorrect: %+v", loaded.Server.Logs.Remote)
	}
	generatedConfig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(generatedConfig), "\nuser:\n") || !strings.Contains(string(generatedConfig), "\n  password_reset_ttl: 1h") || !strings.Contains(string(generatedConfig), "\n    email_verify_ttl: 48h") || strings.Contains(string(generatedConfig), "\n  users:\n") {
		t.Fatal("generated user settings must use the canonical root user section")
	}
	if strings.Contains(string(generatedConfig), "\n  database:\n") || !strings.Contains(string(generatedConfig), "\ndb:\n") {
		t.Fatal("generated database settings must use the canonical root db section")
	}
	for _, expected := range []string{"ssl_ca: \"\"", "ssl_cert: \"\"", "ssl_key: \"\""} {
		if !strings.Contains(string(generatedConfig), expected) {
			t.Errorf("generated database settings are missing default %q", expected)
		}
	}
	for _, expected := range []string{"rotate: weekly,50MB", "type: apache", "type: fail2ban", "enabled: false"} {
		if !strings.Contains(string(generatedConfig), expected) {
			t.Errorf("generated logs area is missing default %q", expected)
		}
	}
	if loaded.Server.Session.Admin.CookieName != "admin_session" || loaded.Server.Session.Admin.MaxAge != "30d" || loaded.Server.Session.Admin.IdleTimeout != "24h" || loaded.Server.Session.User.CookieName != "user_session" || loaded.Server.Session.User.MaxAge != "7d" || loaded.Server.Session.User.IdleTimeout != "24h" {
		t.Fatalf("generated session settings are missing: %+v", loaded.Server.Session)
	}
	custom := []byte("custom configuration\n")
	if err := os.WriteFile(path, custom, 0600); err != nil {
		t.Fatal(err)
	}
	if secondPath, err := EnsureFile(dir); err != nil || secondPath != path {
		t.Fatalf("existing config result = %q, %v", secondPath, err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(custom) {
		t.Fatalf("existing config changed: %q, %v", got, err)
	}
}

func TestEnsureFileSeedsInitOnlyEnvironmentOnce(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	t.Setenv("APPLICATION_NAME", "Seeded Nexus")
	t.Setenv("APPLICATION_TAGLINE", "First run only")
	t.Setenv("I2P_ENABLED", "yes")
	t.Setenv("SMTP_HOST", "mail.example.test")
	t.Setenv("SMTP_PORT", "2525")
	t.Setenv("SMTP_USERNAME", "mailer")
	t.Setenv("SMTP_PASSWORD", "smtp-init-secret")
	t.Setenv("SMTP_TLS", "starttls")
	t.Setenv("SMTP_FROM_NAME", "Nexus")
	t.Setenv("SMTP_FROM_EMAIL", "nexus@example.test")
	t.Setenv("DATABASE_URL", "postgres://dbuser:db-init-secret@db.example.test/nexus")

	path, err := EnsureFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load seeded configuration: %v", err)
	}
	if cfg.Server.Branding.Title != "Seeded Nexus" || cfg.Server.Branding.Tagline != "First run only" || !cfg.Server.I2P.Enabled {
		t.Fatalf("branding or I2P init values were not seeded: branding=%+v i2p=%+v", cfg.Server.Branding, cfg.Server.I2P)
	}
	smtp := cfg.Server.Notifications.Email
	if smtp.SMTP.Host != "mail.example.test" || smtp.SMTP.Port != 2525 || smtp.SMTP.Username != "mailer" || smtp.SMTP.Password != "smtp-init-secret" || smtp.SMTP.TLS != "starttls" || smtp.From.Name != "Nexus" || smtp.From.Email != "nexus@example.test" {
		t.Fatalf("SMTP init values were not seeded: %+v", smtp)
	}
	if cfg.Server.Database.URL != "postgres://dbuser:db-init-secret@db.example.test/nexus" || cfg.Database.URL != cfg.Server.Database.URL || cfg.Database.Driver != "pgx" || cfg.Server.Database.Driver != "pgx" {
		t.Fatalf("database URL init value was not restored to canonical and runtime config: server=%+v alias=%+v", cfg.Server.Database, cfg.Database)
	}
	for _, warning := range cfg.Warnings {
		if strings.Contains(warning, "database.driver does not match database.url scheme") {
			t.Fatalf("first-run database URL produced a driver mismatch warning: %q", warning)
		}
	}
	configData, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(configData), "driver: pgx") {
		t.Fatal("first-run server.yml did not save the driver selected by DATABASE_URL")
	}
	if strings.Contains(string(configData), "smtp-init-secret") || strings.Contains(string(configData), "db-init-secret") || strings.Contains(string(configData), "SMTP_PASSWORD") {
		t.Fatal("generated server.yml contains a secret or environment reference")
	}
	secretsPath := filepath.Join(dir, "secrets.yml")
	secretData, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(secretData), "smtp-init-secret") != 1 || strings.Count(string(secretData), "db-init-secret") != 1 {
		t.Fatal("first-run credentials were not stored exactly once in secrets.yml")
	}
	if info, err := os.Stat(secretsPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml permissions = %v, %v", info, err)
	}

	t.Setenv("APPLICATION_NAME", "Changed after setup")
	t.Setenv("SMTP_PASSWORD", "replacement-secret")
	t.Setenv("DATABASE_URL", "postgres://changed:changed@other.example.test/other")
	if _, err := EnsureFile(dir); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("load existing configuration: %v", err)
	}
	if cfg.Server.Branding.Title != "Seeded Nexus" || cfg.Server.Notifications.Email.SMTP.Password != "smtp-init-secret" || cfg.Server.Database.URL != "postgres://dbuser:db-init-secret@db.example.test/nexus" {
		t.Fatal("init-only environment variables changed an existing configuration")
	}
}

func TestLoadDatabaseMirrorSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "server:\n  database:\n    driver: pgx\n    cache:\n      path: /var/lib/usenexus/db/cache.db\n      sync_interval: 45s\n      max_age: 2h\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	want := DatabaseMirrorConfig{Path: "/var/lib/usenexus/db/cache.db", SyncInterval: "45s", MaxAge: "2h"}
	if loaded.Database.Cache != want || loaded.Server.Database.Cache != want {
		t.Fatalf("loaded mirror settings = server:%+v alias:%+v, want %+v", loaded.Server.Database.Cache, loaded.Database.Cache, want)
	}
}

func TestEnsureFileSeedsSeparateDatabaseAndCacheSettingsOnce(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	for _, name := range []string{"DATABASE_URL", "DATABASE_DRIVER", "DB_TOKEN", "CACHE_URL"} {
		t.Setenv(name, "")
	}
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", "db.example.test")
	t.Setenv("DB_PORT", "5433")
	t.Setenv("DB_NAME", "usenexus")
	t.Setenv("DB_USER", "nexus")
	t.Setenv("DB_PASSWORD", "database-init-secret")
	t.Setenv("CACHE_TYPE", "redis")
	t.Setenv("CACHE_HOST", "cache.example.test")
	t.Setenv("CACHE_PORT", "6380")
	t.Setenv("CACHE_DB", "4")
	t.Setenv("CACHE_USER", "cache-user")
	t.Setenv("CACHE_PASSWORD", "cache-init-secret")

	path, err := EnsureFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load seeded connections: %v", err)
	}
	if cfg.Server.Database.Driver != "pgx" || cfg.Database.Driver != "pgx" || cfg.Server.Database.Host != "db.example.test" || cfg.Server.Database.Port != 5433 || cfg.Server.Database.Name != "usenexus" || cfg.Server.Database.Username != "nexus" || cfg.Server.Database.Password != "database-init-secret" {
		t.Fatalf("separate database settings were not seeded: server=%+v alias=%+v", cfg.Server.Database, cfg.Database)
	}
	if cfg.Server.Cache.Type != "redis" || cfg.Server.Cache.Host != "cache.example.test" || cfg.Server.Cache.Port != 6380 || cfg.Server.Cache.DB != 4 || cfg.Server.Cache.Username != "cache-user" || cfg.Server.Cache.Password != "cache-init-secret" {
		t.Fatalf("separate cache settings were not seeded: %+v", cfg.Server.Cache)
	}
	configData, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(configData), "database-init-secret") || strings.Contains(string(configData), "cache-init-secret") {
		t.Fatal("server.yml contains a database or cache credential")
	}
	secretData, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"database-init-secret", "cache-init-secret"} {
		if strings.Count(string(secretData), secret) != 1 {
			t.Errorf("secrets.yml does not contain %q exactly once", secret)
		}
	}

	t.Setenv("DB_HOST", "changed.example.test")
	t.Setenv("DB_PASSWORD", "changed-database-secret")
	t.Setenv("CACHE_HOST", "changed-cache.example.test")
	t.Setenv("CACHE_PASSWORD", "changed-cache-secret")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("reload saved connection settings: %v", err)
	}
	if cfg.Server.Database.Host != "db.example.test" || cfg.Server.Database.Password != "database-init-secret" || cfg.Server.Cache.Host != "cache.example.test" || cfg.Server.Cache.Password != "cache-init-secret" {
		t.Fatal("changed init-only variables replaced the saved connections")
	}
	if strings.Join(cfg.Warnings, "\n") == "" || !strings.Contains(strings.Join(cfg.Warnings, "\n"), "DB_HOST") || !strings.Contains(strings.Join(cfg.Warnings, "\n"), "CACHE_HOST") {
		t.Fatalf("changed init-only variables were not reported by name: %v", cfg.Warnings)
	}
}

func TestEnsureFileConnectionURLsWinOverSeparateSettings(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	t.Setenv("DATABASE_URL", "postgres://nexus:url-secret@db.example.test/usenexus")
	t.Setenv("DB_HOST", "ignored-db.example.test")
	t.Setenv("DB_PASSWORD", "ignored-db-secret")
	t.Setenv("CACHE_URL", "rediss://cache-user:cache-url-secret@cache.example.test:6380/2")
	t.Setenv("CACHE_HOST", "ignored-cache.example.test")
	t.Setenv("CACHE_PASSWORD", "ignored-cache-secret")
	for _, name := range []string{"DB_TYPE", "DATABASE_DRIVER", "DB_PORT", "DB_NAME", "DB_USER", "DB_TOKEN", "CACHE_TYPE", "CACHE_PORT", "CACHE_DB", "CACHE_USER"} {
		t.Setenv(name, "")
	}

	path, err := EnsureFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load URL-seeded connections: %v", err)
	}
	if cfg.Server.Database.URL != "postgres://nexus:url-secret@db.example.test/usenexus" || cfg.Server.Database.Driver != "pgx" || cfg.Server.Database.Host != "" {
		t.Fatal("database URL did not take precedence over separate fields")
	}
	if cfg.Server.Cache.URL != "rediss://cache-user:cache-url-secret@cache.example.test:6380/2" || cfg.Server.Cache.Type != "redis" || cfg.Server.Cache.Host != "localhost" {
		t.Fatal("cache URL did not take precedence over separate fields")
	}
	configData, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	secretData, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(configData), "url-secret") || strings.Contains(string(configData), "cache-url-secret") || strings.Contains(string(configData), "ignored-db-secret") || strings.Contains(string(configData), "ignored-cache-secret") {
		t.Fatal("server.yml contains URL or separate-field credentials")
	}
	if !strings.Contains(string(secretData), "url-secret") || !strings.Contains(string(secretData), "cache-url-secret") || strings.Contains(string(secretData), "ignored-db-secret") || strings.Contains(string(secretData), "ignored-cache-secret") {
		t.Fatal("secrets.yml did not contain only the winning URL credentials")
	}
	warnings := strings.Join(cfg.Warnings, "\n")
	if !strings.Contains(warnings, "DB_HOST") || !strings.Contains(warnings, "DB_PASSWORD") || !strings.Contains(warnings, "CACHE_HOST") || !strings.Contains(warnings, "CACHE_PASSWORD") {
		t.Fatalf("ignored variables were not named in warnings: %v", cfg.Warnings)
	}
}

func TestConnectionStringHasCredential(t *testing.T) {
	tests := []struct {
		name string
		url  string
		want bool
	}{
		{name: "username", url: "postgres://dbuser@db.example.test/nexus", want: true},
		{name: "password", url: "postgres://dbuser:secret@db.example.test/nexus", want: true},
		{name: "token query", url: "libsql://db.example.test?authToken=secret", want: true},
		{name: "credentialless", url: "file:/var/lib/nexus.db", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := connectionStringHasCredential(test.url); got != test.want {
				t.Fatalf("connectionStringHasCredential(%s) = %t, want %t", test.name, got, test.want)
			}
		})
	}
}

func TestLoadMigratesLegacyRootUsersAndDatabaseKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	legacy := "server: {}\nusers:\n  enabled: false\n  registration:\n    mode: private\ndatabase:\n  driver: sqlite\n"
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Users.Enabled || cfg.Server.Users.Enabled || cfg.Users.Registration.Mode != "private" {
		t.Fatalf("legacy users settings were not migrated: %+v", cfg.Users)
	}
	if cfg.Database.Driver != "sqlite" || cfg.Server.Database.Driver != "sqlite" {
		t.Fatalf("legacy database settings were not migrated: %+v", cfg.Server.Database)
	}
	updated, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(updated), "\nuser:\n") || strings.Contains(string(updated), "\nusers:\n") {
		t.Fatalf("legacy root users were not rewritten to user: %v", err)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || string(backup) != legacy {
		t.Fatalf("legacy configuration backup differs from original: %v", err)
	}
}

func TestLoadMigratesLegacyServerUsersToRootUser(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	original := "server:\n  users:\n    enabled: false\n    registration:\n      mode: private\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Users.Enabled || cfg.Users.Registration.Mode != "private" {
		t.Fatalf("legacy server.users settings were not migrated: %+v", cfg.Users)
	}
	updated, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(updated), "\nuser:\n") || strings.Contains(string(updated), "\n  users:\n") {
		t.Fatalf("legacy server.users section was not rewritten: %v", err)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || string(backup) != original {
		t.Fatalf("legacy server.users backup differs from original: %v", err)
	}
}

func TestMarshalConfigUsesCanonicalNestedUserAndDatabasePaths(t *testing.T) {
	encoded, err := yaml.Marshal(Default())
	if err != nil {
		t.Fatal(err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(encoded, &document); err != nil {
		t.Fatal(err)
	}
	root := document.Content[0]
	server := yamlMapNode(root, "server")
	if yamlMapNode(root, "user") == nil || yamlMapNode(root, "users") != nil || yamlMapNode(server, "users") != nil {
		t.Error("marshaled user settings are not under the canonical root user section")
	}
	if yamlMapNode(root, "db") == nil || yamlMapNode(server, "database") != nil || yamlMapNode(root, "database") != nil {
		t.Error("marshaled database settings do not use the canonical root db section")
	}
	if yamlMapNode(yamlMapNode(root, "web"), "csrf") == nil || yamlMapNode(server, "csrf") != nil {
		t.Error("marshaled CSRF settings do not use the canonical web.csrf path")
	}
	if yamlMapNode(yamlMapNode(root, "auth"), "partial_session_ttl") == nil || yamlMapNode(server, "auth") != nil {
		t.Error("marshaled authentication settings do not use the canonical root auth section")
	}
	log := yamlMapNode(root, "log")
	accessLog := yamlMapNode(log, "access")
	if yamlMapValue(accessLog, "type") != "apache" || yamlMapNode(accessLog, "format") != nil || yamlMapNode(log, "syslog") == nil {
		t.Error("marshaled log settings do not use canonical type and syslog paths")
	}
	notifyEmail := yamlMapNode(yamlMapNode(root, "notify"), "email")
	if yamlMapNode(notifyEmail, "smtp_host") == nil || yamlMapNode(notifyEmail, "smtp") != nil {
		t.Error("marshaled notification SMTP settings do not use the canonical flat keys")
	}
	for _, section := range []struct {
		canonical string
		legacy    string
	}{
		{"cache", "cache"}, {"log", "logs"}, {"ssl", "ssl"}, {"limit", "limits"},
		{"scheduler", "scheduler"}, {"metrics", "metrics"}, {"security", "security"},
	} {
		if yamlMapNode(root, section.canonical) == nil || yamlMapNode(server, section.legacy) != nil {
			t.Errorf("marshaled %s settings do not use the canonical root section", section.canonical)
		}
	}
	if yamlMapNode(root, "tor") == nil || yamlMapNode(server, "tor") != nil || yamlMapNode(root, "i2p") == nil || yamlMapNode(server, "i2p") != nil {
		t.Error("marshaled overlay settings are not under the canonical root sections")
	}
	var decoded Config
	if err := yaml.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.Server.Users.Enabled || decoded.Database.Driver != "sqlite" || decoded.Server.Database.Driver != "sqlite" || decoded.Server.Database.Cache.Path != "{data_dir}/db/cache.db" {
		t.Fatalf("canonical configuration did not round-trip: %+v", decoded.Server)
	}
}

func TestCanonicalAuthConfigSplitsLoginTTLFromProviders(t *testing.T) {
	cfg := Default()
	cfg.Auth.PartialSessionTTL = "10m"
	cfg.Server.Auth.OIDC = OIDCConfig{Enabled: true, Providers: []OIDCProvider{{Name: "example", Enabled: true, ClientID: "client"}}}
	encoded, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(encoded, &document); err != nil {
		t.Fatal(err)
	}
	root := document.Content[0]
	auth := yamlMapNode(root, "auth")
	if yamlMapValue(auth, "partial_session_ttl") != "10m" || yamlMapNode(auth, "oidc") == nil || yamlMapNode(yamlMapNode(root, "server"), "auth") != nil {
		t.Fatalf("authentication settings were not serialized under canonical auth: %s", encoded)
	}
	var decoded Config
	if err := yaml.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Auth.PartialSessionTTL != "10m" || !decoded.Server.Auth.OIDC.Enabled || len(decoded.Server.Auth.OIDC.Providers) != 1 || decoded.Server.Auth.OIDC.Providers[0].Name != "example" {
		t.Fatalf("canonical auth configuration did not round-trip: auth=%+v providers=%+v", decoded.Auth, decoded.Server.Auth)
	}
}

func TestCanonicalMetricsAndLokiSettingsRoundTrip(t *testing.T) {
	cfg := Default()
	cfg.Server.Metrics.Auth.Tokens["prometheus"] = "scrape-token"
	cfg.Server.Metrics.Auth.Tokens["grafana"] = "dashboard-token"
	cfg.Server.Metrics.Auth.Tokens["loki"] = "pull-token"
	cfg.Server.Logs.Remote.Loki = LokiLogConfig{
		Enabled: true, PushURL: "https://logs.example.test/loki/api/v1/push", TenantID: "tenant",
		ForwardDebug: true, Auth: LokiAuthConfig{Type: "bearer", BearerToken: "push-token"},
		Labels: map[string]string{"service": "usenexus", "environment": "prod"},
	}
	encoded, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(encoded, &document); err != nil {
		t.Fatal(err)
	}
	root := document.Content[0]
	metrics := yamlMapNode(root, "metrics")
	if yamlMapValue(yamlMapNode(metrics, "prometheus"), "token") != "scrape-token" || yamlMapValue(yamlMapNode(metrics, "grafana"), "token") != "dashboard-token" {
		t.Fatal("metrics service tokens were not promoted to canonical service paths")
	}
	loki := yamlMapNode(metrics, "loki")
	if yamlMapValue(loki, "url") != "https://logs.example.test/loki/api/v1/push" || yamlMapValue(yamlMapNode(loki, "token"), "push") != "push-token" || yamlMapValue(yamlMapNode(loki, "token"), "pull") != "pull-token" {
		t.Fatal("outbound or pull-status Loki settings were not promoted to metrics.loki")
	}
	if yamlMapNode(yamlMapNode(yamlMapNode(root, "log"), "remote"), "loki") != nil {
		t.Fatalf("Loki sink remained under the noncanonical log.remote path: %#v", yamlMapNode(yamlMapNode(yamlMapNode(root, "log"), "remote"), "loki"))
	}
	normalizeCanonicalSections(&document)
	normalizedLoki := yamlMapNode(yamlMapNode(yamlMapNode(yamlMapNode(root, "server"), "logs"), "remote"), "loki")
	if yamlMapValue(yamlMapNode(normalizedLoki, "auth"), "type") != "bearer" || yamlMapValue(yamlMapNode(normalizedLoki, "auth"), "bearer_token") != "push-token" {
		t.Fatalf("canonical Loki credentials were not decoded to the internal log model: %#v", normalizedLoki)
	}
	var decoded Config
	if err := yaml.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Server.Metrics.Auth.Tokens["prometheus"] != "scrape-token" || decoded.Server.Metrics.Auth.Tokens["grafana"] != "dashboard-token" || decoded.Server.Metrics.Auth.Tokens["loki"] != "pull-token" || decoded.Server.Logs.Remote.Loki.PushURL != "https://logs.example.test/loki/api/v1/push" || decoded.Server.Logs.Remote.Loki.Auth.BearerToken != "push-token" {
		t.Fatalf("canonical metrics settings did not round-trip: metrics=%+v loki=%+v", decoded.Server.Metrics, decoded.Server.Logs.Remote.Loki)
	}
}

func TestSaveYAMLConfigPromotesCanonicalSections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	original := "server:\n  cache:\n    type: memory\n    host: cache.internal\n  logs:\n    level: info\ncache:\n  type: redis\n"
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(original), &document); err != nil {
		t.Fatal(err)
	}
	if err := saveYAMLConfig(path, &document); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	root := document.Content[0]
	server := yamlMapNode(root, "server")
	cache := yamlMapNode(root, "cache")
	if cache == nil || yamlMapValue(cache, "type") != "redis" || yamlMapValue(cache, "host") != "cache.internal" || yamlMapNode(server, "cache") != nil {
		t.Fatalf("cache settings were not promoted with canonical precedence: %s", data)
	}
	logs := yamlMapNode(root, "log")
	if logs == nil || yamlMapValue(logs, "level") != "info" || yamlMapNode(server, "logs") != nil {
		t.Fatalf("log settings were not promoted to the canonical root: %s", data)
	}
}

func TestSaveSchedulerTaskSettingsPreservesOtherConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	original := "server:\n  address: 127.0.0.1\n  geoip:\n    enabled: true\n    deny_countries: [US]\nscheduler:\n  session_cleanup:\n    schedule: '@every 15m'\n    enabled: true\n    retry_on_fail: false\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveSchedulerTaskSettings(path, "session_cleanup", SchedulerTaskConfig{Schedule: "@every 10m", Enabled: false}); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	settings := loaded.Scheduler.Tasks["session_cleanup"]
	if settings.Schedule != "@every 10m" || settings.Enabled || settings.RetryOnFail {
		t.Fatalf("unexpected saved task settings: %+v", settings)
	}
	areaContents, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(areaContents), "@every 10m") || !strings.Contains(string(areaContents), "enabled: false") {
		t.Fatalf("scheduler settings were not written to server.yml: %s, %v", areaContents, err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(contents), "tasks:") || strings.Contains(string(contents), "server:\n  scheduler:") {
		t.Fatalf("saved scheduler configuration used a noncanonical shape: %s", contents)
	}
	if !strings.Contains(string(contents), "address: 127.0.0.1") {
		t.Fatalf("unrelated configuration was not preserved: %s", contents)
	}
	if !strings.Contains(string(areaContents), "deny_countries") {
		t.Fatalf("GeoIP settings were not preserved in server.yml: %s", areaContents)
	}
}

func TestDualPortEnvironmentOverride(t *testing.T) {
	t.Setenv("PORT", "8080,8443")
	cfg := Default()
	cfg.applyEnvironment()
	if cfg.Server.Port != 8080 || cfg.Server.HTTPSPort != 8443 {
		t.Fatalf("dual PORT override = %d,%d, want 8080,8443", cfg.Server.Port, cfg.Server.HTTPSPort)
	}
}

func TestOutputEnvironmentOverridesConfiguration(t *testing.T) {
	configured := false
	cfg := Default()
	cfg.Output.Emoji = &configured
	t.Setenv("USENEXUS_OUTPUT_EMOJI", "yes")
	cfg.applyEnvironment()
	if cfg.Output.Emoji == nil || !*cfg.Output.Emoji {
		t.Fatalf("emoji environment override = %v, want true", cfg.Output.Emoji)
	}

	t.Setenv("USENEXUS_OUTPUT_EMOJI", "invalid")
	cfg.applyEnvironment()
	if cfg.Output.Emoji == nil || !*cfg.Output.Emoji {
		t.Fatalf("invalid emoji environment value changed setting: %v", cfg.Output.Emoji)
	}
	if len(cfg.Warnings) == 0 {
		t.Fatal("invalid emoji environment value did not produce a warning")
	}
}

func TestLoadMigratesLegacyHTTPSPortInBaseAndDropIn(t *testing.T) {
	t.Run("base file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "server.yml")
		original := []byte("# Keep this comment.\nserver:\n  port: 8090\n  https_port: 8443\n  ssl:\n    enabled: false\n")
		if err := os.WriteFile(path, original, 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Server.Port != 8090 || cfg.Server.HTTPSPort != 8443 || cfg.Server.PortSpec != "8090,8443" || cfg.Server.SSL.Enabled {
			t.Fatalf("legacy dual-port migration produced unexpected settings: port=%d https=%d spec=%q ssl=%t", cfg.Server.Port, cfg.Server.HTTPSPort, cfg.Server.PortSpec, cfg.Server.SSL.Enabled)
		}
		migrated, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(migrated), "port: \"8090,8443\"") || strings.Contains(string(migrated), "https_port:") || !strings.Contains(string(migrated), "# Keep this comment.") {
			t.Fatalf("base configuration was not migrated in place with comments retained: %s", migrated)
		}
		backup, err := os.ReadFile(path + ".bak")
		if err != nil || !bytes.Equal(backup, original) {
			t.Fatalf("base migration backup differs from the original: %v", err)
		}
		info, err := os.Stat(path + ".bak")
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("base migration backup permissions = %v, %v; want 0600", info, err)
		}
	})

	t.Run("drop-in file", func(t *testing.T) {
		directory := t.TempDir()
		path := filepath.Join(directory, "server.yml")
		if err := os.WriteFile(path, []byte("server:\n  port: 8080\n"), 0600); err != nil {
			t.Fatal(err)
		}
		dropins := filepath.Join(directory, "server.d")
		if err := os.MkdirAll(dropins, 0700); err != nil {
			t.Fatal(err)
		}
		dropInPath := filepath.Join(dropins, "20-ports.yml")
		original := []byte("# Drop-in comment.\nserver:\n  port: 8091\n  https_port: 8444\n")
		if err := os.WriteFile(dropInPath, original, 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Server.Port != 8091 || cfg.Server.HTTPSPort != 8444 || cfg.Server.PortSpec != "8091,8444" {
			t.Fatalf("drop-in dual-port migration produced unexpected settings: port=%d https=%d spec=%q", cfg.Server.Port, cfg.Server.HTTPSPort, cfg.Server.PortSpec)
		}
		migrated, err := os.ReadFile(dropInPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(migrated), "port: \"8091,8444\"") || strings.Contains(string(migrated), "https_port:") || !strings.Contains(string(migrated), "# Drop-in comment.") {
			t.Fatalf("drop-in was not migrated in place with comments retained: %s", migrated)
		}
		backup, err := os.ReadFile(dropInPath + ".bak")
		if err != nil || !bytes.Equal(backup, original) {
			t.Fatalf("drop-in migration backup differs from the original: %v", err)
		}
	})
}

func TestLoadMigratesLegacyAdministratorSettingsInBaseAndDropIn(t *testing.T) {
	t.Run("base file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "server.yml")
		original := []byte("server:\n  admin:\n    email: legacy@example.test\n    path: legacy-admin\n    password: removed-password\n    token: removed-token\n    username: removed-user\n    two_factor:\n      enabled: true\n")
		if err := os.WriteFile(path, original, 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Server.Contact.Admin.Email != "legacy@example.test" || cfg.Server.AdminPath != "legacy-admin" {
			t.Fatalf("legacy administrator settings were not loaded canonically: email=%q path=%q", cfg.Server.Contact.Admin.Email, cfg.Server.AdminPath)
		}
		migrated, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, legacy := range []string{"server:\n  admin:\n", "removed-password", "removed-token", "removed-user", "two_factor:"} {
			if strings.Contains(string(migrated), legacy) {
				t.Errorf("legacy administrator value %q remained in the source: %s", legacy, migrated)
			}
		}
		if !strings.Contains(string(migrated), "email: legacy@example.test") || !strings.Contains(string(migrated), "admin_path: legacy-admin") {
			t.Fatalf("legacy administrator settings were not rewritten canonically: %s", migrated)
		}
		backup, err := os.ReadFile(path + ".bak")
		if err != nil || !bytes.Equal(backup, original) {
			t.Fatalf("administrator migration backup differs from the original: %v", err)
		}
	})

	t.Run("drop-in canonical values win", func(t *testing.T) {
		directory := t.TempDir()
		path := filepath.Join(directory, "server.yml")
		base := []byte("server:\n  admin_path: canonical-admin\n  contact:\n    admin:\n      email: canonical@example.test\n")
		if err := os.WriteFile(path, base, 0600); err != nil {
			t.Fatal(err)
		}
		dropins := filepath.Join(directory, "server.d")
		if err := os.MkdirAll(dropins, 0700); err != nil {
			t.Fatal(err)
		}
		dropInPath := filepath.Join(dropins, "20-admin.yml")
		original := []byte("server:\n  admin:\n    email: legacy@example.test\n    path: legacy-admin\n")
		if err := os.WriteFile(dropInPath, original, 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Server.Contact.Admin.Email != "canonical@example.test" || cfg.Server.AdminPath != "canonical-admin" {
			t.Fatalf("legacy administrator values overrode canonical settings: email=%q path=%q", cfg.Server.Contact.Admin.Email, cfg.Server.AdminPath)
		}
		migrated, err := os.ReadFile(dropInPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(migrated), "server:\n  admin:\n") || strings.Contains(string(migrated), "legacy@example.test") || strings.Contains(string(migrated), "legacy-admin") {
			t.Fatalf("shadowed legacy administrator settings were not removed: %s", migrated)
		}
		backup, err := os.ReadFile(dropInPath + ".bak")
		if err != nil || !bytes.Equal(backup, original) {
			t.Fatalf("drop-in administrator backup differs from the original: %v", err)
		}
	})
}

func TestLoadMigratesLegacyBrandingLabelsInBaseAndDropIn(t *testing.T) {
	t.Run("base file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "server.yml")
		original := []byte("# Legacy brand labels.\nserver:\n  title: Legacy Title\n  description: Legacy description\n")
		if err := os.WriteFile(path, original, 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Server.Branding.Title != "Legacy Title" || cfg.Server.Branding.Description != "Legacy description" {
			t.Fatalf("legacy branding labels were not loaded canonically: %+v", cfg.Server.Branding)
		}
		migrated, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(migrated), "server:\n  title:") || strings.Contains(string(migrated), "server:\n  description:") || !strings.Contains(string(migrated), "title: Legacy Title") || !strings.Contains(string(migrated), "description: Legacy description") || !strings.Contains(string(migrated), "# Legacy brand labels.") {
			t.Fatalf("legacy branding labels were not migrated in place: %s", migrated)
		}
		backup, err := os.ReadFile(path + ".bak")
		if err != nil || !bytes.Equal(backup, original) {
			t.Fatalf("branding migration backup differs from the original: %v", err)
		}
	})

	t.Run("drop-in canonical values win", func(t *testing.T) {
		directory := t.TempDir()
		path := filepath.Join(directory, "server.yml")
		base := []byte("server:\n  branding:\n    title: Canonical Title\n    description: Canonical description\n")
		if err := os.WriteFile(path, base, 0600); err != nil {
			t.Fatal(err)
		}
		dropins := filepath.Join(directory, "server.d")
		if err := os.MkdirAll(dropins, 0700); err != nil {
			t.Fatal(err)
		}
		dropInPath := filepath.Join(dropins, "20-branding.yml")
		original := []byte("server:\n  title: Legacy Title\n  description: Legacy description\n")
		if err := os.WriteFile(dropInPath, original, 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Server.Branding.Title != "Canonical Title" || cfg.Server.Branding.Description != "Canonical description" {
			t.Fatalf("legacy branding values overrode canonical settings: %+v", cfg.Server.Branding)
		}
		migrated, err := os.ReadFile(dropInPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(migrated), "\n  title:") || strings.Contains(string(migrated), "\n  description:") || strings.Contains(string(migrated), "Legacy") {
			t.Fatalf("shadowed legacy branding values remained in the drop-in: %s", migrated)
		}
		backup, err := os.ReadFile(dropInPath + ".bak")
		if err != nil || !bytes.Equal(backup, original) {
			t.Fatalf("drop-in branding backup differs from the original: %v", err)
		}
	})
}

func TestLoadOutputSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("output:\n  color: true\n  emoji: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Output.Color == nil || !*cfg.Output.Color || cfg.Output.Emoji == nil || *cfg.Output.Emoji {
		t.Fatalf("loaded output settings = %+v", cfg.Output)
	}
}

func TestSecretLoadersRejectInvalidPathsAndContent(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "setup_token.txt"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := EnsureSetupToken(dir); err == nil {
		t.Fatal("setup token directory was accepted")
	}
	if err := os.Remove(filepath.Join(dir, "setup_token.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "setup_token.txt"), []byte("invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := EnsureSetupToken(dir); err == nil {
		t.Fatal("malformed setup token hash was accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "installation.secret"), []byte("invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadLegacyInstallationSecret(dir); err == nil {
		t.Fatal("malformed installation key was accepted")
	}
}

func TestLoadMigratesLegacyDNSProviderAliases(t *testing.T) {
	t.Run("equal aliases are coalesced", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "server.yml")
		original := []byte("# Preserve this comment.\nserver:\n  ssl:\n    dns01:\n      provider: cloudflare\n    letsencrypt:\n      provider: cloudflare\n      enabled: true\n")
		if err := os.WriteFile(path, original, 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Server.SSL.LetsEncrypt.DNSProvider != "cloudflare" {
			t.Fatalf("migrated DNS provider = %q", cfg.Server.SSL.LetsEncrypt.DNSProvider)
		}
		migrated, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(migrated), "dns_provider: cloudflare") || strings.Contains(string(migrated), "\n      provider:") || !strings.Contains(string(migrated), "# Preserve this comment.") {
			t.Fatalf("legacy DNS provider aliases were not migrated in place: %s", migrated)
		}
		backup, err := os.ReadFile(path + ".bak")
		if err != nil || !bytes.Equal(backup, original) {
			t.Fatalf("DNS provider migration backup differs from the original: %v", err)
		}
	})

	t.Run("canonical provider wins over both aliases", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "server.yml")
		original := []byte("server:\n  ssl:\n    dns01:\n      provider: cloudflare\n    letsencrypt:\n      provider: route53\n      dns_provider: digitalocean\n")
		if err := os.WriteFile(path, original, 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Server.SSL.LetsEncrypt.DNSProvider != "digitalocean" {
			t.Fatalf("canonical DNS provider = %q", cfg.Server.SSL.LetsEncrypt.DNSProvider)
		}
		if strings.Contains(strings.Join(cfg.Warnings, "\n"), "configuration health degraded:") {
			t.Fatalf("canonical provider conflict degraded configuration: %v", cfg.Warnings)
		}
		migrated, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(migrated), "\n      provider:") {
			t.Fatalf("legacy aliases remained alongside canonical provider: %s", migrated)
		}
	})

	t.Run("conflicting aliases are preserved and degrade configuration", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "server.yml")
		original := []byte("server:\n  ssl:\n    dns01:\n      provider: cloudflare\n    letsencrypt:\n      provider: route53\n")
		if err := os.WriteFile(path, original, 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Server.SSL.LetsEncrypt.DNSProvider != "" {
			t.Fatalf("conflicting provider aliases selected %q", cfg.Server.SSL.LetsEncrypt.DNSProvider)
		}
		if !bytes.Contains([]byte(strings.Join(cfg.Warnings, "\n")), []byte("configuration health degraded: conflicting legacy DNS provider aliases")) {
			t.Fatalf("conflicting provider warning missing: %v", cfg.Warnings)
		}
		degradedWarnings := 0
		for _, warning := range cfg.Warnings {
			if strings.HasPrefix(warning, "configuration health degraded:") {
				degradedWarnings++
			}
			if strings.Contains(warning, "unknown configuration key") {
				t.Fatalf("known legacy DNS aliases produced an unknown-key warning: %v", cfg.Warnings)
			}
		}
		if degradedWarnings != 1 {
			t.Fatalf("degraded warnings = %d, want 1: %v", degradedWarnings, cfg.Warnings)
		}
		contents, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(contents, original) {
			t.Fatalf("conflicting source was not preserved: %v", err)
		}
		backup, err := os.ReadFile(path + ".bak")
		if err != nil || !bytes.Equal(backup, original) {
			t.Fatalf("conflicting provider backup differs from the original: %v", err)
		}
	})
}

func TestLegacyDNSProviderAliasYieldsToCanonicalDropInLayer(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  ssl:\n    letsencrypt:\n      dns_provider: route53\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropIns := filepath.Join(directory, "server.d")
	if err := os.MkdirAll(dropIns, 0700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropIns, "20-dns.yml")
	original := []byte("server:\n  ssl:\n    dns01:\n      provider: cloudflare\n")
	if err := os.WriteFile(dropInPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.SSL.LetsEncrypt.DNSProvider != "route53" {
		t.Fatalf("legacy alias overrode canonical provider: %q", cfg.Server.SSL.LetsEncrypt.DNSProvider)
	}
	migrated, err := os.ReadFile(dropInPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(migrated), "provider:") {
		t.Fatalf("shadowed legacy provider remained in drop-in: %s", migrated)
	}
	backup, err := os.ReadFile(dropInPath + ".bak")
	if err != nil || !bytes.Equal(backup, original) {
		t.Fatalf("shadowed provider backup differs from original: %v", err)
	}
}

func TestLoadNormalizesSecurityHeaderConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "web:\n  hsts:\n    max_age_seconds: -1\n  headers:\n    coop: invalid\n    nel:\n      max_age_seconds: -1\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Web.HSTS.MaxAgeSeconds != 63072000 || loaded.Web.Headers.COOP != "unsafe-none" || loaded.Web.Headers.NEL.MaxAgeSeconds != 2592000 {
		t.Fatalf("invalid security header configuration was not normalized: web=%+v", loaded.Web)
	}
	for _, key := range []string{"web.hsts.max_age_seconds", "web.headers.coop", "web.headers.nel.max_age_seconds"} {
		found := false
		for _, warning := range loaded.Warnings {
			if strings.Contains(warning, key) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("invalid %s did not produce a warning: %v", key, loaded.Warnings)
		}
	}
}
