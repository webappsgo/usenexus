package config

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/usenexus/src/common/i18n"
	appPaths "github.com/webappsgo/usenexus/src/paths"
	secretcrypt "github.com/webappsgo/usenexus/src/secret"
	"gopkg.in/yaml.v3"
)

type Config struct {
	Server         ServerConfig         `yaml:"server"`
	ConfigPath     DirectoryConfig      `yaml:"config"`
	DataPath       DirectoryConfig      `yaml:"data"`
	Debug          DebugConfig          `yaml:"debug"`
	Output         OutputConfig         `yaml:"output"`
	NNTP           NNTPConfig           `yaml:"nntp"`
	SMTPIn         SMTPInConfig         `yaml:"smtp_in"`
	SMTPSubmission SMTPSubmissionConfig `yaml:"smtp_submission"`
	SMTPS          SMTPSConfig          `yaml:"smtps"`
	Users          UsersConfig          `yaml:"user" json:"-"`
	Auth           AuthConfig           `yaml:"auth"`
	Database       DatabaseConfig       `yaml:"-" json:"-"`
	MongoDB        MongoDBConfig        `yaml:"mongodb"`
	Web            WebConfig            `yaml:"web"`
	Scheduler      SchedulerConfig      `yaml:"scheduler"`
	Healthz        HealthzConfig        `yaml:"healthz"`
	CLI            CLIConfig            `yaml:"cli"`
	Warnings       []string             `yaml:"-"`
}

type LoadOptions struct {
	PortOverridden bool
}

// WarnInvalidLayer reports an invalid setting that is ignored while resolving
// configuration precedence.
func WarnInvalidLayer(setting string) {
	slog.Warn("invalid application setting; ignoring this layer", "setting", setting)
}

type OutputConfig struct {
	Color *bool `yaml:"color"`
	Emoji *bool `yaml:"emoji"`
}

type DirectoryConfig struct {
	Dir string `yaml:"dir"`
}

type DebugConfig struct {
	Pprof                bool   `yaml:"pprof"`
	LogQueries           bool   `yaml:"log_queries"`
	LogCache             bool   `yaml:"log_cache"`
	LogBodies            bool   `yaml:"log_bodies"`
	MaxBodyLogSize       string `yaml:"max_body_log_size"`
	BlockProfileRate     int    `yaml:"block_profile_rate"`
	MutexProfileFraction int    `yaml:"mutex_profile_fraction"`
	RuntimeEndpoints     bool   `yaml:"runtime_endpoints"`
}

func DefaultDebugConfig() DebugConfig {
	return DebugConfig{Pprof: true, LogQueries: true, LogCache: true, MaxBodyLogSize: "10KB", BlockProfileRate: 1, MutexProfileFraction: 1, RuntimeEndpoints: true}
}

type URLDetectionConfig struct {
	Learning     bool   `yaml:"learning" json:"learning"`
	MinSamples   int    `yaml:"min_samples" json:"min_samples"`
	SampleWindow string `yaml:"sample_window" json:"sample_window"`
	LogChanges   bool   `yaml:"log_changes" json:"log_changes"`
	LiveReload   bool   `yaml:"live_reload" json:"live_reload"`
}

func (c Config) MarshalYAML() (any, error) {
	type plain Config
	encoded := plain(c)
	encoded.Database = DatabaseConfig{}
	encoded.Server.Database = c.Database
	encoded.Server.CSRF = c.Server.CSRF
	encoded.Web.CSRF = c.Server.CSRF
	data, err := yaml.Marshal(encoded)
	if err != nil {
		return nil, err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if len(document.Content) == 0 {
		return encoded, nil
	}
	root := document.Content[0]
	server := yamlMapNode(root, "server")
	if server != nil {
		for _, section := range []string{"tor", "i2p"} {
			if value := yamlMapNode(server, section); value != nil {
				removeYAMLMapValue(server, section)
				setYAMLNode(root, section, value)
			}
		}
	}
	promoteCanonicalServerSections(&document)
	promoteCanonicalServerAuth(&document)
	promoteServerCSRF(&document)
	promoteDatabaseSettings(&document)
	return root, nil
}

type ServerConfig struct {
	Cluster                ClusterIdentityConfig   `yaml:"cluster"`
	Database               DatabaseConfig          `yaml:"database"`
	Cache                  CacheConfig             `yaml:"cache"`
	BaseURL                string                  `yaml:"baseurl"`
	Compression            ServerCompressionConfig `yaml:"compression"`
	Address                string                  `yaml:"address"`
	Port                   int                     `yaml:"port"`
	PortSpec               string                  `yaml:"-"`
	HTTPSPort              int                     `yaml:"https_port"`
	URLDetection           URLDetectionConfig      `yaml:"url_detection"`
	TrustedProxies         TrustedProxiesConfig    `yaml:"trusted_proxies"`
	AdminPath              string                  `yaml:"admin_path"`
	APIVersion             string                  `yaml:"api_version"`
	Mode                   string                  `yaml:"mode"`
	Daemonize              bool                    `yaml:"daemonize"`
	PIDFile                bool                    `yaml:"pidfile"`
	I18N                   I18NConfig              `yaml:"i18n"`
	FQDN                   string                  `yaml:"fqdn"`
	PublicOrigin           string                  `yaml:"public_origin"`
	Session                SessionConfig           `yaml:"session"`
	CSRF                   CSRFConfig              `yaml:"csrf"`
	SSL                    SSLConfig               `yaml:"ssl"`
	Privacy                PrivacyConfig           `yaml:"privacy"`
	Tracking               TrackingConfig          `yaml:"tracking"`
	Contact                ContactConfig           `yaml:"contact"`
	Branding               BrandingConfig          `yaml:"branding"`
	Pages                  PagesConfig             `yaml:"pages"`
	Notifications          NotificationsConfig     `yaml:"notifications"`
	Webhooks               WebhooksConfig          `yaml:"webhooks"`
	Update                 UpdateConfig            `yaml:"update"`
	Metrics                MetricsConfig           `yaml:"metrics"`
	GeoIP                  GeoIPConfig             `yaml:"geoip"`
	Security               SecurityConfig          `yaml:"security"`
	Auth                   ExternalAuthConfig      `yaml:"auth"`
	Orgs                   OrgsConfig              `yaml:"orgs"`
	Users                  UsersConfig             `yaml:"-"`
	Features               FeaturesConfig          `yaml:"features"`
	SEO                    SEOConfig               `yaml:"seo"`
	RateLimit              RateLimitConfig         `yaml:"rate_limit"`
	Limits                 ServerLimitsConfig      `yaml:"limits"`
	Logs                   ServerLogsConfig        `yaml:"logs"`
	Backup                 BackupConfig            `yaml:"backup"`
	Import                 ImportConfig            `yaml:"import"`
	Restore                RestoreConfig           `yaml:"restore"`
	Maintenance            MaintenanceConfig       `yaml:"maintenance"`
	Compliance             ComplianceConfig        `yaml:"compliance"`
	Tor                    TorConfig               `yaml:"tor"`
	I2P                    I2PConfig               `yaml:"i2p"`
	OperatorToken          string                  `yaml:"-" json:"-"`
	OperatorTokenGenerated bool                    `yaml:"-" json:"-"`
	OperatorTokenInvalid   bool                    `yaml:"-" json:"-"`
	DebugEnabled           bool                    `yaml:"-" json:"-"`
}

type ClusterIdentityConfig struct {
	ID          string `yaml:"id"`
	DisplayName string `yaml:"display_name"`
	PublicURL   string `yaml:"public_url"`
}

// UnmarshalYAML accepts the legacy integer port and the current single/dual port syntax.
func (c *ServerConfig) UnmarshalYAML(node *yaml.Node) error {
	type plain ServerConfig
	copy := *node
	copy.Content = append([]*yaml.Node(nil), node.Content...)
	portText := ""
	for i := 0; i+1 < len(copy.Content); i += 2 {
		if copy.Content[i].Value == "port" {
			portNode := copy.Content[i+1]
			if portNode.Kind != yaml.ScalarNode {
				return errors.New("server.port must be a number or port string")
			}
			portText = portNode.Value
			copy.Content = append(copy.Content[:i], copy.Content[i+2:]...)
			break
		}
	}
	decoded := plain(*c)
	if err := copy.Decode(&decoded); err != nil {
		return err
	}
	*c = ServerConfig(decoded)
	if portText == "" {
		return nil
	}
	httpPort, httpsPort, dual, err := ParsePortSpec(portText)
	if err != nil {
		c.Port = 0
		c.PortSpec = portText
		return nil
	}
	c.Port, c.PortSpec = httpPort, portText
	if dual {
		c.HTTPSPort = httpsPort
	}
	return nil
}

// ParsePortSpec parses a single listen port or an HTTP,HTTPS pair.
func ParsePortSpec(value string) (httpPort, httpsPort int, dual bool, err error) {
	parts := strings.Split(strings.TrimSpace(value), ",")
	if len(parts) < 1 || len(parts) > 2 {
		return 0, 0, false, errors.New("port must be one number or an HTTP,HTTPS pair")
	}
	ports := make([]int, len(parts))
	for i, part := range parts {
		port, parseErr := strconv.Atoi(strings.TrimSpace(part))
		if parseErr != nil || port < 1 || port > 65535 {
			return 0, 0, false, errors.New("each listen port must be between 1 and 65535")
		}
		ports[i] = port
	}
	if len(ports) == 1 {
		return ports[0], 0, false, nil
	}
	if ports[0] == ports[1] {
		return 0, 0, false, errors.New("HTTP and HTTPS ports must differ")
	}
	return ports[0], ports[1], true, nil
}

type I18NConfig struct {
	DefaultLanguage    string   `yaml:"default_language"`
	AvailableLanguages []string `yaml:"available_languages"`
}

type SessionConfig struct {
	Admin            AdminSessionConfig `yaml:"admin"`
	User             UserSessionConfig  `yaml:"user"`
	ExtendOnActivity bool               `yaml:"extend_on_activity"`
	Secure           string             `yaml:"secure"`
	HTTPOnly         bool               `yaml:"http_only"`
	SameSite         string             `yaml:"same_site"`
}

type CSRFConfig struct {
	Enabled     bool     `yaml:"enabled"`
	Secure      string   `yaml:"secure"`
	ExemptPaths []string `yaml:"exempt_paths"`
}

type AdminSessionConfig struct {
	CookieName  string `yaml:"cookie_name"`
	MaxAge      string `yaml:"max_age"`
	IdleTimeout string `yaml:"idle_timeout"`
}

type UserSessionConfig struct {
	CookieName  string `yaml:"cookie_name"`
	MaxAge      string `yaml:"max_age"`
	IdleTimeout string `yaml:"idle_timeout"`
}

type ServerLogsConfig struct {
	Dir      string            `yaml:"dir"`
	Level    string            `yaml:"level"`
	Defaults LogDefaultsConfig `yaml:"defaults"`
	Access   LogFileConfig     `yaml:"access"`
	Server   LogFileConfig     `yaml:"server"`
	Error    LogFileConfig     `yaml:"error"`
	Audit    AuditLogConfig    `yaml:"audit"`
	Security LogFileConfig     `yaml:"security"`
	Debug    LogFileConfig     `yaml:"debug"`
	Remote   RemoteLogsConfig  `yaml:"remote"`
}

type LogDefaultsConfig struct {
	Custom   string `yaml:"custom"`
	Rotate   string `yaml:"rotate"`
	Keep     string `yaml:"keep"`
	Compress bool   `yaml:"compress"`
}

type LogFileConfig struct {
	Enabled  *bool  `yaml:"enabled"`
	Format   string `yaml:"format"`
	Filename string `yaml:"filename"`
	Custom   string `yaml:"custom"`
	Rotate   string `yaml:"rotate"`
	Keep     string `yaml:"keep"`
	Compress bool   `yaml:"-"`
}

type RemoteLogsConfig struct {
	Loki   LokiLogConfig   `yaml:"loki"`
	Syslog SyslogLogConfig `yaml:"syslog"`
}

type LokiLogConfig struct {
	Enabled       bool              `yaml:"enabled"`
	ForwardDebug  bool              `yaml:"forward_debug"`
	PushURL       string            `yaml:"push_url"`
	TenantID      string            `yaml:"tenant_id"`
	Auth          LokiAuthConfig    `yaml:"auth"`
	Labels        map[string]string `yaml:"labels"`
	BatchSize     int               `yaml:"batch_size"`
	FlushInterval string            `yaml:"flush_interval"`
	QueueCapacity int               `yaml:"queue_capacity"`
}

type LokiAuthConfig struct {
	Type        string `yaml:"type"`
	BearerToken string `yaml:"bearer_token"`
	Username    string `yaml:"username"`
	Password    string `yaml:"password"`
}

type SyslogLogConfig struct {
	Enabled      bool            `yaml:"enabled"`
	ForwardDebug bool            `yaml:"forward_debug"`
	Address      string          `yaml:"address"`
	Transport    string          `yaml:"transport"`
	AppName      string          `yaml:"app_name"`
	Facility     string          `yaml:"facility"`
	TLS          SyslogTLSConfig `yaml:"tls"`
}

type SyslogTLSConfig struct {
	VerifyPeer     *bool  `yaml:"verify_peer"`
	CAFile         string `yaml:"ca_file"`
	ClientCertFile string `yaml:"client_cert_file"`
	ClientKeyFile  string `yaml:"client_key_file"`
}

type ServerLimitsConfig struct {
	MaxBodySize       string `yaml:"max_body_size"`
	MaxActiveRequests *int   `yaml:"max_active_requests"`
	ReadTimeout       string `yaml:"read_timeout"`
	WriteTimeout      string `yaml:"write_timeout"`
	IdleTimeout       string `yaml:"idle_timeout"`
}

type ServerCompressionConfig struct {
	Enabled bool     `yaml:"enabled"`
	Level   int      `yaml:"level"`
	Types   []string `yaml:"types"`
}

func DefaultServerLimitsConfig() ServerLimitsConfig {
	return ServerLimitsConfig{MaxBodySize: "10MB", ReadTimeout: "30s", WriteTimeout: "30s", IdleTimeout: "120s"}
}

func DefaultServerCompressionConfig() ServerCompressionConfig {
	return ServerCompressionConfig{Enabled: true, Level: 5, Types: []string{"text/html", "text/css", "text/javascript", "application/json", "application/xml"}}
}

func (limits ServerLimitsConfig) Durations() (time.Duration, time.Duration, time.Duration) {
	defaults := DefaultServerLimitsConfig()
	read, _ := parseConfigDuration(limits.ReadTimeout)
	write, _ := parseConfigDuration(limits.WriteTimeout)
	idle, _ := parseConfigDuration(limits.IdleTimeout)
	if read <= 0 {
		read, _ = parseConfigDuration(defaults.ReadTimeout)
	}
	if write <= 0 {
		write, _ = parseConfigDuration(defaults.WriteTimeout)
	}
	if idle <= 0 {
		idle, _ = parseConfigDuration(defaults.IdleTimeout)
	}
	return read, write, idle
}

func ValidateServerLimits(settings ServerLimitsConfig) error {
	if settings.MaxBodySize != "" && !validByteSize(settings.MaxBodySize) {
		return errors.New("server.limits.max_body_size must be a positive byte size")
	}
	if settings.MaxActiveRequests != nil && (*settings.MaxActiveRequests < 1 || *settings.MaxActiveRequests > 65536) {
		return errors.New("server.limits.max_active_requests must be between 1 and 65536")
	}
	for key, value := range map[string]string{"read_timeout": settings.ReadTimeout, "write_timeout": settings.WriteTimeout, "idle_timeout": settings.IdleTimeout} {
		if _, err := parseConfigDuration(value); err != nil {
			return fmt.Errorf("server.limits.%s must be a positive duration with a unit", key)
		}
	}
	return nil
}

func ValidateServerCompression(settings ServerCompressionConfig) error {
	if settings.Level < 1 || settings.Level > 9 {
		return errors.New("server.compression.level must be between 1 and 9")
	}
	if len(settings.Types) == 0 || len(settings.Types) > 64 {
		return errors.New("server.compression.types must contain between 1 and 64 MIME types")
	}
	seen := make(map[string]bool, len(settings.Types))
	for _, contentType := range settings.Types {
		mediaType := strings.TrimSpace(strings.ToLower(contentType))
		parsedType, params, err := mime.ParseMediaType(mediaType)
		if err != nil || !strings.Contains(mediaType, "/") || len(params) != 0 || parsedType != mediaType || seen[mediaType] {
			return errors.New("server.compression.types must contain unique MIME types")
		}
		seen[mediaType] = true
	}
	return nil
}

func ValidateBaseURL(value string) error {
	if value == "" || value == "/" {
		return nil
	}
	if !strings.HasPrefix(value, "/") || strings.Contains(value, "//") || strings.ContainsAny(value, "?#\\\r\n\x00%") {
		return errors.New("server.baseurl must be / or a URL path prefix")
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == "." || segment == ".." {
			return errors.New("server.baseurl must not contain dot segments")
		}
	}
	return nil
}

func EffectiveMaxActiveRequests(override *int, logicalCPUs int) int {
	if override != nil && *override >= 1 && *override <= 65536 {
		return *override
	}
	if logicalCPUs < 1 {
		logicalCPUs = 1
	}
	limit := logicalCPUs * 64
	if limit < 32 {
		return 32
	}
	if limit > 4096 {
		return 4096
	}
	return limit
}

func SaveServerLimitsSettings(configPath string, settings ServerLimitsConfig) error {
	if err := ValidateServerLimits(settings); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "security.yml")
	if err != nil {
		return err
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	limits := ensureYAMLMapValue(server, "limits")
	setYAMLScalar(limits, "read_timeout", settings.ReadTimeout, "!!str")
	setYAMLScalar(limits, "write_timeout", settings.WriteTimeout, "!!str")
	setYAMLScalar(limits, "idle_timeout", settings.IdleTimeout, "!!str")
	return saveAreaDocument(configPath, "security.yml", document)
}

func SaveServerLogLevel(configPath, level string) error {
	level = strings.ToLower(strings.TrimSpace(level))
	if level != "debug" && level != "info" && level != "warn" && level != "error" {
		return errors.New("server.logs.level must be debug, info, warn, or error")
	}
	_, document, err := readAreaDocumentForSave(configPath, "logs.yml")
	if err != nil {
		return err
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	logs := ensureYAMLMapValue(server, "logs")
	setYAMLScalar(logs, "level", level, "!!str")
	return saveAreaDocument(configPath, "logs.yml", document)
}

func SaveServerLiveSettings(configPath string, limits ServerLimitsConfig, level string) error {
	if err := ValidateServerLimits(limits); err != nil {
		return err
	}
	level = strings.ToLower(strings.TrimSpace(level))
	if level != "debug" && level != "info" && level != "warn" && level != "error" {
		return errors.New("server.logs.level must be debug, info, warn, or error")
	}
	paths := []string{filepath.Join(filepath.Dir(configPath), "server.d", "security.yml"), filepath.Join(filepath.Dir(configPath), "server.d", "logs.yml")}
	backups := make([][]byte, len(paths))
	existed := make([]bool, len(paths))
	for i, path := range paths {
		data, err := os.ReadFile(path)
		if err == nil {
			backups[i], existed[i] = data, true
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	restore := func() error {
		var restoreErr error
		for i, path := range paths {
			var err error
			if existed[i] {
				err = os.WriteFile(path, backups[i], 0600)
			} else {
				err = os.Remove(path)
				if errors.Is(err, os.ErrNotExist) {
					err = nil
				}
			}
			if err != nil {
				restoreErr = errors.Join(restoreErr, err)
			}
		}
		return restoreErr
	}
	if err := SaveServerLimitsSettings(configPath, limits); err != nil {
		return err
	}
	if err := SaveServerLogLevel(configPath, level); err != nil {
		if restoreErr := restore(); restoreErr != nil {
			return errors.Join(err, fmt.Errorf("restore prior runtime settings: %w", restoreErr))
		}
		return err
	}
	return nil
}

func EffectiveLogLevel(level, mode string) string {
	level = strings.ToLower(strings.TrimSpace(level))
	if level == "debug" || level == "info" || level == "warn" || level == "error" {
		return level
	}
	if mode == "development" || mode == "debug" {
		return "debug"
	}
	return "info"
}

type AuditLogConfig struct {
	Enabled          bool             `yaml:"enabled"`
	Filename         string           `yaml:"filename"`
	Format           string           `yaml:"format"`
	Rotate           string           `yaml:"rotate"`
	Keep             string           `yaml:"keep"`
	Compress         *bool            `yaml:"compress"`
	Group            string           `yaml:"group"`
	Events           AuditEventConfig `yaml:"events"`
	MaskUsernames    bool             `yaml:"mask_usernames"`
	IncludeUserAgent bool             `yaml:"include_user_agent"`
}

type AuditEventConfig struct {
	Authentication bool `yaml:"authentication"`
	Configuration  bool `yaml:"configuration"`
	Security       bool `yaml:"security"`
	Tokens         bool `yaml:"tokens"`
	Users          bool `yaml:"users"`
	Backup         bool `yaml:"backup"`
	Server         bool `yaml:"server"`
	Cluster        bool `yaml:"cluster"`
	TokenUsage     bool `yaml:"token_usage"`
}

type UpdateConfig struct {
	Branch          string `yaml:"branch"`
	AutoInstall     bool   `yaml:"auto_install"`
	DeferDays       int    `yaml:"defer_days"`
	CLIMinVersion   string `yaml:"cli_min_version"`
	AgentMinVersion string `yaml:"agent_min_version"`
}

type CLIConfig struct {
	BinaryDownload CLIBinaryDownloadConfig `yaml:"binary_download"`
}

type CLIBinaryDownloadConfig struct {
	Dir         string `yaml:"dir"`
	RequireAuth bool   `yaml:"require_auth"`
}

type TorConfig struct {
	Binary                    string `yaml:"binary"`
	Expose                    bool   `yaml:"expose"`
	ContactEmail              string `yaml:"contact_email"`
	UseNetwork                bool   `yaml:"use_network"`
	AllowUserPreference       bool   `yaml:"allow_user_preference"`
	MaxCircuits               int    `yaml:"max_circuits"`
	StartupTimeout            int    `yaml:"startup_timeout"`
	CircuitTimeout            int    `yaml:"circuit_timeout"`
	BootstrapTimeout          int    `yaml:"bootstrap_timeout"`
	SafeLogging               bool   `yaml:"safe_logging"`
	MaxStreamsPerCircuit      int    `yaml:"max_streams_per_circuit"`
	CloseCircuitOnStreamLimit bool   `yaml:"close_circuit_on_stream_limit"`
	BandwidthRate             string `yaml:"bandwidth_rate"`
	BandwidthBurst            string `yaml:"bandwidth_burst"`
	MaxMonthlyBandwidth       string `yaml:"max_monthly_bandwidth"`
	NumIntroPoints            int    `yaml:"num_intro_points"`
	VirtualPort               int    `yaml:"virtual_port"`
}

type I2PConfig struct {
	Enabled          bool   `yaml:"enabled"`
	Expose           bool   `yaml:"expose"`
	Binary           string `yaml:"binary"`
	SAMAddress       string `yaml:"sam_address"`
	VirtualPort      int    `yaml:"virtual_port"`
	InboundLength    int    `yaml:"inbound_length"`
	OutboundLength   int    `yaml:"outbound_length"`
	InboundQuantity  int    `yaml:"inbound_quantity"`
	OutboundQuantity int    `yaml:"outbound_quantity"`
	SignatureType    int    `yaml:"signature_type"`
	BootstrapTimeout int    `yaml:"bootstrap_timeout"`
}

type HealthzConfig struct {
	Root HealthzRootConfig `yaml:"root"`
}

type HealthzRootConfig struct {
	Enabled bool `yaml:"enabled"`
}

type RateLimitConfig struct {
	Read         RateLimitClassConfig `yaml:"read" json:"read"`
	Write        RateLimitClassConfig `yaml:"write" json:"write"`
	Health       RateLimitClassConfig `yaml:"health" json:"health"`
	Strict       RateLimitClassConfig `yaml:"strict" json:"strict"`
	AuthFailures RateLimitClassConfig `yaml:"auth_failures" json:"auth_failures"`
	GlobalBurst  int                  `yaml:"global_burst" json:"global_burst"`
	Auth         RateLimitAuthConfig  `yaml:"auth" json:"auth"`
}

type RateLimitClassConfig struct {
	Requests int `yaml:"requests" json:"requests"`
	Window   int `yaml:"window" json:"window"`
}

type RateLimitAuthConfig struct {
	Login         RateLimitClassConfig `yaml:"login" json:"login"`
	PasswordReset RateLimitClassConfig `yaml:"password_reset" json:"password_reset"`
	Registration  RateLimitClassConfig `yaml:"registration" json:"registration"`
	FileUpload    RateLimitClassConfig `yaml:"file_upload" json:"file_upload"`
}

type SEOConfig struct {
	Keywords       []string           `yaml:"keywords"`
	Author         string             `yaml:"author"`
	OGImage        string             `yaml:"og_image"`
	TwitterHandle  string             `yaml:"twitter_handle"`
	TitleSeparator string             `yaml:"title_separator"`
	MetaTags       map[string]string  `yaml:"meta_tags"`
	Canonical      string             `yaml:"canonical"`
	NoIndex        bool               `yaml:"noindex"`
	Verification   VerificationConfig `yaml:"verification"`
	OpenGraph      OpenGraphConfig    `yaml:"opengraph"`
	Twitter        TwitterCardConfig  `yaml:"twitter"`
	Feed           FeedConfig         `yaml:"feed"`
	Sitemap        SitemapConfig      `yaml:"sitemap"`
}

type SitemapConfig struct {
	MaxURLs       int  `yaml:"max_urls" json:"max_urls"`
	IncludeImages bool `yaml:"include_images" json:"include_images"`
}

type VerificationConfig struct {
	Google    string                `yaml:"google" json:"google"`
	Bing      string                `yaml:"bing" json:"bing"`
	Yandex    string                `yaml:"yandex" json:"yandex"`
	Baidu     string                `yaml:"baidu" json:"baidu"`
	Pinterest string                `yaml:"pinterest" json:"pinterest"`
	Facebook  string                `yaml:"facebook" json:"facebook"`
	Custom    []VerificationMetaTag `yaml:"custom" json:"custom"`
}

type VerificationMetaTag struct {
	Name     string `yaml:"name,omitempty" json:"name,omitempty"`
	Property string `yaml:"property,omitempty" json:"property,omitempty"`
	Content  string `yaml:"content" json:"content"`
}

type OpenGraphConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Type     string `yaml:"type"`
	SiteName string `yaml:"site_name"`
}
type TwitterCardConfig struct {
	Enabled bool   `yaml:"enabled"`
	Card    string `yaml:"card"`
	Creator string `yaml:"creator"`
}

type FeedConfig struct {
	MaxItems int    `yaml:"max_items"`
	Title    string `yaml:"title"`
}

type TrustedProxiesConfig struct {
	Additional     []string `yaml:"additional"`
	ClientIPHeader string   `yaml:"client_ip_header"`
}

type FeaturesConfig struct {
	CustomDomains CustomDomainsConfig `yaml:"custom_domains"`
}

type GeoIPConfig struct {
	Enabled        bool                `yaml:"enabled" json:"enabled"`
	DenyCountries  []string            `yaml:"deny_countries" json:"deny_countries"`
	AllowCountries []string            `yaml:"allow_countries" json:"allow_countries"`
	Presets        map[string][]string `yaml:"presets" json:"presets"`
}

type SecurityConfig struct {
	Allowlist               []IPAllowlistEntry    `yaml:"allowlist"`
	Blocklists              BlocklistsConfig      `yaml:"blocklists"`
	IPBlock                 IPBlockConfig         `yaml:"ip_block"`
	IPBlocks                IPBlockHistoryConfig  `yaml:"ip_blocks"`
	AccountLockout          AccountLockoutConfig  `yaml:"account_lockout" json:"account_lockout"`
	Password                PasswordPolicyConfig  `yaml:"password"`
	MFA                     MFAConfig             `yaml:"mfa"`
	Tokens                  TokenExpiryConfig     `yaml:"tokens"`
	Reports                 SecurityReportsConfig `yaml:"reports"`
	EncryptionKey           string                `yaml:"-" json:"-"`
	EncryptionKeyVersion    int                   `yaml:"-" json:"-"`
	EncryptionKeyUnreadable bool                  `yaml:"-" json:"-"`
}

type AccountLockoutConfig struct {
	SoftLockAttempts      int    `yaml:"soft_lock_attempts" json:"soft_lock_attempts"`
	SoftLockWindow        string `yaml:"soft_lock_window" json:"soft_lock_window"`
	SoftLockDuration      string `yaml:"soft_lock_duration" json:"soft_lock_duration"`
	HardLockAttempts      int    `yaml:"hard_lock_attempts" json:"hard_lock_attempts"`
	HardLockWindow        string `yaml:"hard_lock_window" json:"hard_lock_window"`
	HardLockDuration      string `yaml:"hard_lock_duration" json:"hard_lock_duration"`
	PermanentLockAttempts int    `yaml:"permanent_lock_attempts" json:"permanent_lock_attempts"`
	PermanentLockWindow   string `yaml:"permanent_lock_window" json:"permanent_lock_window"`
}

type SecurityReportsConfig struct {
	RetentionDays int `yaml:"retention_days" json:"retention_days"`
}

type ContactConfig struct {
	Admin    ContactRoleConfig `yaml:"admin"`
	Security ContactRoleConfig `yaml:"security"`
	Abuse    ContactRoleConfig `yaml:"abuse"`
	General  ContactRoleConfig `yaml:"general"`
	DPO      ContactDPOConfig  `yaml:"dpo"`
}

type ContactRoleConfig struct {
	Email    string                `yaml:"email" json:"email"`
	Webhooks ContactWebhooksConfig `yaml:"webhooks" json:"webhooks"`
}
type ContactDPOConfig struct {
	Name  string `yaml:"name" json:"name"`
	Email string `yaml:"email" json:"email"`
}
type ContactWebhooksConfig struct {
	Telegram       string `yaml:"-" json:"-"`
	Discord        string `yaml:"-" json:"-"`
	Slack          string `yaml:"-" json:"-"`
	Generic        string `yaml:"-" json:"-"`
	TelegramSecret string `yaml:"-" json:"-"`
	DiscordSecret  string `yaml:"-" json:"-"`
	SlackSecret    string `yaml:"-" json:"-"`
	GenericSecret  string `yaml:"-" json:"-"`
}

type TokenExpiryConfig struct {
	DefaultExpiry    string `yaml:"default_expiry" json:"default_expiry"`
	MaxExpiry        string `yaml:"max_expiry" json:"max_expiry"`
	RotationReminder string `yaml:"rotation_reminder" json:"rotation_reminder"`
}

type PagesConfig struct {
	Content PageContentConfig `yaml:"content"`
	Help    HelpPageConfig    `yaml:"help"`
	Contact ContactPageConfig `yaml:"contact"`
}

type PageContentConfig struct {
	About   string `yaml:"about" json:"about"`
	Privacy string `yaml:"privacy" json:"privacy"`
	Terms   string `yaml:"terms" json:"terms"`
}

type ContactPageConfig struct {
	Enabled          bool                  `yaml:"enabled" json:"enabled"`
	Captcha          string                `yaml:"captcha" json:"captcha"`
	CaptchaSiteKey   string                `yaml:"captcha_site_key" json:"captcha_site_key"`
	CaptchaSecretKey string                `yaml:"-" json:"-"`
	Antispam         ContactAntispamConfig `yaml:"antispam" json:"antispam"`
	SuccessMessage   string                `yaml:"success_message" json:"success_message"`
}

type ContactAntispamConfig struct {
	Honeypot             bool     `yaml:"honeypot" json:"honeypot"`
	MinFillSeconds       int      `yaml:"min_fill_seconds" json:"min_fill_seconds"`
	MaxAgeSeconds        int      `yaml:"max_age_seconds" json:"max_age_seconds"`
	PerIP                int      `yaml:"per_ip" json:"per_ip"`
	PerEmail             int      `yaml:"per_email" json:"per_email"`
	Global               int      `yaml:"global" json:"global"`
	Window               string   `yaml:"window" json:"window"`
	MaxLinks             int      `yaml:"max_links" json:"max_links"`
	RejectMarkup         bool     `yaml:"reject_markup" json:"reject_markup"`
	BlockedWords         []string `yaml:"blocked_words" json:"blocked_words"`
	BlockedEmailDomains  []string `yaml:"blocked_email_domains" json:"blocked_email_domains"`
	Strikes              int      `yaml:"strikes" json:"strikes"`
	BanHours             int      `yaml:"ban_hours" json:"ban_hours"`
	ReviewMinSeconds     int      `yaml:"review_min_seconds" json:"review_min_seconds"`
	ReviewMaxSeconds     int      `yaml:"review_max_seconds" json:"review_max_seconds"`
	DuplicateWindowHours int      `yaml:"duplicate_window_hours" json:"duplicate_window_hours"`
}

type HelpPageConfig struct {
	Content map[string]string `yaml:"content"`
	MCP     string            `yaml:"mcp"`
}

type BlocklistsConfig struct {
	Enabled       bool              `yaml:"enabled" json:"enabled"`
	AutoUpdate    bool              `yaml:"auto_update" json:"auto_update"`
	Action        string            `yaml:"action" json:"action"`
	RejectMessage string            `yaml:"reject_message,omitempty" json:"reject_message,omitempty"`
	LogBlocked    bool              `yaml:"log_blocked" json:"log_blocked"`
	ExtraSources  []BlocklistSource `yaml:"extra_sources" json:"extra_sources"`
}

type BlocklistSource struct {
	ID      string `yaml:"id" json:"id"`
	Type    string `yaml:"type" json:"type"`
	URL     string `yaml:"url" json:"url"`
	Format  string `yaml:"format" json:"format"`
	Enabled bool   `yaml:"enabled" json:"enabled"`
}

type IPBlockConfig struct {
	Enabled       bool   `yaml:"enabled" json:"enabled"`
	Escalation    bool   `yaml:"escalation" json:"escalation"`
	FirstDuration string `yaml:"first_duration" json:"first_duration"`
	MaxDuration   string `yaml:"max_duration" json:"max_duration"`
}

type IPBlockHistoryConfig struct {
	HistoryRetentionDays int `yaml:"history_retention_days"`
}

type BackupConfig struct {
	Dir                string                 `yaml:"dir"`
	Encryption         BackupEncryptionConfig `yaml:"encryption"`
	Retention          BackupRetentionConfig  `yaml:"retention"`
	EncryptionPassword string                 `yaml:"-" json:"-"`
	PasswordUnreadable bool                   `yaml:"-" json:"-"`
}

type BackupEncryptionConfig struct {
	Enabled bool `yaml:"enabled"`
}

type BackupRetentionConfig struct {
	MaxBackups   int    `yaml:"max_backups"`
	KeepWeekly   int    `yaml:"keep_weekly"`
	KeepMonthly  int    `yaml:"keep_monthly"`
	KeepYearly   int    `yaml:"keep_yearly"`
	MaxTotalSize string `yaml:"max_total_size"`
}

type RestoreConfig struct {
	MaxArchiveSize  string `yaml:"max_archive_size"`
	MaxExpandedSize string `yaml:"max_expanded_size"`
	MaxFiles        int    `yaml:"max_files"`
	MaxPathLength   int    `yaml:"max_path_length"`
	MaxFileSize     string `yaml:"max_file_size"`
	MaxRatio        int    `yaml:"max_ratio"`
}

type ImportConfig struct {
	MaxArchiveSize  string `yaml:"max_archive_size"`
	MaxExpandedSize string `yaml:"max_expanded_size"`
	MaxFiles        int    `yaml:"max_files"`
	MaxFileSize     string `yaml:"max_file_size"`
	MaxRatio        int    `yaml:"max_ratio"`
}

type MaintenanceConfig struct {
	Cleanup     MaintenanceCleanupConfig `yaml:"cleanup"`
	SelfHealing SelfHealingConfig        `yaml:"self_healing"`
}

type SelfHealingConfig struct {
	RetryInterval string `yaml:"retry_interval"`
	MaxAttempts   int    `yaml:"max_attempts"`
}

type MaintenanceCleanupConfig struct {
	DiskThreshold    int `yaml:"disk_threshold"`
	LogRetentionDays int `yaml:"log_retention_days"`
}

type ComplianceConfig map[string]bool

func (c ComplianceConfig) AnyEnabled() bool {
	for _, enabled := range c {
		if enabled {
			return true
		}
	}
	return false
}

type IPAllowlistEntry struct {
	CIDR        string `yaml:"cidr" json:"cidr"`
	Description string `yaml:"description" json:"description"`
}

type CustomDomainsConfig struct {
	MaxDomainsPerUser int      `yaml:"max_domains_per_user"`
	MaxDomainsPerOrg  int      `yaml:"max_domains_per_org"`
	RequireSSL        bool     `yaml:"require_ssl"`
	AllowApex         bool     `yaml:"allow_apex"`
	AllowSubdomain    bool     `yaml:"allow_subdomain"`
	AllowWildcard     bool     `yaml:"allow_wildcard"`
	VerificationTTL   string   `yaml:"verification_ttl"`
	SSLRenewalDays    int      `yaml:"ssl_renewal_days"`
	Reserved          []string `yaml:"reserved"`
	BlockedPatterns   []string `yaml:"blocked_patterns"`
}

type OrgsConfig struct {
	Enabled  bool              `yaml:"enabled"`
	Creation OrgCreationConfig `yaml:"creation"`
	Profile  OrgProfileConfig  `yaml:"profile"`
	Members  OrgMembersConfig  `yaml:"members"`
}

type OrgCreationConfig struct {
	Mode string `yaml:"mode"`
}

type OrgProfileConfig struct {
	DefaultVisibility string `yaml:"default_visibility"`
}

type OrgMembersConfig struct {
	DefaultRole  string `yaml:"default_role"`
	Require2FA   bool   `yaml:"require_2fa"`
	AllowInvites bool   `yaml:"allow_invites"`
}

type MetricsConfig struct {
	Enabled         bool              `yaml:"enabled"`
	Root            MetricsRootConfig `yaml:"root"`
	Auth            MetricsAuthConfig `yaml:"auth"`
	IncludeSystem   bool              `yaml:"include_system"`
	IncludeRuntime  bool              `yaml:"include_runtime"`
	Loki            MetricsLokiConfig `yaml:"loki"`
	DurationBuckets []float64         `yaml:"duration_buckets"`
	SizeBuckets     []float64         `yaml:"size_buckets"`
}

type MetricsLokiConfig struct {
	MaxEntries int    `yaml:"max_entries"`
	MaxAge     string `yaml:"max_age"`
}

type MetricsRootConfig struct {
	Enabled bool `yaml:"enabled"`
}

type MetricsAuthConfig struct {
	AllowUnauthenticated bool              `yaml:"allow_unauthenticated"`
	Tokens               map[string]string `yaml:"tokens"`
}

type SSLConfig struct {
	Enabled     bool              `yaml:"enabled"`
	Cert        string            `yaml:"cert"`
	Key         string            `yaml:"key"`
	MinVersion  string            `yaml:"min_version"`
	LetsEncrypt LetsEncryptConfig `yaml:"letsencrypt"`
}

type LetsEncryptConfig struct {
	Enabled        bool              `yaml:"enabled"`
	Email          string            `yaml:"email"`
	Staging        bool              `yaml:"staging"`
	Challenge      string            `yaml:"challenge"`
	Domains        []string          `yaml:"domains" json:"domains"`
	DNSProvider    string            `yaml:"dns_provider" json:"dns_provider"`
	DNSCredentials map[string]string `yaml:"dns_credentials" json:"-"`
}

type PrivacyConfig struct {
	Data          PrivacyDataConfig       `yaml:"data"`
	Retention     PrivacyRetentionConfig  `yaml:"retention"`
	Consent       PrivacyConsentConfig    `yaml:"consent"`
	Cookies       PrivacyCookiesConfig    `yaml:"cookies"`
	ThirdParty    PrivacyThirdPartyConfig `yaml:"third_party"`
	HashReportIPs bool                    `yaml:"hash_report_ips"`
}

type PrivacyConsentConfig struct {
	ShowUntilAcknowledged bool                        `yaml:"show_until_acknowledged"`
	Message               string                      `yaml:"message"`
	MessageIfSold         string                      `yaml:"message_if_sold"`
	Policy                PrivacyConsentPolicyConfig  `yaml:"policy"`
	Buttons               PrivacyConsentButtonsConfig `yaml:"buttons"`
	ShowPreferences       bool                        `yaml:"show_preferences"`
	PreferencesText       string                      `yaml:"preferences_text"`
}

type PrivacyConsentPolicyConfig struct {
	Text    string `yaml:"text"`
	URL     string `yaml:"url"`
	Version string `yaml:"version"`
}

type PrivacyConsentButtonsConfig struct {
	Decline string `yaml:"decline"`
	Accept  string `yaml:"accept"`
}

func (c PrivacyConfig) GetConsentMessage() string {
	if c.Data.Sold {
		return c.Consent.MessageIfSold
	}
	return c.Consent.Message
}

type PrivacyDataConfig struct {
	Sold           bool             `yaml:"sold"`
	StoredOnServer bool             `yaml:"stored_on_server"`
	Sharing        []PrivacySharing `yaml:"sharing"`
}

type PrivacySharing struct {
	Condition string `yaml:"condition"`
	When      string `yaml:"when"`
	Data      string `yaml:"data"`
}

type PrivacyRetentionConfig struct {
	Period            string `yaml:"period"`
	ExportAvailable   bool   `yaml:"export_available"`
	DeletionAvailable bool   `yaml:"deletion_available"`
}

type PrivacyCookiesConfig struct {
	Essential   PrivacyCookieConfig `yaml:"essential"`
	Preferences PrivacyCookieConfig `yaml:"preferences"`
	Analytics   PrivacyCookieConfig `yaml:"analytics"`
}

type PrivacyCookieConfig struct {
	Enabled                  bool   `yaml:"enabled"`
	Description              string `yaml:"description"`
	DescriptionSuffixNotSold string `yaml:"description_suffix_not_sold"`
	DescriptionSuffixSold    string `yaml:"description_suffix_sold"`
}

type PrivacyThirdPartyConfig struct {
	Services []PrivacyThirdPartyService `yaml:"services"`
}

type PrivacyThirdPartyService struct {
	Name      string `yaml:"name"`
	Purpose   string `yaml:"purpose"`
	DataSent  string `yaml:"data_sent"`
	PolicyURL string `yaml:"policy_url"`
}

type BrandingConfig struct {
	Title       string                `yaml:"title"`
	Tagline     string                `yaml:"tagline"`
	Description string                `yaml:"description"`
	Favicon     string                `yaml:"favicon"`
	Logo        string                `yaml:"logo"`
	Content     BrandingContentConfig `yaml:"content"`
}

// WebhooksConfig contains outbound webhook destination policy.
type WebhooksConfig struct {
	AllowPrivateTargets bool `yaml:"allow_private_targets"`
}

type BrandingContentConfig struct {
	Header  BrandingPageContentConfig `yaml:"header"`
	About   BrandingPageContentConfig `yaml:"about"`
	Privacy BrandingPageContentConfig `yaml:"privacy"`
	Footer  BrandingPageContentConfig `yaml:"footer"`
	Terms   BrandingPageContentConfig `yaml:"terms"`
}

type BrandingPageContentConfig struct {
	Format string            `yaml:"format"`
	Body   map[string]string `yaml:"body"`
}

func (content *BrandingPageContentConfig) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		content.Format = "md"
		content.Body = map[string]string{"default": node.Value}
		return nil
	}
	var raw struct {
		Format string    `yaml:"format"`
		Body   yaml.Node `yaml:"body"`
	}
	if err := node.Decode(&raw); err != nil {
		return err
	}
	content.Format = raw.Format
	if content.Format == "" {
		content.Format = "md"
	}
	switch raw.Body.Kind {
	case yaml.ScalarNode:
		content.Body = map[string]string{"default": raw.Body.Value}
	case yaml.MappingNode:
		content.Body = make(map[string]string, len(raw.Body.Content)/2)
		for index := 0; index+1 < len(raw.Body.Content); index += 2 {
			var value string
			if err := raw.Body.Content[index+1].Decode(&value); err != nil {
				return err
			}
			content.Body[raw.Body.Content[index].Value] = value
		}
	case 0:
		content.Body = nil
	default:
		return fmt.Errorf("branding page content body must be a string or language map")
	}
	return nil
}

type NNTPConfig struct {
	Address               string `yaml:"address"`
	Port                  int    `yaml:"port"`
	TLSPort               int    `yaml:"tls_port"`
	Mode                  string `yaml:"mode"`
	PeerMaxAge            string `yaml:"peer_max_age"`
	PeerArticlesPerMinute int    `yaml:"peer_articles_per_minute"`
	PeerBytesPerMinute    int64  `yaml:"peer_bytes_per_minute"`
	MaxConnections        int    `yaml:"max_connections"`
	MaxConnectionsPerIP   int    `yaml:"max_connections_per_ip"`
	AuthRequiredForPost   bool   `yaml:"auth_required_for_post"`
	AuthRequiredForRead   bool   `yaml:"auth_required_for_read"`
}

type SMTPInConfig struct {
	Enabled         bool     `yaml:"enabled"`
	Address         string   `yaml:"address"`
	Port            int      `yaml:"port"`
	Mode            string   `yaml:"mode"`
	TrustedNetworks []string `yaml:"trusted_networks"`
	RequireSTARTTLS bool     `yaml:"require_starttls"`
	AuthEnabled     bool     `yaml:"auth_enabled"`
	RequireAuth     bool     `yaml:"require_auth"`
	MaxMessageSize  int64    `yaml:"max_message_size"`
	MaxRecipients   int      `yaml:"max_recipients"`
	MaxConnections  int      `yaml:"max_connections"`
}

type SMTPSubmissionConfig struct {
	Enabled bool   `yaml:"enabled"`
	Address string `yaml:"address"`
	Port    int    `yaml:"port"`
}

type SMTPSConfig struct {
	Enabled bool   `yaml:"enabled"`
	Address string `yaml:"address"`
	Port    int    `yaml:"port"`
}

type NotificationsConfig struct {
	RetentionDays    int                             `yaml:"retention_days"`
	WebUI            NotificationWebUIConfig         `yaml:"webui"`
	DatabaseError    DatabaseErrorNotificationConfig `yaml:"database_error"`
	DiskLow          DiskLowNotificationConfig       `yaml:"disk_low"`
	BackupSuccess    bool                            `yaml:"backup_success"`
	BackupFailure    bool                            `yaml:"backup_failure"`
	SSLExpiring      bool                            `yaml:"ssl_expiring"`
	SSLExpiringDays  int                             `yaml:"ssl_expiring_days"`
	SSLRenewalFailed bool                            `yaml:"ssl_renewal_failed"`
	SecurityAlerts   bool                            `yaml:"security_alerts"`
	UpdateAvailable  bool                            `yaml:"update_available"`
	Email            EmailConfig                     `yaml:"email"`
}

type NotificationWebUIConfig struct {
	Position        string `yaml:"position"`
	Duration        int    `yaml:"duration"`
	WarningDuration int    `yaml:"warning_duration"`
}

type DatabaseErrorNotificationConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Failures int    `yaml:"failures"`
	Repeat   string `yaml:"repeat"`
}

type DiskLowNotificationConfig struct {
	Enabled          bool   `yaml:"enabled"`
	ThresholdPercent int    `yaml:"threshold_percent"`
	Repeat           string `yaml:"repeat"`
}

func DefaultNotificationsConfig() NotificationsConfig {
	return NotificationsConfig{
		RetentionDays: 30,
		WebUI:         NotificationWebUIConfig{Position: "top-right", Duration: 3, WarningDuration: 5},
		DatabaseError: DatabaseErrorNotificationConfig{Enabled: true, Failures: 3, Repeat: "24h"},
		DiskLow:       DiskLowNotificationConfig{Enabled: true, ThresholdPercent: 85, Repeat: "24h"},
		BackupSuccess: false, BackupFailure: true, SSLExpiring: true, SSLExpiringDays: 7,
		SSLRenewalFailed: true, SecurityAlerts: true, UpdateAvailable: false,
		Email: EmailConfig{SMTP: SMTPOutConfig{Port: 587, TLS: "auto"}, Events: defaultNotificationEmailEvents()},
	}
}

type EmailConfig struct {
	SMTP   SMTPOutConfig   `yaml:"smtp"`
	From   EmailFromConfig `yaml:"from"`
	Events map[string]bool `yaml:"events"`
}

func defaultNotificationEmailEvents() map[string]bool {
	return map[string]bool{
		"startup": false, "shutdown": false, "backup_complete": false, "backup_failed": true,
		"ssl_expiring": true, "ssl_renewed": false, "ssl_renewal_failed": true,
		"login_alert": true, "security_alert": true, "scheduler_error": true, "database_recovered": true,
		"password_changed": true, "token_regenerated": true, "update_available": false,
		"update_installed": true, "update_failed": true, "update_staged": true, "welcome": true,
	}
}

type SMTPOutConfig struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	TLS      string `yaml:"tls"`
}

type EmailFromConfig struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
}

type UsersConfig struct {
	Enabled                  bool               `yaml:"enabled"`
	PasswordResetTTL         string             `yaml:"password_reset_ttl"`
	RegistrationMode         string             `yaml:"-"`
	Registration             RegistrationConfig `yaml:"registration"`
	Roles                    UserRolesConfig    `yaml:"roles"`
	RequireEmailVerification bool               `yaml:"-"`
}

type UserRolesConfig struct {
	Available   []string            `yaml:"available"`
	Default     string              `yaml:"default"`
	Permissions map[string][]string `yaml:"permissions"`
}

type AuthConfig struct {
	PartialSessionTTL string `yaml:"partial_session_ttl"`
}

type RegistrationConfig struct {
	Mode                     string   `yaml:"mode"`
	EmailVerifyTTL           string   `yaml:"email_verify_ttl"`
	RequireEmailVerification bool     `yaml:"require_email_verification"`
	AllowedDomains           []string `yaml:"allowed_domains"`
	BlockedDomains           []string `yaml:"blocked_domains"`
	InviteExpirationDays     int      `yaml:"invite_expiration_days"`
}

type DatabaseConfig struct {
	Driver   string               `yaml:"driver"`
	URL      string               `yaml:"url"`
	DSN      string               `yaml:"-" json:"-"`
	Host     string               `yaml:"host"`
	Port     int                  `yaml:"port"`
	Name     string               `yaml:"name"`
	Username string               `yaml:"username"`
	Password string               `yaml:"password"`
	SSLMode  string               `yaml:"sslmode"`
	SSLCA    string               `yaml:"ssl_ca"`
	SSLCert  string               `yaml:"ssl_cert"`
	SSLKey   string               `yaml:"ssl_key"`
	Token    string               `yaml:"token"`
	Cache    DatabaseMirrorConfig `yaml:"cache"`
}

type DatabaseMirrorConfig struct {
	Path         string `yaml:"path"`
	SyncInterval string `yaml:"sync_interval"`
	MaxAge       string `yaml:"max_age"`
}

type CacheConfig struct {
	Dir           string   `yaml:"dir"`
	Type          string   `yaml:"type"`
	URL           string   `yaml:"url"`
	Host          string   `yaml:"host"`
	Port          int      `yaml:"port"`
	DB            int      `yaml:"db"`
	Username      string   `yaml:"username"`
	Password      string   `yaml:"password"`
	TLS           *bool    `yaml:"tls"`
	TLSSkipVerify *bool    `yaml:"tls_skip_verify"`
	TLSCA         string   `yaml:"tls_ca"`
	TLSCert       string   `yaml:"tls_cert"`
	TLSKey        string   `yaml:"tls_key"`
	PoolSize      int      `yaml:"pool_size"`
	MinIdle       int      `yaml:"min_idle"`
	Timeout       string   `yaml:"timeout"`
	Prefix        string   `yaml:"prefix"`
	TTL           string   `yaml:"ttl"`
	Cluster       bool     `yaml:"cluster"`
	ClusterNodes  []string `yaml:"cluster_nodes"`
}

// MongoDBConfig supplies an optional project-specific document database. The standard
// application schema always remains in DatabaseConfig's relational backend.
type MongoDBConfig struct {
	URL         string `yaml:"url"`
	Database    string `yaml:"database"`
	ReplicaSet  string `yaml:"replica_set"`
	MaxPoolSize uint64 `yaml:"max_pool_size"`
	MinPoolSize uint64 `yaml:"min_pool_size"`
}

type WebConfig struct {
	BaseURL       string                 `yaml:"base_url" json:"base_url"`
	CORS          string                 `yaml:"cors" json:"cors"`
	CSRF          CSRFConfig             `yaml:"csrf" json:"csrf"`
	HSTS          WebHSTSConfig          `yaml:"hsts" json:"hsts"`
	Announcements WebAnnouncementsConfig `yaml:"announcements" json:"announcements"`
	Robots        RobotsConfig           `yaml:"robots" json:"robots"`
	Security      WebSecurityConfig      `yaml:"security" json:"security"`
	UI            WebUIConfig            `yaml:"ui" json:"ui"`
	Reports       WebReportsConfig       `yaml:"reports" json:"reports"`
	CSP           WebCSPConfig           `yaml:"csp" json:"csp"`
	Headers       WebHeadersConfig       `yaml:"headers" json:"headers"`
}

type WebAnnouncementsConfig struct {
	Enabled  bool                  `yaml:"enabled" json:"enabled"`
	Messages []AnnouncementMessage `yaml:"messages" json:"messages"`
}

type AnnouncementMessage struct {
	ID          string `yaml:"id" json:"id"`
	Type        string `yaml:"type" json:"type"`
	Title       string `yaml:"title" json:"title"`
	Message     string `yaml:"message" json:"message"`
	Start       string `yaml:"start" json:"start"`
	End         string `yaml:"end" json:"end"`
	Dismissible bool   `yaml:"dismissible" json:"dismissible"`
}

var announcementIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

type WebReportsConfig struct {
	RateLimitPerMinute  int `yaml:"rate_limit_per_minute" json:"rate_limit_per_minute"`
	RateLimitPerIPBurst int `yaml:"rate_limit_per_ip_burst" json:"rate_limit_per_ip_burst"`
}

type WebCSPConfig struct {
	Mode              string  `yaml:"mode" json:"mode"`
	ReportsEnabled    bool    `yaml:"reports_enabled" json:"reports_enabled"`
	ReportsSampleRate float64 `yaml:"reports_sample_rate" json:"reports_sample_rate"`
}

type WebHeadersConfig struct {
	COOP                string                 `yaml:"coop" json:"coop"`
	COEP                string                 `yaml:"coep" json:"coep"`
	CORP                string                 `yaml:"corp" json:"corp"`
	OriginAgentCluster  bool                   `yaml:"origin_agent_cluster" json:"origin_agent_cluster"`
	CrossDomainPolicies string                 `yaml:"cross_domain_policies" json:"cross_domain_policies"`
	DNSPrefetchControl  string                 `yaml:"dns_prefetch_control" json:"dns_prefetch_control"`
	ClearSiteData       WebClearSiteDataConfig `yaml:"clear_site_data" json:"clear_site_data"`
	NEL                 WebNELConfig           `yaml:"nel" json:"nel"`
}

type WebHSTSConfig struct {
	Enabled           bool  `yaml:"enabled" json:"enabled"`
	MaxAgeSeconds     int64 `yaml:"max_age_seconds" json:"max_age_seconds"`
	IncludeSubdomains bool  `yaml:"include_subdomains" json:"include_subdomains"`
	Preload           bool  `yaml:"preload" json:"preload"`
}

type WebClearSiteDataConfig struct {
	OnLogout            bool `yaml:"on_logout" json:"on_logout"`
	OnAccountDelete     bool `yaml:"on_account_delete" json:"on_account_delete"`
	OnConsentWithdrawal bool `yaml:"on_consent_withdrawal" json:"on_consent_withdrawal"`
	ExecutionContexts   bool `yaml:"execution_contexts" json:"execution_contexts"`
}

type WebNELConfig struct {
	Enabled           bool    `yaml:"enabled" json:"enabled"`
	MaxAgeSeconds     int64   `yaml:"max_age_seconds" json:"max_age_seconds"`
	IncludeSubdomains bool    `yaml:"include_subdomains" json:"include_subdomains"`
	SampleRate        float64 `yaml:"sample_rate" json:"sample_rate"`
}

type RobotsConfig struct {
	Allow []string `yaml:"allow" json:"allow"`
	Deny  []string `yaml:"deny" json:"deny"`
}

type WebSecurityConfig struct {
	ReportURL  string   `yaml:"report_url" json:"report_url"`
	Expires    string   `yaml:"expires" json:"expires"`
	Keyservers []string `yaml:"keyservers" json:"keyservers"`
	Policy     string   `yaml:"policy" json:"-"`
}

type WebUIConfig struct {
	Theme  string `yaml:"theme"`
	Accent string `yaml:"accent"`
}

func Default() Config {
	cfg := Config{
		Server:         ServerConfig{Address: "[::]", Port: 80, HTTPSPort: 443, TrustedProxies: TrustedProxiesConfig{ClientIPHeader: "auto"}, AdminPath: "administration", APIVersion: "v1", Mode: "production", I18N: DefaultI18NConfig(), SSL: SSLConfig{MinVersion: "TLS1.2"}, Privacy: PrivacyConfig{Data: PrivacyDataConfig{Sold: false, StoredOnServer: true, Sharing: []PrivacySharing{{Condition: "analytics", When: "Tracking configured (server.tracking.type set) AND user consents", Data: "Anonymized: page views, browser type, country"}, {Condition: "email", When: "SMTP configured for sending emails", Data: "Email address, message content"}, {Condition: "user_initiated", When: "User explicitly shares content (social buttons, exports)", Data: "Whatever user chooses to share"}}}, Retention: PrivacyRetentionConfig{Period: "Account data is retained while your account is active. Upon account deletion, all personal data is permanently deleted within 30 days. Anonymized analytics data may be retained for up to 12 months.", ExportAvailable: true, DeletionAvailable: true}, Consent: PrivacyConsentConfig{ShowUntilAcknowledged: true, Message: "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data is stored on our servers and is never sold.", MessageIfSold: "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data may be shared with or sold to third parties as described in our Privacy Policy.", Policy: PrivacyConsentPolicyConfig{Text: "Privacy Policy", URL: "/server/privacy", Version: "1"}, Buttons: PrivacyConsentButtonsConfig{Decline: "Decline", Accept: "I Agree"}, ShowPreferences: true, PreferencesText: "Manage Preferences"}, Cookies: PrivacyCookiesConfig{Essential: PrivacyCookieConfig{Enabled: true, Description: "Required for the site to function. Includes session management, security tokens (CSRF), and authentication. These cookies are strictly necessary and cannot be disabled."}, Preferences: PrivacyCookieConfig{Enabled: true, Description: "Remember your settings such as theme (dark/light), language, and UI preferences. Without it nothing is saved and the defaults apply on each visit."}, Analytics: PrivacyCookieConfig{Enabled: true, Description: "Help us understand how visitors use our site to improve the experience.", DescriptionSuffixNotSold: "Analytics data is anonymized and never sold.", DescriptionSuffixSold: "Analytics data may be shared with third parties."}}, ThirdParty: PrivacyThirdPartyConfig{Services: []PrivacyThirdPartyService{}}, HashReportIPs: false}, Notifications: NotificationsConfig{RetentionDays: 30, Email: EmailConfig{SMTP: SMTPOutConfig{Port: 587, TLS: "auto"}, Events: defaultNotificationEmailEvents()}}, Update: UpdateConfig{Branch: "stable"}, Metrics: MetricsConfig{Enabled: true, Root: MetricsRootConfig{Enabled: true}, Auth: MetricsAuthConfig{Tokens: map[string]string{"prometheus": "", "grafana": "", "loki": ""}}, IncludeSystem: true, IncludeRuntime: true, Loki: MetricsLokiConfig{MaxEntries: 1000, MaxAge: "1h"}, DurationBuckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}}, Orgs: OrgsConfig{Enabled: true, Creation: OrgCreationConfig{Mode: "open"}, Profile: OrgProfileConfig{DefaultVisibility: "public"}, Members: OrgMembersConfig{DefaultRole: "member", AllowInvites: true}}, SEO: SEOConfig{Feed: FeedConfig{MaxItems: 50}}, RateLimit: DefaultRateLimitConfig(), Tor: TorConfig{AllowUserPreference: true, MaxCircuits: 32, StartupTimeout: 60, CircuitTimeout: 60, BootstrapTimeout: 180, SafeLogging: true, MaxStreamsPerCircuit: 100, CloseCircuitOnStreamLimit: true, BandwidthRate: "1 MB", BandwidthBurst: "2 MB", MaxMonthlyBandwidth: "100 GB", NumIntroPoints: 3, VirtualPort: 80}, I2P: defaultI2PConfig()},
		NNTP:           NNTPConfig{Address: "0.0.0.0", Port: 119, TLSPort: 563, Mode: "both", PeerMaxAge: "720h", PeerArticlesPerMinute: 60, PeerBytesPerMinute: 10 << 20, MaxConnections: 256, MaxConnectionsPerIP: 10, AuthRequiredForPost: true},
		SMTPIn:         SMTPInConfig{Enabled: true, Address: "0.0.0.0", Port: 25, Mode: "public_mx", TrustedNetworks: []string{}, MaxMessageSize: 10 << 20, MaxRecipients: 50, MaxConnections: 256},
		SMTPSubmission: SMTPSubmissionConfig{Enabled: true, Address: "0.0.0.0", Port: 587},
		SMTPS:          SMTPSConfig{Enabled: true, Address: "0.0.0.0", Port: 465},
		Users:          UsersConfig{Enabled: true, RegistrationMode: "open", RequireEmailVerification: true, Registration: RegistrationConfig{Mode: "open", RequireEmailVerification: true, InviteExpirationDays: 7}, Roles: UserRolesConfig{Available: []string{"admin", "moderator", "user"}, Default: "user", Permissions: map[string][]string{}}},
		Auth:           AuthConfig{PartialSessionTTL: "5m"},
		Scheduler:      DefaultSchedulerConfig(),
		Database:       DatabaseConfig{Driver: "sqlite", Cache: DatabaseMirrorConfig{Path: "{data_dir}/db/cache.db", SyncInterval: "30s", MaxAge: "1h"}},
		CLI:            CLIConfig{BinaryDownload: CLIBinaryDownloadConfig{Dir: "{data_dir}/cli"}},
	}
	cfg.Users.PasswordResetTTL = "1h"
	cfg.Users.Registration.EmailVerifyTTL = "48h"
	cfg.Debug = DefaultDebugConfig()
	cfg.Server.Users = cfg.Users
	cfg.Server.Database = cfg.Database
	cfg.Server.Cache = CacheConfig{
		Type: "memory", Host: "localhost", Port: 6379,
		PoolSize: 10, MinIdle: 2, Timeout: "5s", Prefix: "usenexus:", TTL: "1h", ClusterNodes: []string{},
	}
	cfg.Server.CSRF = CSRFConfig{Enabled: true, Secure: "auto", ExemptPaths: []string{}}
	cfg.Web.CSRF = cfg.Server.CSRF
	cfg.Server.URLDetection = DefaultURLDetectionConfig()
	cfg.Server.SSL.LetsEncrypt.Domains = []string{}
	cfg.Web.CORS = "*"
	cfg.Web.HSTS = WebHSTSConfig{Enabled: true, MaxAgeSeconds: 63072000, IncludeSubdomains: true, Preload: true}
	cfg.Web.Announcements = WebAnnouncementsConfig{Enabled: true}
	cfg.Server.Notifications = DefaultNotificationsConfig()
	cfg.Web.Reports = WebReportsConfig{RateLimitPerMinute: 60, RateLimitPerIPBurst: 10}
	cfg.Web.CSP = WebCSPConfig{ReportsEnabled: true, ReportsSampleRate: 1}
	cfg.Web.Headers = WebHeadersConfig{
		COOP: "unsafe-none", COEP: "unsafe-none", CORP: "cross-origin",
		OriginAgentCluster: true, CrossDomainPolicies: "none",
		ClearSiteData: WebClearSiteDataConfig{OnLogout: true, OnAccountDelete: true, OnConsentWithdrawal: true},
		NEL:           WebNELConfig{Enabled: true, MaxAgeSeconds: 2592000, IncludeSubdomains: true, SampleRate: 1},
	}
	cfg.Server.Privacy.HashReportIPs = true
	cfg.Server.Limits = DefaultServerLimitsConfig()
	cfg.Server.BaseURL = "/"
	cfg.Server.Compression = DefaultServerCompressionConfig()
	cfg.Web.Robots = RobotsConfig{Allow: []string{"/", "/api"}, Deny: []string{"/server/administration"}}
	cfg.Web.Security.ReportURL = "https://github.com/webappsgo/usenexus/security/advisories/new"
	cfg.Server.Session = SessionConfig{Admin: AdminSessionConfig{CookieName: "admin_session", MaxAge: "30d", IdleTimeout: "24h"}, User: UserSessionConfig{CookieName: "user_session", MaxAge: "7d", IdleTimeout: "24h"}, ExtendOnActivity: true, Secure: "auto", HTTPOnly: true, SameSite: "strict"}
	cfg.Server.Security.Password = PasswordPolicyConfig{MinLength: 8}
	cfg.Server.Security.AccountLockout = AccountLockoutConfig{SoftLockAttempts: 5, SoftLockWindow: "15m", SoftLockDuration: "15m", HardLockAttempts: 10, HardLockWindow: "1h", HardLockDuration: "1h", PermanentLockAttempts: 15, PermanentLockWindow: "24h"}
	cfg.Server.Security.MFA = MFAConfig{Methods: []string{"totp"}}
	cfg.Server.Security.Tokens = TokenExpiryConfig{DefaultExpiry: "0", MaxExpiry: "365d", RotationReminder: "90d"}
	cfg.Server.Security.Reports = SecurityReportsConfig{RetentionDays: 365}
	cfg.Server.Contact.Security.Email = "security@{fqdn}"
	cfg.Server.Pages = PagesConfig{Contact: defaultContactPageConfig(), Help: HelpPageConfig{
		Content: map[string]string{"default": "# usenexus help\n\nusenexus connects NNTP newsgroups and email lists through a shared article archive. Browse public groups at /groups, inspect recent posts at /groups/{group}/articles, and retrieve an article by its Message-ID at /articles/{message_id}.\n\nCreate an account to manage subscriptions and delivery preferences. Group posting, moderation, and peer management depend on the group policy and your account role.\n\nThe HTTP API is documented at /server/docs/swagger. AI clients can connect through the remote MCP endpoint; see /server/help/mcp for connection details."},
		MCP:     "usenexus connects NNTP newsgroups and mailing lists through one article archive. List public groups with GET /groups, inspect recent posts with GET /groups/{group}/articles, and retrieve an article by Message-ID with GET /articles/{message_id}. The MCP endpoint uses the same Bearer token and authorization checks as the REST API. Use a dedicated least-privilege token; article text and moderation content may be returned to the assistant. Confirm before using any operation that posts, changes a subscription, or moderates content.",
	}}
	cfg.Server.Privacy.Consent = PrivacyConsentConfig{
		ShowUntilAcknowledged: true,
		Message:               "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data is stored on our servers and is never sold.",
		MessageIfSold:         "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data may be shared with or sold to third parties as described in our Privacy Policy.",
		Policy:                PrivacyConsentPolicyConfig{Text: "Privacy Policy", URL: "/server/privacy", Version: "1"},
		Buttons:               PrivacyConsentButtonsConfig{Decline: "Decline", Accept: "I Agree"},
		ShowPreferences:       true,
		PreferencesText:       "Manage Preferences",
	}
	cfg.Server.Privacy.Cookies.Analytics.Enabled = true
	cfg.Server.Privacy.Cookies.Analytics.Description = "Help us understand how visitors use our site to improve the experience."
	cfg.Server.PIDFile = true
	cfg.Server.SSL.LetsEncrypt = LetsEncryptConfig{Challenge: "http-01", Domains: []string{}}
	cfg.Server.Branding = BrandingConfig{Title: "usenexus"}
	cfg.Server.SEO = SEOConfig{TitleSeparator: " - ", OpenGraph: OpenGraphConfig{Enabled: true, Type: "website"}, Twitter: TwitterCardConfig{Enabled: true, Card: "summary_large_image"}, Feed: FeedConfig{MaxItems: 50}, Sitemap: SitemapConfig{MaxURLs: 50000}}
	cfg.Web.UI = WebUIConfig{Theme: "dark"}
	cfg.Server.Security.Blocklists = BlocklistsConfig{Enabled: true, AutoUpdate: true, Action: "reject", LogBlocked: true}
	cfg.Server.Security.IPBlock = IPBlockConfig{Enabled: true, Escalation: true, FirstDuration: "1h", MaxDuration: "168h"}
	cfg.Server.Security.IPBlocks = IPBlockHistoryConfig{HistoryRetentionDays: 90}
	cfg.Server.Backup.Retention = BackupRetentionConfig{
		MaxBackups: 1, KeepWeekly: 0, KeepMonthly: 0, KeepYearly: 0, MaxTotalSize: "10%",
	}
	cfg.Server.Restore = RestoreConfig{
		MaxArchiveSize: "20GB", MaxExpandedSize: "50GB", MaxFiles: 1000000, MaxPathLength: 4096, MaxFileSize: "512M", MaxRatio: 100,
	}
	cfg.Server.Import = ImportConfig{MaxArchiveSize: "1G", MaxExpandedSize: "4G", MaxFiles: 10000, MaxFileSize: "512M", MaxRatio: 100}
	cfg.Server.Maintenance = MaintenanceConfig{
		Cleanup:     MaintenanceCleanupConfig{DiskThreshold: 90, LogRetentionDays: 7},
		SelfHealing: SelfHealingConfig{RetryInterval: "30s", MaxAttempts: 0},
	}
	cfg.Server.Compliance = defaultComplianceConfig()
	cfg.Server.Logs.Audit = DefaultAuditLogConfig()
	cfg.Server.Logs.Defaults = LogDefaultsConfig{Rotate: "weekly,50MB", Keep: "none"}
	cfg.Server.Logs.Access = LogFileConfig{Format: "apache", Rotate: "monthly"}
	cfg.Server.Logs.Server = LogFileConfig{Format: "text"}
	cfg.Server.Logs.Error = LogFileConfig{Format: "text"}
	cfg.Server.Logs.Security = LogFileConfig{Format: "fail2ban"}
	cfg.Server.Logs.Debug = LogFileConfig{Enabled: boolPointer(false), Format: "text"}
	cfg.Server.Logs.Remote = DefaultRemoteLogsConfig()
	cfg.Server.GeoIP = DefaultGeoIPConfig()
	cfg.Server.Features.CustomDomains = CustomDomainsConfig{
		MaxDomainsPerUser: 5, MaxDomainsPerOrg: 20, RequireSSL: true,
		AllowApex: true, AllowSubdomain: true, VerificationTTL: "24h", SSLRenewalDays: 7,
		Reserved:        []string{"localhost", "*.local", "*.test", "*.example", "*.invalid"},
		BlockedPatterns: []string{`.*\.(gov|mil|edu)$`},
	}
	return cfg
}

func defaultComplianceConfig() ComplianceConfig {
	return ComplianceConfig{
		"gdpr": false, "ccpa": false, "hipaa": false, "soc2": false, "pci_dss": false,
		"iso27001": false, "fedramp": false, "lgpd": false, "pipeda": false, "appi": false, "pdpa": false,
	}
}

func defaultContactPageConfig() ContactPageConfig {
	return ContactPageConfig{
		Enabled:        true,
		Captcha:        "simple",
		SuccessMessage: "Thank you for your message. We'll respond soon.",
		Antispam: ContactAntispamConfig{
			Honeypot: true, MinFillSeconds: 3, MaxAgeSeconds: 43200,
			PerIP: 5, PerEmail: 3, Global: 60, Window: "1h", MaxLinks: 10,
			RejectMarkup: true, Strikes: 3, BanHours: 24,
			ReviewMinSeconds: 2, ReviewMaxSeconds: 900, DuplicateWindowHours: 24,
		},
	}
}

func DefaultI18NConfig() I18NConfig {
	return I18NConfig{DefaultLanguage: "en", AvailableLanguages: i18n.DefaultLanguages()}
}

func DefaultAuditLogConfig() AuditLogConfig {
	return AuditLogConfig{Enabled: true, Filename: "audit.log", Format: "json", Rotate: "daily", Keep: "none", IncludeUserAgent: true, Events: AuditEventConfig{Authentication: true, Configuration: true, Security: true, Tokens: true, Users: true, Backup: true, Server: true, Cluster: true}}
}

func EffectiveAuditLogCompression(global bool, override *bool) bool {
	if override != nil {
		return *override
	}
	return global
}

func DefaultRemoteLogsConfig() RemoteLogsConfig {
	return RemoteLogsConfig{
		Loki:   LokiLogConfig{Auth: LokiAuthConfig{Type: "none"}, Labels: map[string]string{"service": "usenexus"}, BatchSize: 1000, FlushInterval: "1s", QueueCapacity: 10000},
		Syslog: SyslogLogConfig{Transport: "udp", AppName: "usenexus", Facility: "user", TLS: SyslogTLSConfig{VerifyPeer: boolPointer(true)}},
	}
}

func boolPointer(value bool) *bool { return &value }

func DefaultRateLimitConfig() RateLimitConfig {
	return RateLimitConfig{
		Read:         RateLimitClassConfig{Requests: 120, Window: 60},
		Write:        RateLimitClassConfig{Requests: 10, Window: 60},
		Health:       RateLimitClassConfig{Requests: 120, Window: 60},
		Strict:       RateLimitClassConfig{Requests: 10, Window: 900},
		AuthFailures: RateLimitClassConfig{Requests: 5, Window: 900},
		GlobalBurst:  240,
		Auth: RateLimitAuthConfig{
			Login:         RateLimitClassConfig{Requests: 5, Window: 900},
			PasswordReset: RateLimitClassConfig{Requests: 3, Window: 3600},
			Registration:  RateLimitClassConfig{Requests: 5, Window: 3600},
			FileUpload:    RateLimitClassConfig{Requests: 10, Window: 3600},
		},
	}
}

func configFallback(path, warning string) (Config, error) {
	if previous, ok := previousConfig(path, warning); ok {
		slog.Warn("configuration could not be loaded; retained the last good configuration", "path", path)
		return previous, nil
	}
	fallback, err := Load("")
	if err != nil {
		return Config{}, err
	}
	fallback.Warnings = append(fallback.Warnings, warning)
	slog.Warn("configuration could not be loaded; using built-in defaults", "path", path)
	return fallback, nil
}

func Load(path string) (Config, error) {
	return LoadWithOptions(path, LoadOptions{})
}

func LoadWithOptions(path string, options LoadOptions) (Config, error) {
	EncryptionKeyMu.Lock()
	defer EncryptionKeyMu.Unlock()
	fallback := func(warning string) (Config, error) {
		EncryptionKeyMu.Unlock()
		defer EncryptionKeyMu.Lock()
		return configFallback(path, warning)
	}
	cfg := Default()
	if path != "" {
		data, err := os.ReadFile(path)
		missingConfig := false
		serverConfigWritable := true
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				missingConfig = true
				data = []byte("server: {}\n")
				cfg.Warnings = append(cfg.Warnings, "configuration file "+path+" is missing; using built-in defaults")
			} else {
				return fallback("could not read configuration file " + path + "; using defaults or the last good configuration")
			}
		}
		if !missingConfig {
			var warning string
			data, warning = usableYAML(path, data)
			if warning != "" {
				cfg.Warnings = append(cfg.Warnings, warning)
				serverConfigWritable = false
			}
		}
		merged, warnings, err := mergeDropInsWithPortOverride(path, data, options.PortOverridden)
		if err != nil {
			return Config{}, err
		}
		cfg.Warnings = append(cfg.Warnings, warnings...)
		if err := yaml.Unmarshal(merged, &cfg); err != nil {
			return fallback("configuration values could not be decoded; using defaults or the last good configuration")
		}
		if err := applyExternalAuthProviderEnabledDefault(merged, &cfg.Server.Auth); err != nil {
			return fallback("external authentication provider defaults could not be applied")
		}
		domains, err := normalizeLetsEncryptDomains(cfg.Server.SSL.LetsEncrypt.Domains)
		if err != nil {
			cfg.Server.SSL.LetsEncrypt.Domains = Default().Server.SSL.LetsEncrypt.Domains
			cfg.Warnings = append(cfg.Warnings, "invalid server.ssl.letsencrypt.domains; using defaults")
		} else {
			cfg.Server.SSL.LetsEncrypt.Domains = domains
		}
		if err := migrateLegacyBrandingPageContent(path, merged, &cfg); err != nil {
			return Config{}, err
		}
		validateLoadedBrandingPageContent(&cfg.Server.Branding.Content, &cfg.Warnings)
		notificationSettings, notificationErr := loadNotificationsSettingsFromData(merged, cfg.Server.Notifications)
		if notificationErr != nil {
			cfg.Warnings = append(cfg.Warnings, "invalid server.notifications settings; using defaults")
		} else {
			cfg.Server.Notifications = notificationSettings
		}
		defaultTasks := DefaultSchedulerConfig().Tasks
		if cfg.Scheduler.Tasks == nil {
			cfg.Scheduler.Tasks = make(map[string]SchedulerTaskConfig)
		}
		for _, taskName := range []string{"custom_domain_verification", "custom_domain_ssl_renewal", "custom_domain_cleanup", "ip_block_cleanup", "public_ip_refresh", "database_check", "disk_check", "article_expiry"} {
			if _, exists := cfg.Scheduler.Tasks[taskName]; !exists {
				cfg.Scheduler.Tasks[taskName] = defaultTasks[taskName]
			}
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			return Config{}, fmt.Errorf("parse configuration secrets: %w", err)
		}
		if len(document.Content) > 0 {
			password, err := migrateSMTPSecret(path, &document)
			if err != nil {
				return Config{}, err
			}
			cfg.Server.Notifications.Email.SMTP.Password = password
		}
		connectionSecrets, err := loadFirstRunConnectionSecrets(path)
		if err != nil {
			return Config{}, fmt.Errorf("load database and cache secrets: %w", err)
		}
		if connectionSecrets.DatabaseURL != "" {
			cfg.Server.Database.URL = connectionSecrets.DatabaseURL
		}
		if connectionSecrets.DatabasePassword != "" {
			cfg.Server.Database.Password = connectionSecrets.DatabasePassword
		}
		if connectionSecrets.DatabaseToken != "" {
			cfg.Server.Database.Token = connectionSecrets.DatabaseToken
		}
		if connectionSecrets.CacheURL != "" {
			cfg.Server.Cache.URL = connectionSecrets.CacheURL
		}
		if connectionSecrets.CachePassword != "" {
			cfg.Server.Cache.Password = connectionSecrets.CachePassword
		}
		cfg.Database = cfg.Server.Database
		if err := loadMetricsSecrets(path, data, !missingConfig, serverConfigWritable, &cfg.Server.Metrics.Auth, &cfg.Server.OperatorToken, &cfg.Server.OperatorTokenGenerated, &cfg.Server.OperatorTokenInvalid, &cfg.Warnings); err != nil {
			return Config{}, err
		}
		if err := loadBackupSecrets(path, data, serverConfigWritable, &cfg.Server.Backup, &cfg.Server.Security, &cfg.Warnings); err != nil {
			return Config{}, err
		}
		if err := loadDNSCredentials(path, &cfg.Server.SSL.LetsEncrypt, cfg.Server.Security, &cfg.Warnings); err != nil {
			return Config{}, err
		}
		if err := loadContactSecrets(path, &cfg.Server.Pages.Contact, &cfg.Server.Contact, cfg.Server.Security, &cfg.Warnings); err != nil {
			return Config{}, err
		}
		if err := loadExternalAuthSecrets(path, &cfg.Server.Auth, cfg.Server.Security, &cfg.Warnings); err != nil {
			return Config{}, err
		}
		privacy, privacyErr := LoadPrivacySettings(path)
		cfg.Server.Privacy = privacy
		if privacyErr != nil {
			warnedByDropIn := false
			for _, warning := range cfg.Warnings {
				if strings.Contains(strings.ToLower(warning), "privacy.yml") {
					warnedByDropIn = true
					break
				}
			}
			if !warnedByDropIn {
				cfg.Warnings = append(cfg.Warnings, "invalid server.privacy settings; using defaults")
			}
		}
		tracking, trackingErr := LoadTrackingSettings(path)
		if trackingErr != nil {
			cfg.Server.Tracking = Default().Server.Tracking
			cfg.Warnings = append(cfg.Warnings, "invalid server.tracking settings; using defaults")
		} else {
			cfg.Server.Tracking = tracking
		}
		announcements, foundAnnouncements, announcementsErr := loadAnnouncementSettings(path)
		if announcementsErr != nil {
			cfg.Web.Announcements = Default().Web.Announcements
			warnedByDropIn := false
			for _, warning := range cfg.Warnings {
				if strings.Contains(strings.ToLower(warning), "web.yml") {
					warnedByDropIn = true
					break
				}
			}
			if !warnedByDropIn {
				cfg.Warnings = append(cfg.Warnings, "invalid web.announcements settings; using defaults")
			}
		} else if foundAnnouncements {
			cfg.Web.Announcements = announcements
		}
		if err := loadRemoteLogSecrets(path, &cfg.Server.Logs.Remote); err != nil {
			return Config{}, err
		}
	}
	cfg.applyEnvironment()
	cfg.normalizeServerLiveSettings()
	cfg.normalizeDebugSettings()
	cfg.normalizeContact()
	cfg.normalizeWeb()
	if cfg.Server.Port < 1 || cfg.Server.Port > 65535 || cfg.Server.HTTPSPort < 0 || cfg.Server.HTTPSPort > 65535 || cfg.Server.Port == cfg.Server.HTTPSPort {
		port, portErr := randomAvailableConfigPort()
		if portErr != nil {
			return Config{}, portErr
		}
		portWarningExists := false
		for _, warning := range cfg.Warnings {
			if strings.Contains(warning, "server.port") {
				portWarningExists = true
				break
			}
		}
		if !portWarningExists {
			cfg.Warnings = append(cfg.Warnings, "invalid server.port; using an available port in 64000-64999")
		}
		cfg.Server.Port, cfg.Server.HTTPSPort, cfg.Server.PortSpec = port, 0, strconv.Itoa(port)
	}
	cfg.normalizeBackupRestore(path)
	if err := cfg.SetAdminPath(cfg.Server.AdminPath); err != nil {
		cfg.Warnings = append(cfg.Warnings, "server.admin_path conflicts with an existing route or is invalid; using administration")
		cfg.Server.AdminPath = "administration"
	}
	branch, err := normalizeConfiguredUpdateBranch(cfg.Server.Update.Branch)
	if err != nil {
		branch = Default().Server.Update.Branch
		cfg.Warnings = append(cfg.Warnings, "invalid server.update.branch; using "+branch)
	}
	cfg.Server.Update.Branch = branch
	if err := cfg.Validate(); err != nil {
		if path != "" {
			return fallback("configuration validation failed; using defaults or the last good configuration")
		}
		cfg = Default()
		cfg.Warnings = append(cfg.Warnings, "configuration validation failed; using built-in defaults")
	}
	cfg.Warnings = append(cfg.Warnings, connectionEnvironmentWarnings(cfg)...)
	if path != "" {
		rememberConfig(path, cfg)
	}
	for _, warning := range cfg.Warnings {
		slog.Warn("configuration setting was adjusted", "warning", warning)
	}
	return cfg, nil
}

func (c *Config) normalizeDebugSettings() {
	defaults := DefaultDebugConfig()
	bodyLimit, bodyLimitErr := ParseByteSize(c.Debug.MaxBodyLogSize)
	if c.Debug.MaxBodyLogSize == "" || bodyLimitErr != nil || bodyLimit > 10<<20 {
		if c.Debug.MaxBodyLogSize != "" {
			c.Warnings = append(c.Warnings, "invalid or excessive debug.max_body_log_size; using 10KB")
		}
		c.Debug.MaxBodyLogSize = defaults.MaxBodyLogSize
	}
	if c.Debug.BlockProfileRate < 0 || c.Debug.BlockProfileRate > 100000 {
		c.Warnings = append(c.Warnings, "invalid debug.block_profile_rate; using 1")
		c.Debug.BlockProfileRate = defaults.BlockProfileRate
	}
	if c.Debug.MutexProfileFraction < 0 || c.Debug.MutexProfileFraction > 100000 {
		c.Warnings = append(c.Warnings, "invalid debug.mutex_profile_fraction; using 1")
		c.Debug.MutexProfileFraction = defaults.MutexProfileFraction
	}
}

func (c *Config) normalizeServerLiveSettings() {
	defaults := DefaultServerLimitsConfig()
	urlDefaults := DefaultURLDetectionConfig()
	if c.Server.URLDetection.MinSamples < 1 || c.Server.URLDetection.MinSamples > 10000 {
		c.Warnings = append(c.Warnings, "invalid server.url_detection.min_samples; using 3")
		c.Server.URLDetection.MinSamples = urlDefaults.MinSamples
	}
	if err := ValidateURLDetectionSettings(c.Server.URLDetection); err != nil {
		c.Warnings = append(c.Warnings, "invalid server.url_detection.sample_window; using 5m")
		c.Server.URLDetection.SampleWindow = urlDefaults.SampleWindow
	}
	if err := ValidatePublicOriginForMode(c.Server.PublicOrigin, c.Server.Mode, "usenexus"); err != nil {
		c.Warnings = append(c.Warnings, "invalid server.public_origin; using an empty origin")
		c.Server.PublicOrigin = ""
	}
	if c.Server.BaseURL == "" {
		c.Server.BaseURL = "/"
	} else if err := ValidateBaseURL(c.Server.BaseURL); err != nil {
		c.Warnings = append(c.Warnings, "invalid server.baseurl; using /")
		c.Server.BaseURL = "/"
	}
	if c.Server.Limits.MaxBodySize == "" || !validByteSize(c.Server.Limits.MaxBodySize) {
		if c.Server.Limits.MaxBodySize != "" {
			c.Warnings = append(c.Warnings, "invalid server.limits.max_body_size; using "+defaults.MaxBodySize)
		}
		c.Server.Limits.MaxBodySize = defaults.MaxBodySize
	}
	if c.Server.Limits.MaxActiveRequests != nil && (*c.Server.Limits.MaxActiveRequests < 1 || *c.Server.Limits.MaxActiveRequests > 65536) {
		c.Warnings = append(c.Warnings, "invalid server.limits.max_active_requests; using the CPU-scaled default")
		c.Server.Limits.MaxActiveRequests = nil
	}
	compressionDefaults := DefaultServerCompressionConfig()
	if c.Server.Compression.Level < 1 || c.Server.Compression.Level > 9 {
		c.Warnings = append(c.Warnings, "invalid server.compression.level; using 5")
		c.Server.Compression.Level = compressionDefaults.Level
	}
	if ValidateServerCompression(c.Server.Compression) != nil {
		c.Warnings = append(c.Warnings, "invalid server.compression.types; using built-in MIME types")
		c.Server.Compression.Types = append([]string(nil), compressionDefaults.Types...)
	}
	for key, value := range map[string]*string{
		"read_timeout":  &c.Server.Limits.ReadTimeout,
		"write_timeout": &c.Server.Limits.WriteTimeout,
		"idle_timeout":  &c.Server.Limits.IdleTimeout,
	} {
		if _, err := parseConfigDuration(*value); err == nil {
			continue
		}
		defaultValue := map[string]string{"read_timeout": defaults.ReadTimeout, "write_timeout": defaults.WriteTimeout, "idle_timeout": defaults.IdleTimeout}[key]
		c.Warnings = append(c.Warnings, "invalid server.limits."+key+"; using "+defaultValue)
		*value = defaultValue
	}
	if c.Server.Logs.Level != "" && c.Server.Logs.Level != "debug" && c.Server.Logs.Level != "info" && c.Server.Logs.Level != "warn" && c.Server.Logs.Level != "error" {
		c.Warnings = append(c.Warnings, "invalid server.logs.level; using the mode default")
		c.Server.Logs.Level = ""
	}
	if c.Server.CSRF.Secure != "auto" && c.Server.CSRF.Secure != "true" && c.Server.CSRF.Secure != "false" {
		c.Warnings = append(c.Warnings, "invalid server.csrf.secure; using auto")
		c.Server.CSRF.Secure = "auto"
	}
}

func (c *Config) normalizeWeb() {
	defaults := Default()
	if c.Web.HSTS.MaxAgeSeconds < 0 {
		c.Warnings = append(c.Warnings, "invalid web.hsts.max_age_seconds; using 63072000")
		c.Web.HSTS.MaxAgeSeconds = defaults.Web.HSTS.MaxAgeSeconds
	}
	for _, option := range []struct {
		name         string
		value        *string
		defaultValue string
		allowed      []string
	}{
		{"web.headers.coop", &c.Web.Headers.COOP, defaults.Web.Headers.COOP, []string{"unsafe-none", "same-origin-allow-popups", "same-origin"}},
		{"web.headers.coep", &c.Web.Headers.COEP, defaults.Web.Headers.COEP, []string{"unsafe-none", "require-corp"}},
		{"web.headers.corp", &c.Web.Headers.CORP, defaults.Web.Headers.CORP, []string{"cross-origin", "same-site", "same-origin"}},
		{"web.headers.cross_domain_policies", &c.Web.Headers.CrossDomainPolicies, defaults.Web.Headers.CrossDomainPolicies, []string{"none", "master-only", "by-content-type", "by-ftp-filename", "all"}},
		{"web.headers.dns_prefetch_control", &c.Web.Headers.DNSPrefetchControl, defaults.Web.Headers.DNSPrefetchControl, []string{"", "on", "off"}},
	} {
		valid := false
		for _, allowed := range option.allowed {
			if *option.value == allowed {
				valid = true
				break
			}
		}
		if !valid {
			c.Warnings = append(c.Warnings, "invalid "+option.name+"; using "+option.defaultValue)
			*option.value = option.defaultValue
		}
	}
	if c.Web.UI.Accent != "" && !regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`).MatchString(c.Web.UI.Accent) {
		c.Warnings = append(c.Warnings, "invalid web.ui.accent; using the built-in color")
		c.Web.UI.Accent = ""
	}
	reports := &c.Web.Reports
	if reports.RateLimitPerMinute < 1 || reports.RateLimitPerMinute > 10000 {
		c.Warnings = append(c.Warnings, "invalid web.reports.rate_limit_per_minute; using 60")
		reports.RateLimitPerMinute = defaults.Web.Reports.RateLimitPerMinute
	}
	if reports.RateLimitPerIPBurst < 1 || reports.RateLimitPerIPBurst > 10000 {
		c.Warnings = append(c.Warnings, "invalid web.reports.rate_limit_per_ip_burst; using 10")
		reports.RateLimitPerIPBurst = defaults.Web.Reports.RateLimitPerIPBurst
	}
	rate := c.Web.CSP.ReportsSampleRate
	if c.Web.CSP.Mode != "" && c.Web.CSP.Mode != "report-only" && c.Web.CSP.Mode != "enforce" {
		c.Warnings = append(c.Warnings, "invalid web.csp.mode; using automatic mode")
		c.Web.CSP.Mode = ""
	}
	if rate < 0 || rate > 1 {
		c.Warnings = append(c.Warnings, "invalid web.csp.reports_sample_rate; using 1.0")
		c.Web.CSP.ReportsSampleRate = defaults.Web.CSP.ReportsSampleRate
	}
	nelRate := c.Web.Headers.NEL.SampleRate
	if c.Web.Headers.NEL.MaxAgeSeconds < 0 {
		c.Warnings = append(c.Warnings, "invalid web.headers.nel.max_age_seconds; using 2592000")
		c.Web.Headers.NEL.MaxAgeSeconds = defaults.Web.Headers.NEL.MaxAgeSeconds
	}
	if nelRate < 0 || nelRate > 1 {
		c.Warnings = append(c.Warnings, "invalid web.headers.nel.sample_rate; using 1.0")
		c.Web.Headers.NEL.SampleRate = defaults.Web.Headers.NEL.SampleRate
	}
}

func (c *Config) normalizeContact() {
	defaults := Default()
	if c.Server.Security.Reports.RetentionDays < 1 || c.Server.Security.Reports.RetentionDays > 3650 {
		c.Warnings = append(c.Warnings, "invalid server.security.reports.retention_days; using 365")
		c.Server.Security.Reports = defaults.Server.Security.Reports
	}
	for key, address := range map[string]*string{
		"server.contact.admin.email":    &c.Server.Contact.Admin.Email,
		"server.contact.security.email": &c.Server.Contact.Security.Email,
		"server.contact.abuse.email":    &c.Server.Contact.Abuse.Email,
		"server.contact.general.email":  &c.Server.Contact.General.Email,
		"server.contact.dpo.email":      &c.Server.Contact.DPO.Email,
	} {
		value := strings.TrimSpace(*address)
		if value == "" || strings.Contains(value, "{fqdn}") {
			*address = value
			continue
		}
		parsed, err := mail.ParseAddress(value)
		if err != nil || parsed.Address != value || strings.ContainsAny(value, ",;<>\r\n") {
			c.Warnings = append(c.Warnings, "invalid "+key+"; using an empty address")
			*address = ""
		} else {
			*address = value
		}
	}
	captcha := strings.ToLower(strings.TrimSpace(c.Server.Pages.Contact.Captcha))
	if captcha != "simple" && captcha != "recaptcha" && captcha != "hcaptcha" {
		c.Warnings = append(c.Warnings, "invalid server.pages.contact.captcha; using simple")
		captcha = "simple"
	}
	if captcha != "simple" {
		missingKey := ""
		if strings.TrimSpace(c.Server.Pages.Contact.CaptchaSiteKey) == "" {
			missingKey = "server.pages.contact.captcha_site_key"
		} else if strings.TrimSpace(c.Server.Pages.Contact.CaptchaSecretKey) == "" {
			missingKey = "server.pages.contact.captcha_secret_key"
		}
		if missingKey != "" {
			c.Warnings = append(c.Warnings, "missing "+missingKey+"; using simple contact CAPTCHA")
			captcha = "simple"
		}
	}
	c.Server.Pages.Contact.Captcha = captcha
	window := strings.TrimSpace(c.Server.Pages.Contact.Antispam.Window)
	if _, err := time.ParseDuration(window); err != nil || window == "" {
		c.Warnings = append(c.Warnings, "invalid server.pages.contact.antispam.window; using 1h")
		c.Server.Pages.Contact.Antispam.Window = defaults.Server.Pages.Contact.Antispam.Window
	}
}

func randomAvailableConfigPort() (int, error) {
	for attempt := 0; attempt < 1000; attempt++ {
		n, err := rand.Int(rand.Reader, big.NewInt(1000))
		if err != nil {
			return 0, fmt.Errorf("choose server port: %w", err)
		}
		port := 64000 + int(n.Int64())
		listener, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(port)))
		if err != nil {
			continue
		}
		if err := listener.Close(); err != nil {
			return 0, fmt.Errorf("release selected server port: %w", err)
		}
		return port, nil
	}
	return 0, errors.New("no available server port in 64000-64999")
}

func loadMetricsSecrets(serverConfigPath string, serverData []byte, serverConfigExists, serverConfigWritable bool, auth *MetricsAuthConfig, operatorToken *string, generatedOperatorToken, operatorTokenInvalid *bool, warnings *[]string) error {
	secretPath := filepath.Join(filepath.Dir(serverConfigPath), "secrets.yml")
	if err := secureExistingSecretsFile(secretPath); err != nil {
		return err
	}

	var secrets yaml.Node
	secretData, err := os.ReadFile(secretPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read metrics secrets: %w", err)
	}
	if len(secretData) > 0 {
		if err := yaml.Unmarshal(secretData, &secrets); err != nil {
			return fmt.Errorf("parse metrics secrets: %w", err)
		}
	}
	if len(secrets.Content) == 0 {
		secrets.Kind = yaml.DocumentNode
		secrets.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	*warnings = append(*warnings, sanitizeBaseNullKeys(&secrets, secretPath, "")...)
	*warnings = append(*warnings, unknownSecretConfigurationWarnings(&secrets, secretPath)...)

	var server yaml.Node
	if err := yaml.Unmarshal(serverData, &server); err != nil {
		return fmt.Errorf("parse configuration for metrics secret migration: %w", err)
	}
	if len(server.Content) == 0 {
		server.Kind = yaml.DocumentNode
		server.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	normalizeCanonicalSections(server.Content[0])

	serverRoot := server.Content[0]
	serverSection := ensureYAMLMapValue(serverRoot, "server")
	metrics := ensureYAMLMapValue(serverSection, "metrics")
	authConfig := ensureYAMLMapValue(metrics, "auth")
	tokensConfig := ensureYAMLMapValue(authConfig, "tokens")
	secretsRoot := secrets.Content[0]
	secretServer := ensureYAMLMapValue(secretsRoot, "server")
	secretMetrics := ensureYAMLMapValue(secretsRoot, "metrics")
	secretPrometheus := ensureYAMLMapValue(secretMetrics, "prometheus")
	secretGrafana := ensureYAMLMapValue(secretMetrics, "grafana")
	secretLokiToken := ensureYAMLMapValue(ensureYAMLMapValue(secretMetrics, "loki"), "token")
	legacySecretTokens := yamlMapNode(yamlMapNode(yamlMapNode(secretServer, "metrics"), "auth"), "tokens")
	legacyServerTokens := yamlMapNode(tokensConfig, "tokens")
	if legacyServerTokens == nil {
		legacyServerTokens = tokensConfig
	}
	secretTokenNode := yamlMapNode(secretServer, "token")
	configuredTokenNode := yamlMapNode(serverSection, "token")
	secretOperatorToken, secretTokenPresent, secretTokenInvalid := operatorTokenValue(secretTokenNode)
	configuredOperatorToken, _, configuredTokenInvalid := operatorTokenValue(configuredTokenNode)
	effectiveToken, effectiveTokenNode, invalidToken := secretOperatorToken, secretTokenNode, secretTokenInvalid
	effectiveTokenFile, effectiveTokenLine := secretPath, 0
	if secretTokenNode != nil {
		effectiveTokenLine = secretTokenNode.Line
	}
	if !secretTokenPresent {
		effectiveToken, effectiveTokenNode, invalidToken = configuredOperatorToken, configuredTokenNode, configuredTokenInvalid
		effectiveTokenFile, effectiveTokenLine = serverConfigPath, 0
		if configuredTokenNode != nil {
			effectiveTokenLine = configuredTokenNode.Line
		}
	}
	if invalidToken {
		*operatorTokenInvalid = true
		*operatorToken = ""
		*warnings = append(*warnings, fmt.Sprintf("invalid configuration key %s:%d server.token; operator authentication fails closed", effectiveTokenFile, effectiveTokenLine))
		if !secretTokenPresent && effectiveTokenNode != nil {
			setYAMLNode(secretServer, "token", cloneYAMLNode(effectiveTokenNode))
		}
	} else {
		if effectiveToken == "" {
			effectiveToken, err = newToken("adm_")
			if err != nil {
				return fmt.Errorf("generate operator token: %w", err)
			}
			*generatedOperatorToken = true
		}
		if !validPrefixedToken(effectiveToken, "adm_") {
			return errors.New("generated server.token is invalid")
		}
	}
	changedSecrets := len(secretData) == 0
	changedServer := !serverConfigExists
	if !invalidToken && yamlMapValue(secretServer, "token") != effectiveToken {
		setYAMLScalar(secretServer, "token", effectiveToken, "!!str")
		changedSecrets = true
	} else if invalidToken && !secretTokenPresent {
		changedSecrets = true
	}
	if configuredTokenNode != nil {
		removeYAMLMapValue(serverSection, "token")
		changedServer = true
	}
	if !invalidToken {
		*operatorToken = effectiveToken
	}
	if auth.Tokens == nil {
		auth.Tokens = make(map[string]string, 3)
	}
	for _, name := range []string{"prometheus", "grafana", "loki"} {
		secretTarget, secretKey := secretPrometheus, "token"
		switch name {
		case "grafana":
			secretTarget = secretGrafana
		case "loki":
			secretTarget, secretKey = secretLokiToken, "pull"
		}
		value := yamlMapValue(secretTarget, secretKey)
		if value == "" {
			value = yamlMapValue(legacySecretTokens, name)
		}
		if value == "" {
			value = auth.Tokens[name]
		}
		if value == "" {
			value, err = newMetricsToken()
			if err != nil {
				return fmt.Errorf("generate metrics token: %w", err)
			}
		}
		auth.Tokens[name] = value
		if yamlMapValue(secretTarget, secretKey) != value {
			setYAMLScalar(secretTarget, secretKey, value, "!!str")
			changedSecrets = true
		}
		if yamlMapValue(legacySecretTokens, name) != "" {
			removeYAMLMapValue(legacySecretTokens, name)
			changedSecrets = true
		}
		if yamlMapNode(legacyServerTokens, name) != nil {
			removeYAMLMapValue(legacyServerTokens, name)
			changedServer = true
		}
	}
	if legacySecretTokens != nil && len(legacySecretTokens.Content) == 0 {
		legacyMetrics := yamlMapNode(secretServer, "metrics")
		legacyAuth := yamlMapNode(legacyMetrics, "auth")
		removeYAMLMapValue(legacyAuth, "tokens")
		if len(legacyAuth.Content) == 0 {
			removeYAMLMapValue(legacyMetrics, "auth")
		}
		if len(legacyMetrics.Content) == 0 {
			removeYAMLMapValue(secretServer, "metrics")
		}
		if len(secretServer.Content) == 0 {
			removeYAMLMapValue(secretsRoot, "server")
		}
		changedSecrets = true
	}
	if legacyServerTokens != nil && len(legacyServerTokens.Content) == 0 {
		legacyAuth := yamlMapNode(metrics, "auth")
		removeYAMLMapValue(legacyAuth, "tokens")
		if len(legacyAuth.Content) == 0 {
			removeYAMLMapValue(metrics, "auth")
		}
	}
	if changedSecrets {
		if err := saveYAMLConfig(secretPath, &secrets); err != nil {
			return fmt.Errorf("persist metrics secrets: %w", err)
		}
	}
	if changedServer && serverConfigWritable {
		if err := saveYAMLConfig(serverConfigPath, &server); err != nil {
			return fmt.Errorf("remove metrics secrets from server configuration: %w", err)
		}
	}
	return nil
}

func loadBackupSecrets(configPath string, serverData []byte, serverConfigWritable bool, backup *BackupConfig, security *SecurityConfig, warnings *[]string) error {
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(secretPath); err != nil {
		return err
	}
	secretData, err := os.ReadFile(secretPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read backup secrets: %w", err)
	}
	var secrets yaml.Node
	if len(secretData) > 0 {
		if err := yaml.Unmarshal(secretData, &secrets); err != nil {
			return fmt.Errorf("parse backup secrets: %w", err)
		}
	}
	if len(secrets.Content) == 0 {
		secrets.Kind = yaml.DocumentNode
		secrets.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}

	var server yaml.Node
	if err := yaml.Unmarshal(serverData, &server); err != nil {
		return fmt.Errorf("parse configuration for backup secret migration: %w", err)
	}
	if len(server.Content) == 0 {
		server.Kind = yaml.DocumentNode
		server.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	promoteCanonicalServerSections(&server)
	serverRoot := server.Content[0]
	serverBackup := ensureYAMLMapValue(serverRoot, "backup")
	serverSecurity := ensureYAMLMapValue(serverRoot, "security")
	legacyPassword := yamlMapValue(serverBackup, "encryption_password")
	legacyKey := yamlMapValue(serverSecurity, "encryption_key")
	legacyKeyVersion := yamlMapValue(serverSecurity, "encryption_key_version")

	secretRoot := secrets.Content[0]
	secretBackup := canonicalSecretSection(secretRoot, "backup")
	if secretBackup == nil {
		secretBackup = ensureYAMLMapValue(secretRoot, "backup")
	}
	secretSecurity := canonicalSecretSection(secretRoot, "security")
	if secretSecurity == nil {
		secretSecurity = ensureYAMLMapValue(secretRoot, "security")
	}
	storedPassword := yamlMapValue(secretBackup, "encryption_password")
	storedKey := yamlMapValue(secretSecurity, "encryption_key")
	storedKeyVersion := yamlMapValue(secretSecurity, "encryption_key_version")

	changedSecrets := len(secretData) == 0
	changedServer := false
	if storedKey == "" && legacyKey != "" {
		storedKey = legacyKey
		setYAMLScalar(secretSecurity, "encryption_key", storedKey, "!!str")
		changedSecrets = true
	}
	if storedKeyVersion == "" && legacyKeyVersion != "" {
		storedKeyVersion = legacyKeyVersion
		setYAMLScalar(secretSecurity, "encryption_key_version", storedKeyVersion, "!!int")
		changedSecrets = true
	}
	if storedPassword == "" && legacyPassword != "" {
		storedPassword = legacyPassword
	}
	if legacyKey != "" {
		removeYAMLMapValue(serverSecurity, "encryption_key")
		changedServer = true
	}
	if legacyKeyVersion != "" {
		removeYAMLMapValue(serverSecurity, "encryption_key_version")
		changedServer = true
	}
	if legacyPassword != "" {
		removeYAMLMapValue(serverBackup, "encryption_password")
		changedServer = true
	}

	keyBytes, keyErr := base64.StdEncoding.DecodeString(storedKey)
	if keyErr != nil {
		keyBytes, keyErr = base64.RawStdEncoding.DecodeString(storedKey)
	}
	if keyErr == nil && len(keyBytes) != 32 {
		keyErr = errors.New("key length is invalid")
	}
	if storedKey != "" && keyErr != nil {
		security.EncryptionKeyUnreadable = true
		*warnings = append(*warnings, "invalid server.security.encryption_key in secrets.yml; encrypted values cannot be read")
	}
	passwordIsEncrypted := strings.HasPrefix(storedPassword, "enc:v1:")
	if keyErr != nil && !passwordIsEncrypted {
		keyBytes = nil
	}
	if len(keyBytes) == 0 && !passwordIsEncrypted {
		keyBytes = make([]byte, 32)
		if _, err := rand.Read(keyBytes); err != nil {
			return fmt.Errorf("generate server encryption key: %w", err)
		}
		storedKey = base64.StdEncoding.EncodeToString(keyBytes)
		setYAMLScalar(secretSecurity, "encryption_key", storedKey, "!!str")
		changedSecrets = true
	}

	version := 1
	if storedKeyVersion != "" {
		parsedVersion, parseErr := strconv.Atoi(storedKeyVersion)
		if parseErr != nil || parsedVersion < 1 {
			*warnings = append(*warnings, "invalid server.security.encryption_key_version in secrets.yml; using 1")
		} else {
			version = parsedVersion
		}
	}
	if storedKeyVersion == "" {
		setYAMLScalar(secretSecurity, "encryption_key_version", "1", "!!int")
		changedSecrets = true
	}
	if !security.EncryptionKeyUnreadable && len(keyBytes) == 32 {
		security.EncryptionKey = base64.StdEncoding.EncodeToString(keyBytes)
		security.EncryptionKeyVersion = version
	}

	backup.EncryptionPassword = ""
	backup.PasswordUnreadable = false
	if passwordIsEncrypted {
		if keyErr != nil || len(keyBytes) != 32 {
			backup.PasswordUnreadable = true
		} else {
			ciphertext, decodeErr := base64.StdEncoding.DecodeString(strings.TrimPrefix(storedPassword, "enc:v1:"))
			if decodeErr != nil {
				backup.PasswordUnreadable = true
			} else {
				plaintext, decryptErr := secretcrypt.Decrypt(keyBytes, ciphertext)
				if decryptErr != nil {
					backup.PasswordUnreadable = true
				} else {
					backup.EncryptionPassword = string(plaintext)
				}
			}
		}
		if backup.PasswordUnreadable {
			*warnings = append(*warnings, "server.backup.encryption_password cannot be decrypted; scheduled backups must fail closed")
		}
	} else if storedPassword != "" {
		backup.EncryptionPassword = storedPassword
		if len(keyBytes) != 32 {
			backup.PasswordUnreadable = true
			*warnings = append(*warnings, "server.backup.encryption_password cannot be secured; scheduled backups must fail closed")
		} else {
			ciphertext, encryptErr := secretcrypt.Encrypt(keyBytes, []byte(storedPassword))
			if encryptErr != nil {
				return fmt.Errorf("encrypt backup password at rest: %w", encryptErr)
			}
			storedPassword = "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)
			setYAMLScalar(secretBackup, "encryption_password", storedPassword, "!!str")
			changedSecrets = true
		}
	}
	backup.Encryption.Enabled = backup.EncryptionPassword != "" && !backup.PasswordUnreadable

	if changedSecrets {
		if err := saveYAMLConfig(secretPath, &secrets); err != nil {
			return fmt.Errorf("persist backup secrets: %w", err)
		}
	}
	if changedServer && serverConfigWritable {
		if err := saveYAMLConfig(configPath, &server); err != nil {
			return fmt.Errorf("remove secrets from server configuration: %w", err)
		}
	}
	return nil
}

func (c *Config) normalizeBackupRestore(configPath string) {
	defaults := Default()
	backup := &c.Server.Backup.Retention
	setDefault := func(path string, valid bool, assign func()) {
		if !valid {
			c.Warnings = append(c.Warnings, "invalid "+path+"; using default")
			assign()
		}
	}
	setDefault("server.backup.retention.max_backups", backup.MaxBackups >= 1 && backup.MaxBackups <= 365, func() { backup.MaxBackups = defaults.Server.Backup.Retention.MaxBackups })
	setDefault("server.backup.retention.keep_weekly", backup.KeepWeekly >= 0 && backup.KeepWeekly <= 52, func() { backup.KeepWeekly = 0 })
	setDefault("server.backup.retention.keep_monthly", backup.KeepMonthly >= 0 && backup.KeepMonthly <= 12, func() { backup.KeepMonthly = 0 })
	setDefault("server.backup.retention.keep_yearly", backup.KeepYearly >= 0 && backup.KeepYearly <= 10, func() { backup.KeepYearly = 0 })
	setDefault("server.backup.retention.max_total_size", validSizeLimit(backup.MaxTotalSize), func() { backup.MaxTotalSize = defaults.Server.Backup.Retention.MaxTotalSize })
	r := &c.Server.Restore
	setDefault("server.restore.max_archive_size", validByteSize(r.MaxArchiveSize), func() { r.MaxArchiveSize = defaults.Server.Restore.MaxArchiveSize })
	setDefault("server.restore.max_expanded_size", validByteSize(r.MaxExpandedSize), func() { r.MaxExpandedSize = defaults.Server.Restore.MaxExpandedSize })
	setDefault("server.restore.max_files", r.MaxFiles > 0, func() { r.MaxFiles = defaults.Server.Restore.MaxFiles })
	setDefault("server.restore.max_path_length", r.MaxPathLength > 0, func() { r.MaxPathLength = defaults.Server.Restore.MaxPathLength })
	setDefault("server.restore.max_file_size", validByteSize(r.MaxFileSize), func() { r.MaxFileSize = defaults.Server.Restore.MaxFileSize })
	setDefault("server.restore.max_ratio", r.MaxRatio > 0, func() { r.MaxRatio = defaults.Server.Restore.MaxRatio })
	i := &c.Server.Import
	setDefault("server.import.max_archive_size", validByteSize(i.MaxArchiveSize), func() { i.MaxArchiveSize = defaults.Server.Import.MaxArchiveSize })
	setDefault("server.import.max_expanded_size", validByteSize(i.MaxExpandedSize), func() { i.MaxExpandedSize = defaults.Server.Import.MaxExpandedSize })
	setDefault("server.import.max_files", i.MaxFiles > 0, func() { i.MaxFiles = defaults.Server.Import.MaxFiles })
	setDefault("server.import.max_file_size", validByteSize(i.MaxFileSize), func() { i.MaxFileSize = defaults.Server.Import.MaxFileSize })
	setDefault("server.import.max_ratio", i.MaxRatio > 0, func() { i.MaxRatio = defaults.Server.Import.MaxRatio })
	if c.Server.Maintenance.Cleanup.DiskThreshold < 1 || c.Server.Maintenance.Cleanup.DiskThreshold > 100 {
		c.Warnings = append(c.Warnings, "invalid server.maintenance.cleanup.disk_threshold; using default")
		c.Server.Maintenance.Cleanup.DiskThreshold = defaults.Server.Maintenance.Cleanup.DiskThreshold
	}
	if c.Server.Maintenance.Cleanup.LogRetentionDays < 0 {
		c.Warnings = append(c.Warnings, "invalid server.maintenance.cleanup.log_retention_days; using default")
		c.Server.Maintenance.Cleanup.LogRetentionDays = defaults.Server.Maintenance.Cleanup.LogRetentionDays
	}
	selfHealing := &c.Server.Maintenance.SelfHealing
	if interval, err := time.ParseDuration(selfHealing.RetryInterval); err != nil || interval <= 0 {
		c.Warnings = append(c.Warnings, "invalid server.maintenance.self_healing.retry_interval; using default")
		selfHealing.RetryInterval = defaults.Server.Maintenance.SelfHealing.RetryInterval
	}
	if selfHealing.MaxAttempts < 0 {
		c.Warnings = append(c.Warnings, "invalid server.maintenance.self_healing.max_attempts; using default")
		selfHealing.MaxAttempts = defaults.Server.Maintenance.SelfHealing.MaxAttempts
	}
	if c.Server.Compliance == nil {
		c.Server.Compliance = defaultComplianceConfig()
	} else {
		for name := range defaultComplianceConfig() {
			if _, ok := c.Server.Compliance[name]; !ok {
				c.Server.Compliance[name] = false
			}
		}
	}
	if configPath == "" && c.Server.Backup.EncryptionPassword != "" {
		c.Server.Backup.PasswordUnreadable = true
		c.Server.Backup.Encryption.Enabled = false
	}
}

func validateImport(settings ImportConfig) error {
	if !validByteSize(settings.MaxArchiveSize) {
		return errors.New("server.import.max_archive_size must be a positive byte size")
	}
	if !validByteSize(settings.MaxExpandedSize) {
		return errors.New("server.import.max_expanded_size must be a positive byte size")
	}
	if settings.MaxFiles <= 0 {
		return errors.New("server.import.max_files must be positive")
	}
	if !validByteSize(settings.MaxFileSize) {
		return errors.New("server.import.max_file_size must be a positive byte size")
	}
	if settings.MaxRatio <= 0 {
		return errors.New("server.import.max_ratio must be positive")
	}
	return nil
}

func validateBackupRestore(backup BackupConfig, restore RestoreConfig, maintenance MaintenanceConfig) error {
	retention := backup.Retention
	if retention.MaxBackups < 1 || retention.MaxBackups > 365 {
		return errors.New("server.backup.retention.max_backups must be between 1 and 365")
	}
	if retention.KeepWeekly < 0 || retention.KeepWeekly > 52 {
		return errors.New("server.backup.retention.keep_weekly must be between 0 and 52")
	}
	if retention.KeepMonthly < 0 || retention.KeepMonthly > 12 {
		return errors.New("server.backup.retention.keep_monthly must be between 0 and 12")
	}
	if retention.KeepYearly < 0 || retention.KeepYearly > 10 {
		return errors.New("server.backup.retention.keep_yearly must be between 0 and 10")
	}
	if !validSizeLimit(retention.MaxTotalSize) {
		return errors.New("server.backup.retention.max_total_size must be an absolute size, percentage, or off")
	}
	if !validByteSize(restore.MaxArchiveSize) {
		return errors.New("server.restore.max_archive_size must be a positive byte size")
	}
	if !validByteSize(restore.MaxExpandedSize) {
		return errors.New("server.restore.max_expanded_size must be a positive byte size")
	}
	if restore.MaxFiles <= 0 {
		return errors.New("server.restore.max_files must be positive")
	}
	if restore.MaxPathLength <= 0 {
		return errors.New("server.restore.max_path_length must be positive")
	}
	if !validByteSize(restore.MaxFileSize) {
		return errors.New("server.restore.max_file_size must be a positive byte size")
	}
	if restore.MaxRatio <= 0 {
		return errors.New("server.restore.max_ratio must be positive")
	}
	if maintenance.Cleanup.DiskThreshold < 1 || maintenance.Cleanup.DiskThreshold > 100 {
		return errors.New("server.maintenance.cleanup.disk_threshold must be between 1 and 100")
	}
	if maintenance.Cleanup.LogRetentionDays < 0 {
		return errors.New("server.maintenance.cleanup.log_retention_days must not be negative")
	}
	if interval, err := time.ParseDuration(maintenance.SelfHealing.RetryInterval); err != nil || interval <= 0 {
		return errors.New("server.maintenance.self_healing.retry_interval must be a positive duration")
	}
	if maintenance.SelfHealing.MaxAttempts < 0 {
		return errors.New("server.maintenance.self_healing.max_attempts must not be negative")
	}
	return nil
}

func validSizeLimit(value string) bool {
	value = strings.TrimSpace(value)
	if strings.EqualFold(value, "off") || value == "0" {
		return true
	}
	if strings.HasSuffix(value, "%") {
		n, err := strconv.Atoi(strings.TrimSuffix(value, "%"))
		return err == nil && n > 0 && n <= 100
	}
	return validByteSize(value)
}

func validByteSize(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	unitText := ""
	upper := strings.ToUpper(value)
	for _, suffix := range []string{"KB", "MB", "GB", "TB"} {
		if strings.HasSuffix(upper, suffix) {
			unitText = suffix
			value = strings.TrimSpace(value[:len(value)-len(suffix)])
			break
		}
	}
	if unitText == "" && len(value) > 0 {
		unit := value[len(value)-1]
		if strings.ContainsRune("kKmMgGtT", rune(unit)) {
			unitText = strings.ToUpper(string(unit))
			value = strings.TrimSpace(value[:len(value)-1])
		}
	}
	multiplier := uint64(1)
	switch unitText {
	case "K", "KB":
		multiplier = 1 << 10
	case "M", "MB":
		multiplier = 1 << 20
	case "G", "GB":
		multiplier = 1 << 30
	case "T", "TB":
		multiplier = 1 << 40
	}
	n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
	return err == nil && n > 0 && n <= ^uint64(0)/multiplier
}

// ParseByteSize converts a positive byte count or binary unit size to bytes.
func ParseByteSize(value string) (int64, error) {
	value = strings.TrimSpace(value)
	unitText := ""
	upper := strings.ToUpper(value)
	for _, suffix := range []string{"KB", "MB", "GB", "TB"} {
		if strings.HasSuffix(upper, suffix) {
			unitText = suffix
			value = strings.TrimSpace(value[:len(value)-len(suffix)])
			break
		}
	}
	if unitText == "" && value != "" && strings.ContainsRune("kKmMgGtT", rune(value[len(value)-1])) {
		unitText = strings.ToUpper(value[len(value)-1:])
		value = strings.TrimSpace(value[:len(value)-1])
	}
	multiplier := uint64(1)
	switch unitText {
	case "K", "KB":
		multiplier = 1 << 10
	case "M", "MB":
		multiplier = 1 << 20
	case "G", "GB":
		multiplier = 1 << 30
	case "T", "TB":
		multiplier = 1 << 40
	}
	n, err := strconv.ParseUint(value, 10, 64)
	if err != nil || n == 0 || n > uint64(^uint64(0)>>1)/multiplier {
		return 0, errors.New("byte size must be a positive supported size")
	}
	return int64(n * multiplier), nil
}

func newMetricsToken() (string, error) {
	return newToken("mtr_")
}

func newToken(prefix string) (string, error) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	const limit = 256 - 256%len(alphabet)
	characters := make([]byte, 0, 32)
	for len(characters) < 32 {
		var random [32]byte
		if _, err := rand.Read(random[:]); err != nil {
			return "", err
		}
		for _, value := range random {
			if int(value) >= limit {
				continue
			}
			characters = append(characters, alphabet[int(value)%len(alphabet)])
			if len(characters) == 32 {
				break
			}
		}
	}
	return prefix + string(characters), nil
}

func validPrefixedToken(value, prefix string) bool {
	if !strings.HasPrefix(value, prefix) || len(value) != len(prefix)+32 {
		return false
	}
	for _, character := range value[len(prefix):] {
		if !strings.ContainsRune("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", character) {
			return false
		}
	}
	return true
}

func operatorTokenValue(node *yaml.Node) (string, bool, bool) {
	if node == nil || node.Tag == "!!null" {
		return "", false, false
	}
	if node.Kind == yaml.ScalarNode {
		if node.Value == "" {
			return "", false, false
		}
		return node.Value, true, !validPrefixedToken(node.Value, "adm_") || node.Tag != "!!str"
	}
	if (node.Kind == yaml.SequenceNode || node.Kind == yaml.MappingNode) && len(node.Content) == 0 {
		return "", false, false
	}
	return "", true, true
}

func cloneYAMLNode(node *yaml.Node) *yaml.Node {
	if node == nil {
		return nil
	}
	clone := *node
	clone.Content = make([]*yaml.Node, len(node.Content))
	for index, child := range node.Content {
		clone.Content[index] = cloneYAMLNode(child)
	}
	return &clone
}

func (c *Config) applyEnvironment() {
	for _, setting := range []struct {
		name  string
		value **bool
	}{{"USENEXUS_OUTPUT_COLOR", &c.Output.Color}, {"USENEXUS_OUTPUT_EMOJI", &c.Output.Emoji}} {
		value, exists := os.LookupEnv(setting.name)
		if !exists || strings.TrimSpace(value) == "" {
			continue
		}
		parsed, err := ParseBool(value, false)
		if err != nil {
			c.Warnings = append(c.Warnings, "invalid "+setting.name+"; using configured output setting")
			continue
		}
		*setting.value = &parsed
	}
	if c.Users.Registration.Mode != "" {
		c.Users.RegistrationMode = c.Users.Registration.Mode
	}
	if c.Users.RegistrationMode == "" {
		c.Users.RegistrationMode = "open"
	}
	c.Users.RequireEmailVerification = c.Users.Registration.RequireEmailVerification
	if value := os.Getenv("LISTEN"); value != "" {
		c.Server.Address = value
	}
	if v := os.Getenv("PORT"); v != "" {
		if httpPort, httpsPort, dual, err := ParsePortSpec(v); err == nil {
			c.Server.Port, c.Server.PortSpec = httpPort, v
			if dual {
				c.Server.HTTPSPort = httpsPort
			} else {
				c.Server.HTTPSPort = 0
			}
		} else {
			c.Warnings = append(c.Warnings, "invalid PORT; using configured port")
		}
	}
	for _, setting := range []struct {
		name    string
		value   *int
		enabled *bool
	}{{"NNTP_PORT", &c.NNTP.Port, nil}, {"NNTPS_PORT", &c.NNTP.TLSPort, nil}, {"SMTP_IN_PORT", &c.SMTPIn.Port, nil}, {"SMTP_MX_PORT", &c.SMTPIn.Port, nil}, {"SMTP_SUBMISSION_PORT", &c.SMTPSubmission.Port, &c.SMTPSubmission.Enabled}, {"SMTPS_PORT", &c.SMTPS.Port, &c.SMTPS.Enabled}, {"SMTP_SMTPS_PORT", &c.SMTPS.Port, &c.SMTPS.Enabled}} {
		if value := os.Getenv(setting.name); value != "" {
			port, err := strconv.Atoi(value)
			if err != nil || port < 0 || port > 65535 {
				c.Warnings = append(c.Warnings, "invalid "+setting.name+"; using configured port")
				continue
			}
			*setting.value = port
			if port == 0 && setting.enabled != nil {
				*setting.enabled = false
			}
		}
	}
	if c.Database.URL != "" {
		if parsed, parseErr := url.Parse(c.Database.URL); parseErr == nil {
			urlDriver := databaseDriverForScheme(parsed.Scheme)
			if urlDriver != "" {
				if configured := strings.ToLower(strings.TrimSpace(c.Database.Driver)); configured != "" && !databaseDriverMatchesURL(configured, urlDriver) {
					c.Warnings = append(c.Warnings, "database.driver does not match database.url scheme; using the URL scheme")
				}
				c.Database.Driver = urlDriver
				c.Server.Database.Driver = urlDriver
			}
		}
	}
	if c.Server.Notifications.Email.SMTP.Port < 1 || c.Server.Notifications.Email.SMTP.Port > 65535 {
		c.Warnings = append(c.Warnings, "invalid server.notifications.email.smtp.port; using 587")
		c.Server.Notifications.Email.SMTP.Port = 587
	}
	if c.Server.Notifications.RetentionDays < 1 || c.Server.Notifications.RetentionDays > 3650 {
		c.Warnings = append(c.Warnings, "invalid server.notifications.retention_days; using 30")
		c.Server.Notifications.RetentionDays = 30
	}
	tlsMode := strings.ToLower(c.Server.Notifications.Email.SMTP.TLS)
	if tlsMode != "" && tlsMode != "auto" && tlsMode != "starttls" && tlsMode != "tls" && tlsMode != "none" {
		c.Warnings = append(c.Warnings, "invalid server.notifications.email.smtp.tls; using auto")
		tlsMode = "auto"
	}
	if tlsMode == "" {
		tlsMode = "auto"
	}
	c.Server.Notifications.Email.SMTP.TLS = tlsMode
	var notificationWarnings []string
	c.Server.Notifications, notificationWarnings = normalizeNotificationsSettings(c.Server.Notifications)
	c.Warnings = append(c.Warnings, notificationWarnings...)
}

func databaseDriverForScheme(scheme string) string {
	switch strings.ToLower(scheme) {
	case "file":
		return "sqlite"
	case "libsql", "https", "http":
		return "libsql"
	case "postgres", "postgresql":
		return "pgx"
	case "mysql", "mariadb":
		return "mysql"
	case "sqlserver", "mssql":
		return "sqlserver"
	case "mongodb", "mongodb+srv":
		return "mongodb"
	default:
		return ""
	}
}

func databaseDriverMatchesURL(configured, urlDriver string) bool {
	if configured == urlDriver {
		return true
	}
	switch urlDriver {
	case "pgx":
		return configured == "postgres" || configured == "pgsql" || configured == "postgresql"
	case "mysql":
		return configured == "mariadb"
	case "sqlserver":
		return configured == "mssql"
	case "libsql":
		return configured == "turso"
	default:
		return false
	}
}

func validateUserRoles(roles UserRolesConfig) error {
	if len(roles.Available) == 0 {
		roles.Available = []string{"admin", "moderator", "user"}
	}
	builtins := map[string]bool{"admin": true, "moderator": true, "user": true}
	available := make(map[string]bool, len(roles.Available))
	for _, name := range roles.Available {
		name = strings.TrimSpace(name)
		if !regexp.MustCompile(`^[a-z][a-z0-9_-]{1,63}$`).MatchString(name) || available[name] {
			return errors.New("users.roles.available must contain unique lowercase role slugs")
		}
		available[name] = true
	}
	for name := range builtins {
		if !available[name] {
			return errors.New("users.roles.available must include admin, moderator, and user")
		}
	}
	if roles.Default != "" && !available[roles.Default] {
		return errors.New("users.roles.default must name an available role")
	}
	for name, permissions := range roles.Permissions {
		if builtins[name] || !available[name] {
			return errors.New("users.roles.permissions may define available custom roles only")
		}
		seen := make(map[string]bool, len(permissions))
		for _, permission := range permissions {
			if permission != "read" && permission != "write" && permission != "delete" && permission != "moderate" || seen[permission] {
				return errors.New("users.roles.permissions contains an unsupported or duplicate permission")
			}
			seen[permission] = true
		}
	}
	return nil
}

func ValidateAnnouncements(settings WebAnnouncementsConfig) error {
	if len(settings.Messages) > 100 {
		return errors.New("web.announcements.messages may contain at most 100 entries")
	}
	seen := make(map[string]bool, len(settings.Messages))
	for index, message := range settings.Messages {
		prefix := fmt.Sprintf("web.announcements.messages[%d]", index)
		if !announcementIDPattern.MatchString(message.ID) || seen[message.ID] {
			return fmt.Errorf("%s.id must be a unique lowercase slug of at most 64 characters", prefix)
		}
		seen[message.ID] = true
		switch message.Type {
		case "info", "warning", "error", "success":
		default:
			return fmt.Errorf("%s.type must be info, warning, error, or success", prefix)
		}
		if strings.TrimSpace(message.Title) == "" || utf8.RuneCountInString(message.Title) > 120 {
			return fmt.Errorf("%s.title must contain 1 to 120 characters", prefix)
		}
		if strings.TrimSpace(message.Message) == "" || utf8.RuneCountInString(message.Message) > 5000 {
			return fmt.Errorf("%s.message must contain 1 to 5000 characters", prefix)
		}
		start, err := parseAnnouncementTime(prefix+".start", message.Start)
		if err != nil {
			return err
		}
		end, err := parseAnnouncementTime(prefix+".end", message.End)
		if err != nil {
			return err
		}
		if !start.IsZero() && !end.IsZero() && !start.Before(end) {
			return fmt.Errorf("%s.start must be before end", prefix)
		}
	}
	return nil
}

func parseAnnouncementTime(name, value string) (time.Time, error) {
	if strings.TrimSpace(value) == "" {
		return time.Time{}, nil
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s must be an RFC 3339 UTC timestamp", name)
	}
	_, offset := parsed.Zone()
	if offset != 0 {
		return time.Time{}, fmt.Errorf("%s must be an RFC 3339 UTC timestamp", name)
	}
	return parsed.UTC(), nil
}

func (c Config) Validate() error {
	if strings.TrimSpace(c.Server.Cluster.ID) != "" {
		cacheType := strings.ToLower(strings.TrimSpace(c.Server.Cache.Type))
		if cacheType != "valkey" && cacheType != "redis" {
			return errors.New("server.cache.type must be valkey or redis when server.cluster.id is configured")
		}
	}
	if err := ValidateBaseURL(c.Server.BaseURL); err != nil {
		return err
	}
	if err := ValidateURLDetectionSettings(c.Server.URLDetection); err != nil {
		return err
	}
	if err := ValidatePublicOriginForMode(c.Server.PublicOrigin, c.Server.Mode, "usenexus"); err != nil {
		return err
	}
	if err := ValidateServerLimits(c.Server.Limits); err != nil {
		return err
	}
	if err := ValidateServerCompression(c.Server.Compression); err != nil {
		return err
	}
	if err := validateCORS(c.Web.CORS); err != nil {
		return err
	}
	if err := ValidateAnnouncements(c.Web.Announcements); err != nil {
		return err
	}
	if err := ValidateWebSettings(c.Web); err != nil {
		return err
	}
	if err := validateI18N(c.Server.I18N); err != nil {
		return err
	}
	if err := validateSessions(c.Server.Session); err != nil {
		return err
	}
	if err := validateBackupRestore(c.Server.Backup, c.Server.Restore, c.Server.Maintenance); err != nil {
		return err
	}
	if err := validateImport(c.Server.Import); err != nil {
		return err
	}
	if err := validateAuditLog(c.Server.Logs.Audit); err != nil {
		return err
	}
	if err := validateLogFiles(c.Server.Logs); err != nil {
		return err
	}
	if err := ValidateRemoteLogs(c.Server.Logs.Remote); err != nil {
		return err
	}
	if err := validateUpdate(c.Server.Update); err != nil {
		return err
	}
	if err := validateOverlays(c.Server.Tor, c.Server.I2P); err != nil {
		return err
	}
	if err := validateRateLimit(c.Server.RateLimit); err != nil {
		return err
	}
	if err := validateGeoIP(c.Server.GeoIP); err != nil {
		return err
	}
	if err := validateSecurity(c.Server.Security, c.Server.Auth); err != nil {
		return err
	}
	if c.Server.SEO.Feed.MaxItems < 1 || c.Server.SEO.Feed.MaxItems > 200 {
		return errors.New("server.seo.feed.max_items must be between 1 and 200")
	}
	if utf8.RuneCountInString(c.Server.SEO.Feed.Title) > 140 {
		return errors.New("server.seo.feed.title must be at most 140 characters")
	}
	for _, proxy := range c.Server.TrustedProxies.Additional {
		if !validTrustedProxy(proxy) {
			return fmt.Errorf("server.trusted_proxies.additional contains an invalid IP, CIDR, or hostname: %q", proxy)
		}
	}
	proxyHeader := strings.ToLower(strings.TrimSpace(c.Server.TrustedProxies.ClientIPHeader))
	if proxyHeader != "" && proxyHeader != "auto" && proxyHeader != "x-forwarded-for" && proxyHeader != "forwarded" && proxyHeader != "cf-connecting-ip" && proxyHeader != "true-client-ip" && proxyHeader != "x-real-ip" && proxyHeader != "x-client-ip" {
		return errors.New("server.trusted_proxies.client_ip_header must be auto or a supported client IP header")
	}
	domains := c.Server.Features.CustomDomains
	if domains.MaxDomainsPerUser < 0 || domains.MaxDomainsPerOrg < 0 {
		return errors.New("custom domain limits must not be negative")
	}
	verificationTTL, err := time.ParseDuration(domains.VerificationTTL)
	if err != nil || verificationTTL <= 0 {
		return errors.New("server.features.custom_domains.verification_ttl must be a positive duration")
	}
	if domains.SSLRenewalDays < 1 || domains.SSLRenewalDays > 90 {
		return errors.New("server.features.custom_domains.ssl_renewal_days must be between 1 and 90")
	}
	for _, pattern := range domains.BlockedPatterns {
		if _, err := regexp.Compile(pattern); err != nil {
			return fmt.Errorf("invalid custom domain blocked pattern: %w", err)
		}
	}
	resetTTL, err := time.ParseDuration(c.Users.PasswordResetTTL)
	if err != nil || resetTTL <= 0 {
		return errors.New("user.password_reset_ttl must be a positive duration")
	}
	verifyTTL, err := time.ParseDuration(c.Users.Registration.EmailVerifyTTL)
	if err != nil || verifyTTL < time.Hour || verifyTTL > 7*24*time.Hour {
		return errors.New("user.registration.email_verify_ttl must be between 1h and 7d")
	}
	partialSessionTTL, err := time.ParseDuration(c.Auth.PartialSessionTTL)
	if err != nil || partialSessionTTL <= 0 {
		return errors.New("auth.partial_session_ttl must be a positive duration")
	}
	catchUpWindow, err := time.ParseDuration(c.Scheduler.CatchUpWindow)
	if err != nil || catchUpWindow <= 0 {
		return errors.New("scheduler.catch_up_window must be a positive duration")
	}
	for name, task := range c.Scheduler.Tasks {
		if strings.TrimSpace(task.Schedule) == "" {
			return fmt.Errorf("scheduler.%s.schedule is required", name)
		}
		if task.RetryOnFail {
			delay, err := time.ParseDuration(task.RetryDelay)
			if err != nil || delay <= 0 {
				return fmt.Errorf("scheduler.%s.retry_delay must be a positive duration when retry_on_fail is true", name)
			}
		}
		timeout := NormalizeSchedulerTaskConfig(task).Timeout
		if duration, err := time.ParseDuration(timeout); err != nil || duration <= 0 {
			return fmt.Errorf("scheduler.%s.timeout must be a positive duration", name)
		}
	}
	if c.Server.Port < 1 || c.Server.Port > 65535 {
		return errors.New("server.port must be between 1 and 65535")
	}
	if c.Server.HTTPSPort < 0 || c.Server.HTTPSPort > 65535 {
		return errors.New("server.https_port must be between 0 and 65535")
	}
	if c.NNTP.Port < 0 || c.NNTP.Port > 65535 || c.NNTP.TLSPort < 0 || c.NNTP.TLSPort > 65535 {
		return errors.New("NNTP ports must be between 0 and 65535")
	}
	if c.SMTPIn.Port < 0 || c.SMTPIn.Port > 65535 {
		return errors.New("smtp_in.port must be between 0 and 65535")
	}
	if c.SMTPSubmission.Port < 0 || c.SMTPSubmission.Port > 65535 || c.SMTPS.Port < 0 || c.SMTPS.Port > 65535 {
		return errors.New("SMTP submission ports must be between 0 and 65535")
	}
	if c.SMTPSubmission.Enabled && c.SMTPSubmission.Port == 0 {
		return errors.New("smtp_submission.port must be positive when enabled")
	}
	if c.SMTPS.Enabled && c.SMTPS.Port == 0 {
		return errors.New("smtps.port must be positive when enabled")
	}
	if c.Server.Notifications.Email.SMTP.Port < 1 || c.Server.Notifications.Email.SMTP.Port > 65535 {
		return errors.New("server.notifications.email.smtp.port must be between 1 and 65535")
	}
	if c.Server.Notifications.RetentionDays < 1 || c.Server.Notifications.RetentionDays > 3650 {
		return errors.New("server.notifications.retention_days must be between 1 and 3650")
	}
	if err := ValidateNotificationsSettings(c.Server.Notifications); err != nil {
		return err
	}
	switch c.Server.Notifications.Email.SMTP.TLS {
	case "", "auto", "starttls", "tls", "none":
	default:
		return errors.New("server.notifications.email.smtp.tls must be auto, starttls, tls, or none")
	}
	if c.SMTPIn.MaxMessageSize < 1 {
		return errors.New("smtp_in.max_message_size must be positive")
	}
	if c.SMTPIn.MaxRecipients < 1 {
		return errors.New("smtp_in.max_recipients must be positive")
	}
	if c.SMTPIn.MaxConnections < 1 {
		return errors.New("smtp_in.max_connections must be positive")
	}
	switch c.SMTPIn.Mode {
	case "public_mx", "trusted_upstream_only":
	default:
		return errors.New("smtp_in.mode must be public_mx or trusted_upstream_only")
	}
	for _, network := range c.SMTPIn.TrustedNetworks {
		if _, err := netip.ParsePrefix(strings.TrimSpace(network)); err != nil {
			if _, addressErr := netip.ParseAddr(strings.TrimSpace(network)); addressErr != nil {
				return fmt.Errorf("smtp_in.trusted_networks contains invalid IP address or CIDR %q", network)
			}
		}
	}
	if c.SMTPIn.RequireAuth && !c.SMTPIn.AuthEnabled {
		return errors.New("smtp_in.require_auth requires smtp_in.auth_enabled")
	}
	if (c.SMTPIn.RequireSTARTTLS || c.SMTPIn.AuthEnabled) && !c.Server.SSL.Enabled {
		return errors.New("smtp_in STARTTLS and AUTH require server.ssl.enabled")
	}
	if c.Users.RegistrationMode != "open" && c.Users.RegistrationMode != "private" {
		return errors.New("users.registration.mode must be open or private")
	}
	if c.Users.Registration.InviteExpirationDays < 0 {
		return errors.New("users.registration.invite_expiration_days must not be negative")
	}
	if err := validateUserRoles(c.Users.Roles); err != nil {
		return err
	}
	switch c.Server.Orgs.Creation.Mode {
	case "open", "invite", "admin_only", "disabled":
	default:
		return errors.New("server.orgs.creation.mode must be open, invite, admin_only, or disabled")
	}
	if c.Server.Orgs.Profile.DefaultVisibility != "public" && c.Server.Orgs.Profile.DefaultVisibility != "private" {
		return errors.New("server.orgs.profile.default_visibility must be public or private")
	}
	if c.Server.Orgs.Members.DefaultRole != "member" {
		return errors.New("server.orgs.members.default_role must be member")
	}
	if c.NNTP.MaxConnections < 1 || c.NNTP.MaxConnectionsPerIP < 1 {
		return errors.New("NNTP connection limits must be positive")
	}
	peerMaxAge, err := time.ParseDuration(c.NNTP.PeerMaxAge)
	if err != nil || peerMaxAge <= 0 {
		return errors.New("nntp.peer_max_age must be a positive duration")
	}
	if c.NNTP.PeerArticlesPerMinute < 1 || c.NNTP.PeerBytesPerMinute < 1 {
		return errors.New("NNTP peer article and byte rate limits must be positive")
	}
	safeAdminPath, err := appPaths.SafePath(c.Server.AdminPath)
	if err != nil || safeAdminPath != c.Server.AdminPath || !validAdminPath(safeAdminPath) {
		return errors.New("server.admin_path must be a non-reserved lowercase path segment of 2-32 letters, digits, or hyphens")
	}
	switch c.NNTP.Mode {
	case "reader", "feeder", "both":
	default:
		return errors.New("nntp.mode must be reader, feeder, or both")
	}
	if c.Server.SSL.MinVersion != "" && c.Server.SSL.MinVersion != "TLS1.2" && c.Server.SSL.MinVersion != "TLS1.3" {
		return errors.New("server.ssl.min_version must be TLS1.2 or TLS1.3")
	}
	if (c.Server.SSL.Cert == "") != (c.Server.SSL.Key == "") {
		return errors.New("server.ssl.cert and server.ssl.key must be configured together")
	}
	if c.Database.Driver == "" {
		return errors.New("database.driver is required")
	}
	if err := validateDatabaseMirror(c.Database.Cache); err != nil {
		return err
	}
	return nil
}

func validateDatabaseMirror(value DatabaseMirrorConfig) error {
	if strings.TrimSpace(value.Path) == "" {
		return errors.New("db.cache.path is required")
	}
	for name, raw := range map[string]string{"sync_interval": value.SyncInterval, "max_age": value.MaxAge} {
		if raw == "" {
			return fmt.Errorf("db.cache.%s is required", name)
		}
		duration, err := time.ParseDuration(raw)
		if err != nil || duration <= 0 {
			return fmt.Errorf("db.cache.%s must be a positive duration", name)
		}
	}
	return nil
}

func validateCORS(value string) error {
	if value == "" || value == "*" {
		return nil
	}
	for _, rawOrigin := range strings.Split(value, ",") {
		origin := strings.TrimSpace(rawOrigin)
		parsed, err := url.Parse(origin)
		if err != nil || origin == "" || parsed.Scheme == "" || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return fmt.Errorf("web.cors must be '*', empty, or a comma-separated list of HTTP(S) origins: %q", rawOrigin)
		}
	}
	return nil
}

func validateSessions(value SessionConfig) error {
	if value.Admin.CookieName == value.User.CookieName {
		return errors.New("server.session.admin.cookie_name and server.session.user.cookie_name must differ")
	}
	for name, cookieName := range map[string]string{"admin": value.Admin.CookieName, "user": value.User.CookieName} {
		if cookieName == "" || (&http.Cookie{Name: cookieName, Value: "session"}).Valid() != nil {
			return fmt.Errorf("server.session.%s.cookie_name must be a valid cookie name", name)
		}
	}
	for name, raw := range map[string]string{"admin.max_age": value.Admin.MaxAge, "admin.idle_timeout": value.Admin.IdleTimeout, "user.max_age": value.User.MaxAge, "user.idle_timeout": value.User.IdleTimeout} {
		if raw == "" {
			return fmt.Errorf("server.session.%s is required", name)
		}
		if _, err := parseConfigDuration(raw); err != nil {
			return fmt.Errorf("server.session.%s: %w", name, err)
		}
	}
	if value.Secure != "auto" && value.Secure != "true" && value.Secure != "false" {
		return errors.New("server.session.secure must be auto, true, or false")
	}
	if value.SameSite != "strict" && value.SameSite != "lax" && value.SameSite != "none" {
		return errors.New("server.session.same_site must be strict, lax, or none")
	}
	if value.SameSite == "none" && value.Secure != "true" {
		return errors.New("server.session.same_site none requires server.session.secure true")
	}
	return nil
}

func parseConfigDuration(value string) (time.Duration, error) {
	if strings.HasSuffix(value, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(value, "d"))
		if err != nil || days < 1 || days > 3650 {
			return 0, errors.New("must be a positive duration no greater than 3650 days")
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return 0, errors.New("must be a positive duration")
	}
	return duration, nil
}

func validateAuditLog(cfg AuditLogConfig) error {
	if cfg.Filename == "" || cfg.Filename == "." || cfg.Filename == ".." || filepath.Base(cfg.Filename) != cfg.Filename || strings.ContainsAny(cfg.Filename, `/\\`) {
		return errors.New("server.logs.audit.filename must be a file name inside the log directory")
	}
	if cfg.Format != "json" {
		return errors.New("server.logs.audit.format must be json")
	}
	if !validAuditRotation(cfg.Rotate) {
		return errors.New("server.logs.audit.rotate must be never, daily, weekly, monthly, yearly, NMB, NGB, or a time and size combination")
	}
	if !validAuditRetention(cfg.Keep) {
		return errors.New("server.logs.audit.keep must be none, N, Nd, Nw, Nm, or forever")
	}
	if strings.TrimSpace(cfg.Group) != "" && (len(cfg.Group) > 128 || strings.ContainsAny(cfg.Group, ":/\\\x00\r\n\t ")) {
		return errors.New("server.logs.audit.group must be an existing group name without whitespace or path separators")
	}
	return nil
}

func validAuditRotation(value string) bool {
	for _, component := range strings.Split(strings.ToLower(strings.TrimSpace(value)), ",") {
		component = strings.TrimSpace(component)
		if component == "never" || component == "daily" || component == "weekly" || component == "monthly" || component == "yearly" {
			continue
		}
		if !validSizePolicy(component) {
			return false
		}
	}
	return value != ""
}

func validSizePolicy(value string) bool {
	unit := ""
	if strings.HasSuffix(value, "mb") {
		unit = "mb"
	} else if strings.HasSuffix(value, "gb") {
		unit = "gb"
	} else {
		return false
	}
	n, err := strconv.ParseUint(strings.TrimSuffix(value, unit), 10, 32)
	return err == nil && n > 0
}

func validAuditRetention(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return false
	}
	if value == "none" || value == "forever" {
		return true
	}
	unit := value[len(value)-1:]
	if unit == "d" || unit == "w" || unit == "m" {
		value = value[:len(value)-1]
	}
	n, err := strconv.ParseUint(value, 10, 32)
	return err == nil && n > 0
}

func validateUpdate(update UpdateConfig) error {
	branch, err := normalizeConfiguredUpdateBranch(update.Branch)
	if err != nil {
		return err
	}
	if update.DeferDays < 0 || update.DeferDays > 365 {
		return errors.New("server.update.defer_days must be between 0 and 365")
	}
	update.Branch = branch
	if err := validateUpdateMinimumVersions(update); err != nil {
		return fmt.Errorf("server.%w", err)
	}
	return nil
}

func normalizeConfiguredUpdateBranch(value string) (string, error) {
	branch := strings.ToLower(strings.TrimSpace(value))
	switch branch {
	case "", "stable":
		return "stable", nil
	case "beta":
		return "beta", nil
	case "devel", "daily", "rolling", "dev", "development":
		return "devel", nil
	default:
		return "", errors.New("server.update.branch must be stable, beta, or devel")
	}
}

func validateRateLimit(config RateLimitConfig) error {
	classes := map[string]RateLimitClassConfig{
		"read": config.Read, "write": config.Write, "health": config.Health,
		"strict": config.Strict, "auth_failures": config.AuthFailures,
		"auth.login": config.Auth.Login, "auth.password_reset": config.Auth.PasswordReset,
		"auth.registration": config.Auth.Registration, "auth.file_upload": config.Auth.FileUpload,
	}
	for name, class := range classes {
		if class.Requests < 1 || class.Requests > 1_000_000 {
			return fmt.Errorf("server.rate_limit.%s.requests must be between 1 and 1000000", name)
		}
		if class.Window < 1 || class.Window > 31_536_000 {
			return fmt.Errorf("server.rate_limit.%s.window must be between 1 and 31536000 seconds", name)
		}
	}
	if config.GlobalBurst < 1 || config.GlobalBurst > 1_000_000 {
		return errors.New("server.rate_limit.global_burst must be between 1 and 1000000")
	}
	return nil
}

func validTrustedProxy(value string) bool {
	value = strings.TrimSpace(value)
	if net.ParseIP(strings.Trim(value, "[]")) != nil {
		return true
	}
	if _, _, err := net.ParseCIDR(value); err == nil {
		return true
	}
	return false
}

func DefaultGeoIPConfig() GeoIPConfig {
	return GeoIPConfig{Enabled: true, DenyCountries: []string{}, AllowCountries: []string{}, Presets: map[string][]string{}}
}

func ValidateGeoIPSettings(settings GeoIPConfig) error {
	return validateGeoIP(settings)
}

func validateGeoIP(config GeoIPConfig) error {
	validCode := func(code string) bool {
		return len(code) == 2 && code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z'
	}
	for key, countries := range map[string][]string{"deny_countries": config.DenyCountries, "allow_countries": config.AllowCountries} {
		for _, code := range countries {
			if !validCode(code) {
				return fmt.Errorf("server.geoip.%s must contain uppercase ISO 3166-1 alpha-2 country codes", key)
			}
		}
	}
	for name, countries := range config.Presets {
		if name == "" || len(name) > 64 || !regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`).MatchString(name) {
			return fmt.Errorf("server.geoip.presets contains invalid name %q", name)
		}
		for _, code := range countries {
			if !validCode(code) {
				return fmt.Errorf("server.geoip.presets.%s must contain uppercase ISO 3166-1 alpha-2 country codes", name)
			}
		}
	}
	return nil
}

func validateSecurity(config SecurityConfig, auth ExternalAuthConfig) error {
	if config.IPBlocks.HistoryRetentionDays < 1 || config.IPBlocks.HistoryRetentionDays > 3650 {
		return errors.New("server.security.ip_blocks.history_retention_days must be between 1 and 3650")
	}
	for _, entry := range config.Allowlist {
		if _, err := parseAllowlistPrefix(entry.CIDR); err != nil {
			return fmt.Errorf("server.security.allowlist contains invalid CIDR %q", entry.CIDR)
		}
		if utf8.RuneCountInString(entry.Description) > 200 {
			return errors.New("server.security.allowlist descriptions must be at most 200 characters")
		}
	}
	if err := ValidateIPBlockSettings(config.IPBlock); err != nil {
		return fmt.Errorf("server.security.ip_block: %w", err)
	}
	if err := ValidateExternalAuth(auth, config); err != nil {
		return fmt.Errorf("server authentication settings: %w", err)
	}
	return nil
}

func parseAllowlistPrefix(value string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(strings.TrimSpace(value)); err == nil {
		return prefix.Masked(), nil
	}
	address, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return netip.Prefix{}, err
	}
	address = address.Unmap()
	return netip.PrefixFrom(address, address.BitLen()), nil
}

func EnsureFile(configDir string) (string, error) {
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return "", fmt.Errorf("create config directory: %w", err)
	}
	path := filepath.Join(configDir, "server.yml")
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		contents := "server:\n  address: \"[::]\"\n  port: 80\n  https_port: 443\n  trusted_proxies:\n    additional: []\n    client_ip_header: auto\n  admin_path: administration\n  api_version: v1\n  mode: production\n  features:\n    custom_domains:\n      max_domains_per_user: 5\n      max_domains_per_org: 20\n      require_ssl: true\n      allow_apex: true\n      allow_subdomain: true\n      allow_wildcard: false\n      verification_ttl: 24h\n      ssl_renewal_days: 7\n      reserved: [localhost, \"*.local\", \"*.test\", \"*.example\", \"*.invalid\"]\n      blocked_patterns: [\".*\\\\.(gov|mil|edu)$\"]\n  orgs:\n    enabled: true\n    creation:\n      mode: open\n    profile:\n      default_visibility: public\n    members:\n      default_role: member\n      require_2fa: false\n      allow_invites: true\n  ssl:\n    enabled: false\n    cert: \"\"\n    key: \"\"\n    min_version: TLS1.2\n  branding:\n    content:\n      privacy: \"\"\n      terms: \"\"\nnotify:\n  retention_days: 30\n  email:\n    smtp_host: \"\"\n    smtp_port: 587\n    smtp_username: \"\"\n    smtp_tls: auto\n    from_name: \"\"\n    from_email: \"\"\nscheduler:\n  timezone: America/New_York\n  catch_up_window: 1h\n  custom_domain_verification: {schedule: \"*/15 * * * *\", enabled: true}\n  custom_domain_ssl_renewal: {schedule: \"0 4 * * *\", enabled: true}\n  custom_domain_cleanup: {schedule: \"0 5 * * *\", enabled: true}\n  ssl_renewal: {schedule: \"0 3 * * *\", enabled: true}\n  geoip_update: {schedule: \"0 3 * * 0\", enabled: true}\n  blocklist_update: {schedule: \"0 4 * * *\", enabled: true, retry_on_fail: true, retry_delay: 1h}\n  ip_block_cleanup: {schedule: \"@every 1m\", enabled: true}\n  public_ip_refresh: {schedule: \"@every 12h\", enabled: true}\n  security_cleanup: {schedule: \"30 3 * * *\", enabled: true}\n  keyserver_retry: {schedule: \"@every 15m\", enabled: true}\n  cve_update: {schedule: \"0 5 * * *\", enabled: true, retry_on_fail: true, retry_delay: 5m}\n  update_check: {schedule: \"0 6 * * *\", enabled: true}\n  session_cleanup: {schedule: \"@every 15m\", enabled: true}\n  token_cleanup: {schedule: \"@every 15m\", enabled: true}\n  database_check: {schedule: \"@every 1m\", enabled: true}\n  disk_check: {schedule: \"@every 5m\", enabled: true}\n  article_expiry: {schedule: \"0 1 * * *\", enabled: true}\n  log_rotation: {schedule: \"0 0 * * *\", enabled: true}\n  backup_daily: {schedule: \"0 2 * * *\", enabled: true}\n  backup_hourly: {schedule: \"@hourly\", enabled: false}\n  healthcheck_self: {schedule: \"@every 5m\", enabled: true}\n  tor_health: {schedule: \"@every 10m\", enabled: true}\n  i2p_health: {schedule: \"@every 10m\", enabled: true}\n  cluster_heartbeat: {schedule: \"@every 30s\", enabled: true}\nnntp:\n  address: 0.0.0.0\n  port: 119\n  tls_port: 563\n  mode: both\n  max_connections: 256\n  max_connections_per_ip: 10\n  auth_required_for_post: true\n  auth_required_for_read: false\nsmtp_in:\n  address: 0.0.0.0\n  port: 25\n  require_starttls: false\n  auth_enabled: false\n  require_auth: false\n  max_message_size: 10485760\n  max_recipients: 50\n  max_connections: 256\nuser:\n  enabled: true\n  password_reset_ttl: 1h\n  registration:\n    mode: open\n    email_verify_ttl: 48h\n    require_email_verification: true\n    allowed_domains: []\n    blocked_domains: []\n    invite_expiration_days: 7\n  roles:\n    available: [admin, moderator, user]\n    default: user\n    permissions: {}\nauth:\n  partial_session_ttl: 5m\ndatabase:\n  driver: sqlite\n"
		contents = strings.Replace(contents, "smtp_in:\n  address: 0.0.0.0\n", "smtp_in:\n  enabled: true\n  address: 0.0.0.0\n", 1)
		contents = strings.Replace(contents, "  max_connections: 256\nuser:\n  enabled: true\n", "  max_connections: 256\nsmtp_submission:\n  enabled: true\n  address: 0.0.0.0\n  port: 587\nsmtps:\n  enabled: true\n  address: 0.0.0.0\n  port: 465\nuser:\n  enabled: true\n", 1)
		contents = strings.Replace(contents, "  mode: production\n", "  mode: production\n  update:\n    branch: stable\n    auto_install: false\n    defer_days: 0\n", 1)
		contents = strings.Replace(contents, "  mode: production\n", "  mode: production\n  i18n:\n    default_language: en\n    available_languages: [en, es, fr, ar, de, it, zh, ja]\n", 1)
		contents = strings.Replace(contents, "  features:\n", "  geoip:\n    enabled: true\n    deny_countries: []\n    allow_countries: []\n    presets: {}\n  features:\n", 1)
		contents = strings.Replace(contents, "  geoip:\n", "  security:\n    allowlist: []\n    password: {min_length: 8, require_uppercase: false, require_lowercase: false, require_number: false, require_special: false, max_age_days: 0, history_count: 0}\n    mfa: {enabled: false, methods: [totp]}\n    ip_block:\n      enabled: true\n      escalation: true\n      first_duration: 1h\n      max_duration: 168h\n    ip_blocks:\n      history_retention_days: 90\n  geoip:\n", 1)
		contents = strings.Replace(contents, "  geoip:\n", "  healthz:\n    root:\n      enabled: false\n  geoip:\n", 1)
		contents = strings.Replace(contents, "  mode: production\n", "  mode: production\n  logs:\n    defaults:\n      custom: \"\"\n      rotate: weekly,50MB\n      keep: none\n    access: {format: apache, rotate: monthly}\n    server: {format: text}\n    error: {format: text}\n    audit:\n      enabled: true\n      filename: audit.log\n      format: json\n      rotate: daily\n      keep: none\n      compress: false\n      events:\n        authentication: true\n        configuration: true\n        security: true\n        tokens: true\n        users: true\n        backup: true\n        server: true\n        cluster: true\n        token_usage: false\n      mask_usernames: false\n      include_user_agent: true\n    security: {format: fail2ban}\n    debug: {enabled: false, format: text}\n    remote:\n      loki:\n        enabled: false\n        push_url: \"\"\n        tenant_id: \"\"\n        auth: {type: none, bearer_token: \"\", username: \"\", password: \"\"}\n        labels: {service: usenexus, environment: \"\"}\n        batch_size: 1000\n        flush_interval: 1s\n        queue_capacity: 10000\n      syslog:\n        enabled: false\n        address: \"\"\n        transport: udp\n        app_name: usenexus\n        facility: user\n        tls: {verify_peer: true, ca_file: \"\", client_cert_file: \"\", client_key_file: \"\"}\n", 1)
		contents = strings.Replace(contents, "  ssl:\n", "  cache:\n    type: memory\n    url: \"\"\n    host: localhost\n    port: 6379\n    username: \"\"\n    password: \"\"\n    db: 0\n    tls_ca: \"\"\n    tls_cert: \"\"\n    tls_key: \"\"\n    pool_size: 10\n    min_idle: 2\n    timeout: 5s\n    prefix: \"usenexus:\"\n    ttl: 1h\n    cluster: false\n    cluster_nodes: []\n  ssl:\n", 1)
		contents = strings.Replace(contents, "  admin_path: administration\n", "  admin_path: administration\n  session:\n    admin:\n      cookie_name: admin_session\n      max_age: 30d\n      idle_timeout: 24h\n    user:\n      cookie_name: user_session\n      max_age: 7d\n      idle_timeout: 24h\n    extend_on_activity: true\n    secure: auto\n    http_only: true\n    same_site: strict\n", 1)
		var document yaml.Node
		if err := yaml.Unmarshal([]byte(contents), &document); err != nil {
			return "", fmt.Errorf("parse default configuration: %w", err)
		}
		root := document.Content[0]
		server := yamlMapNode(root, "server")
		if server == nil {
			return "", errors.New("default configuration is missing server settings")
		}
		for _, key := range []string{"database"} {
			value := yamlMapNode(root, key)
			if value == nil {
				return "", fmt.Errorf("default configuration is missing %s settings", key)
			}
			removeYAMLMapValue(root, key)
			server.Content = append(server.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
		}
		database := yamlMapNode(server, "database")
		mirror := yamlMapNode(database, "cache")
		if mirror == nil {
			mirror = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			database.Content = append(database.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "cache"}, mirror)
		}
		setYAMLScalar(mirror, "path", "{data_dir}/db/cache.db", "!!str")
		setYAMLScalar(mirror, "sync_interval", "30s", "!!str")
		setYAMLScalar(mirror, "max_age", "1h", "!!str")
		setYAMLScalar(database, "ssl_ca", "", "!!str")
		setYAMLScalar(database, "ssl_cert", "", "!!str")
		setYAMLScalar(database, "ssl_key", "", "!!str")
		if err := seedFirstRunEnvironment(configDir, &document); err != nil {
			return "", fmt.Errorf("seed first-run environment: %w", err)
		}
		promoteCanonicalSMTP(&document)
		promoteCanonicalServerSections(&document)
		promoteCanonicalServerAuth(&document)
		promoteServerCSRF(&document)
		promoteDatabaseSettings(&document)
		var encoded strings.Builder
		encoder := yaml.NewEncoder(&encoded)
		encoder.SetIndent(2)
		if err := encoder.Encode(&document); err != nil {
			return "", fmt.Errorf("encode default configuration: %w", err)
		}
		if err := encoder.Close(); err != nil {
			return "", fmt.Errorf("finish default configuration: %w", err)
		}
		contents = encoded.String()
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			return "", fmt.Errorf("write default configuration: %w", err)
		}
	} else if err != nil {
		return "", fmt.Errorf("inspect configuration: %w", err)
	}
	return path, nil
}

func EnsureSetupToken(configDir string) (string, string, string, error) {
	if hash, path, _, err := ReadSetupToken(configDir); err != nil {
		return "", "", "", err
	} else if path != "" {
		return hash, path, "", nil
	}
	path := filepath.Join(configDir, "setup_token.txt")
	_, err := os.Lstat(path)
	if err == nil {
		return "", "", "", errors.New("setup token changed while initializing")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", "", "", fmt.Errorf("inspect setup token: %w", err)
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", "", "", fmt.Errorf("generate setup token: %w", err)
	}
	value := hex.EncodeToString(random)
	digest := sha256.Sum256([]byte(value))
	hash := hex.EncodeToString(digest[:])
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", "", "", fmt.Errorf("create setup token: %w", err)
	}
	if _, err := file.WriteString(hash + "\n"); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", "", "", fmt.Errorf("write setup token: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", "", "", fmt.Errorf("sync setup token: %w", err)
	}
	if err := file.Close(); err != nil {
		return "", "", "", fmt.Errorf("close setup token: %w", err)
	}
	return hash, path, value, nil
}

// ReadSetupToken reads an existing setup-token digest without creating one.
func ReadSetupToken(configDir string) (string, string, string, error) {
	path := filepath.Join(configDir, "setup_token.txt")
	hash, scope, err := ReadSetupTokenFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", "", "", nil
	}
	if err != nil {
		return "", "", "", err
	}
	return hash, path, scope, nil
}

// ReadSetupTokenFile reads a setup-token digest from an exact file path.
func ReadSetupTokenFile(path string) (string, string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", "", fmt.Errorf("inspect setup token: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", "", errors.New("setup token path is not a regular file")
	}
	if err := os.Chmod(path, 0600); err != nil {
		return "", "", fmt.Errorf("secure setup token: %w", err)
	}
	value, err := os.ReadFile(path)
	if err != nil {
		return "", "", fmt.Errorf("read setup token: %w", err)
	}
	scope, hash, err := parseSetupTokenValue(string(value))
	if err != nil {
		return "", "", err
	}
	return hash, scope, nil
}

// RemoveSetupToken removes a regular setup-token file and syncs its directory.
func RemoveSetupToken(configDir string) error {
	return RemoveSetupTokenFile(filepath.Join(configDir, "setup_token.txt"))
}

// RemoveSetupTokenFile removes an exact setup-token file and syncs its directory.
func RemoveSetupTokenFile(path string) error {
	configDir := filepath.Dir(path)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect setup token: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("setup token path is not a regular file")
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove setup token: %w", err)
	}
	directory, err := os.Open(configDir)
	if err != nil {
		return fmt.Errorf("open configuration directory: %w", err)
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		return fmt.Errorf("sync configuration directory: %w", err)
	}
	if err := directory.Close(); err != nil {
		return fmt.Errorf("close configuration directory: %w", err)
	}
	return nil
}

func parseSetupTokenValue(value string) (string, string, error) {
	value = strings.TrimSpace(value)
	scope := ""
	if strings.HasPrefix(value, "recovery:") {
		parts := strings.Split(value, ":")
		switch {
		case len(parts) == 2:
			scope, value = "restore", parts[1]
		case len(parts) == 3 && (parts[1] == "restore" || parts[1] == "credentials"):
			scope, value = parts[1], parts[2]
		default:
			return "", "", errors.New("setup token recovery marker is invalid")
		}
	}
	if len(value) != sha256.Size*2 {
		return "", "", errors.New("setup token hash file is invalid")
	}
	if _, err := hex.DecodeString(value); err != nil {
		return "", "", errors.New("setup token hash file is invalid")
	}
	return scope, strings.ToLower(value), nil
}

func RotateSetupToken(configDir string) (string, error) {
	return rotateSetupToken(configDir, "")
}

// RotateSetupTokenScope rotates the pending setup token and records its recovery scope.
func RotateSetupTokenScope(configDir, scope string) (string, error) {
	if scope != "restore" && scope != "credentials" {
		return "", errors.New("setup recovery scope is invalid")
	}
	return rotateSetupToken(configDir, scope)
}

func rotateSetupToken(configDir, requestedScope string) (string, error) {
	path := filepath.Join(configDir, "setup_token.txt")
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("inspect pending setup token: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("pending setup token is not a regular file")
	}
	current, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read pending setup token: %w", err)
	}
	scope, _, err := parseSetupTokenValue(string(current))
	if err != nil {
		return "", fmt.Errorf("pending %w", err)
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("generate replacement setup token: %w", err)
	}
	token := hex.EncodeToString(random)
	digest := sha256.Sum256([]byte(token))
	temporary, err := os.CreateTemp(configDir, ".setup-token-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create replacement setup token file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return "", fmt.Errorf("secure replacement setup token file: %w", err)
	}
	marker := ""
	if requestedScope != "" {
		scope = requestedScope
	}
	if scope != "" {
		marker = "recovery:" + scope + ":"
	}
	if _, err := fmt.Fprintf(temporary, "%s%x\n", marker, digest); err != nil {
		_ = temporary.Close()
		return "", fmt.Errorf("write replacement setup token hash: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return "", fmt.Errorf("sync replacement setup token hash: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return "", fmt.Errorf("close replacement setup token hash: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return "", fmt.Errorf("replace pending setup token hash: %w", err)
	}
	directory, err := os.Open(configDir)
	if err != nil {
		return "", fmt.Errorf("open configuration directory: %w", err)
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		return "", fmt.Errorf("sync configuration directory: %w", err)
	}
	if err := directory.Close(); err != nil {
		return "", fmt.Errorf("close configuration directory: %w", err)
	}
	return token, nil
}
