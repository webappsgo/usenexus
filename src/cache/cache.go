package cache

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	redis "github.com/redis/go-redis/v9"
	"github.com/webappsgo/usenexus/src/config"
)

var (
	ErrMiss        = errors.New("cache key not found")
	ErrNotExternal = errors.New("external cache is not configured")
)

type RateLimiter interface {
	AllowRateLimit(context.Context, string, int, time.Duration, time.Time) (bool, time.Duration, error)
	CheckRateLimit(context.Context, string, int, time.Duration, time.Time) (bool, time.Duration, error)
}

type Cache struct {
	client     redis.UniversalClient
	kind       string
	prefix     string
	defaultTTL time.Duration
	logger     *slog.Logger
	debugLogs  bool
	hits       atomic.Int64
	misses     atomic.Int64
	sets       atomic.Int64
	deletes    atomic.Int64
	evictions  atomic.Int64
	memory     map[string]memoryEntry
	mu         sync.Mutex
}

type memoryEntry struct {
	value     []byte
	expiresAt time.Time
}

type connectionConfig struct {
	kind         string
	url          string
	addr         string
	username     string
	password     string
	database     int
	cluster      bool
	clusterAddrs []string
	poolSize     int
	minIdle      int
	timeout      time.Duration
	tlsConfig    *tls.Config
}

func New(ctx context.Context, settings config.CacheConfig, configDir string, logger *slog.Logger) (*Cache, error) {
	if logger == nil {
		logger = slog.Default()
	}
	kind := strings.ToLower(strings.TrimSpace(settings.Type))
	if kind == "" {
		kind = "memory"
	}
	if kind != "memory" && kind != "none" && kind != "redis" && kind != "valkey" {
		return nil, fmt.Errorf("server.cache.type must be memory, none, redis, or valkey")
	}
	ttl, err := parseDurationDefault(settings.TTL, time.Hour, "server.cache.ttl")
	if err != nil {
		return nil, err
	}
	if ttl <= 0 {
		return nil, errors.New("server.cache.ttl must be positive")
	}
	prefix := settings.Prefix
	if prefix == "" {
		prefix = "usenexus:"
	}
	c := &Cache{kind: kind, prefix: prefix, defaultTTL: ttl, logger: logger}
	if kind == "memory" || kind == "none" {
		c.memory = make(map[string]memoryEntry)
		return c, nil
	}
	resolved, err := resolveConnection(kind, settings, configDir)
	if err != nil {
		return nil, err
	}
	if resolved.url != "" {
		ignored := ignoredURLSettings(settings)
		if len(ignored) > 0 {
			logger.Warn("server.cache.url overrides separate connection settings", "keys", strings.Join(ignored, ","))
		}
	}
	if resolved.cluster {
		options, err := clusterOptions(resolved)
		if err != nil {
			return nil, err
		}
		c.client = redis.NewClusterClient(options)
	} else {
		options, err := standaloneOptions(resolved)
		if err != nil {
			return nil, err
		}
		c.client = redis.NewClient(options)
	}
	if err := ctx.Err(); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func (c *Cache) Kind() string {
	if c == nil {
		return "none"
	}
	return c.kind
}

func (c *Cache) SetDebugLogging(enabled bool) {
	if c != nil {
		c.debugLogs = enabled
	}
}

func (c *Cache) Stats() map[string]any {
	if c == nil {
		return map[string]any{"available": false}
	}
	entries := -1
	if c.memory != nil {
		c.mu.Lock()
		entries = len(c.memory)
		c.mu.Unlock()
	}
	return map[string]any{
		"available": true, "backend": c.kind, "entries": entries,
		"hits": c.hits.Load(), "misses": c.misses.Load(), "sets": c.sets.Load(),
		"deletes": c.deletes.Load(), "evictions": c.evictions.Load(),
	}
}

func (c *Cache) logOperation(operation, key string, hit bool, started time.Time) {
	if c == nil || !c.debugLogs || c.logger == nil {
		return
	}
	digest := sha256.Sum256([]byte(key))
	c.logger.Debug("cache", "operation", operation, "key_hash", hex.EncodeToString(digest[:8]), "hit", hit, "duration_us", time.Since(started).Microseconds())
}

func (c *Cache) IsExternal() bool {
	return c != nil && c.client != nil
}

func (c *Cache) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if c == nil || key == "" {
		return errors.New("cache key is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	started := time.Now()
	key = c.key(key)
	if c.client != nil {
		if ttl <= 0 {
			ttl = c.defaultTTL
		}
		err := c.client.Set(ctx, key, value, ttl).Err()
		if err == nil {
			c.sets.Add(1)
		}
		c.logOperation("set", key, err == nil, started)
		return err
	}
	if c.kind == "none" {
		c.logOperation("set", key, true, started)
		return nil
	}
	if ttl <= 0 {
		ttl = c.defaultTTL
	}
	expiresAt := time.Now().Add(ttl)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.removeExpired(time.Now())
	c.memory[key] = memoryEntry{value: append([]byte(nil), value...), expiresAt: expiresAt}
	c.sets.Add(1)
	c.logOperation("set", key, true, started)
	return nil
}

func (c *Cache) Get(ctx context.Context, key string) ([]byte, error) {
	if c == nil || key == "" {
		return nil, errors.New("cache key is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	started := time.Now()
	key = c.key(key)
	if c.client != nil {
		value, err := c.client.Get(ctx, key).Bytes()
		if errors.Is(err, redis.Nil) {
			c.misses.Add(1)
			c.logOperation("get", key, false, started)
			return nil, ErrMiss
		}
		c.logOperation("get", key, err == nil, started)
		if err == nil {
			c.hits.Add(1)
		} else if err != nil {
			c.misses.Add(1)
		}
		return value, err
	}
	if c.kind == "none" {
		c.misses.Add(1)
		c.logOperation("get", key, false, started)
		return nil, ErrMiss
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.memory[key]
	if !ok {
		c.misses.Add(1)
		c.logOperation("get", key, false, started)
		return nil, ErrMiss
	}
	if !entry.expiresAt.After(time.Now()) {
		delete(c.memory, key)
		c.evictions.Add(1)
		c.misses.Add(1)
		c.logOperation("evict", key, false, started)
		c.logOperation("get", key, false, started)
		return nil, ErrMiss
	}
	c.logOperation("get", key, true, started)
	c.hits.Add(1)
	return append([]byte(nil), entry.value...), nil
}

func (c *Cache) Delete(ctx context.Context, key string) error {
	if c == nil || key == "" {
		return errors.New("cache key is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	started := time.Now()
	key = c.key(key)
	if c.client != nil {
		err := c.client.Del(ctx, key).Err()
		if err == nil {
			c.deletes.Add(1)
		}
		c.logOperation("delete", key, err == nil, started)
		return err
	}
	c.mu.Lock()
	delete(c.memory, key)
	c.deletes.Add(1)
	c.mu.Unlock()
	c.logOperation("delete", key, true, started)
	return nil
}

func (c *Cache) Probe(ctx context.Context) error {
	if c == nil {
		return errors.New("cache is not configured")
	}
	if c.kind == "none" {
		return nil
	}
	probeID := strconv.FormatInt(time.Now().UnixNano(), 10)
	key := "healthz:probe:" + probeID
	value := []byte(probeID)
	if err := c.Set(ctx, key, value, time.Second); err != nil {
		return err
	}
	actual, err := c.Get(ctx, key)
	deleteErr := c.Delete(ctx, key)
	if err != nil {
		return err
	}
	if string(actual) != string(value) {
		return errors.New("cache probe returned a different value")
	}
	return deleteErr
}

func (c *Cache) AllowRateLimit(ctx context.Context, key string, limit int, window time.Duration, now time.Time) (bool, time.Duration, error) {
	if c == nil || c.client == nil {
		return false, 0, ErrNotExternal
	}
	return c.evalRateLimit(ctx, key, limit, window, now, true)
}

func (c *Cache) CheckRateLimit(ctx context.Context, key string, limit int, window time.Duration, now time.Time) (bool, time.Duration, error) {
	if c == nil || c.client == nil {
		return false, 0, ErrNotExternal
	}
	return c.evalRateLimit(ctx, key, limit, window, now, false)
}

func (c *Cache) Close() error {
	if c == nil || c.client == nil {
		return nil
	}
	return c.client.Close()
}

func (c *Cache) key(key string) string {
	return c.prefix + key
}

func (c *Cache) removeExpired(now time.Time) {
	for key, entry := range c.memory {
		if !entry.expiresAt.After(now) {
			delete(c.memory, key)
			c.evictions.Add(1)
			c.logOperation("evict", key, false, time.Now())
		}
	}
}

func (c *Cache) evalRateLimit(ctx context.Context, key string, limit int, window time.Duration, now time.Time, increment bool) (bool, time.Duration, error) {
	if key == "" || limit < 1 || window < time.Second {
		return false, 0, errors.New("invalid rate limit request")
	}
	seconds := int64(window / time.Second)
	ttl := time.Duration(seconds*2) * time.Second
	if ttl < time.Hour {
		ttl = time.Hour
	}
	incrementValue := 0
	if increment {
		incrementValue = 1
	}
	result, err := rateLimitScript.Run(ctx, c.client, []string{c.key("rate_limit:" + key)}, incrementValue, now.Unix(), seconds, limit, int64(ttl/time.Second)).Slice()
	if err != nil {
		return false, 0, err
	}
	if len(result) != 2 {
		return false, 0, errors.New("cache rate limit returned an invalid result")
	}
	allowed, ok := result[0].(int64)
	if !ok {
		return false, 0, errors.New("cache rate limit returned an invalid decision")
	}
	retrySeconds, ok := result[1].(int64)
	if !ok {
		return false, 0, errors.New("cache rate limit returned an invalid retry interval")
	}
	if retrySeconds < 0 {
		retrySeconds = 0
	}
	return allowed == 1, time.Duration(retrySeconds) * time.Second, nil
}

var rateLimitScript = redis.NewScript(`
local key = KEYS[1]
local increment = ARGV[1] == '1'
local stamp = tonumber(ARGV[2])
local seconds = tonumber(ARGV[3])
local limit = tonumber(ARGV[4])
local ttl = tonumber(ARGV[5])
local values = redis.call('HMGET', key, 'count', 'prev_count', 'window_start')
local count = tonumber(values[1])
local previous = tonumber(values[2])
local start = tonumber(values[3])
if not count then
  if not increment then return {1, 0} end
  count = 1
  previous = 0
  start = stamp
elseif stamp >= start + seconds then
  local steps = math.floor((stamp - start) / seconds)
  if increment then
    if steps == 1 then previous = count else previous = 0 end
    start = start + steps * seconds
    count = 1
  elseif steps > 1 then
    return {1, 0}
  else
    previous = count
    count = 0
    start = start + steps * seconds
  end
elseif increment then
  count = count + 1
end
if increment then
  redis.call('HSET', key, 'count', count, 'prev_count', previous, 'window_start', start)
  redis.call('EXPIRE', key, ttl)
end
local elapsed = stamp - start
if elapsed < 0 then elapsed = 0 end
if elapsed > seconds then elapsed = seconds end
local weighted = previous * (1 - elapsed / seconds) + count
local permitted
if increment then permitted = weighted <= limit else permitted = weighted < limit end
if permitted then return {1, 0} end
local retry = seconds - elapsed
if retry < 1 then retry = 1 end
return {0, retry}
`)

func resolveConnection(kind string, settings config.CacheConfig, configDir string) (connectionConfig, error) {
	resolved := connectionConfig{
		kind: kind, username: settings.Username, password: settings.Password, database: settings.DB,
		cluster: settings.Cluster, clusterAddrs: append([]string(nil), settings.ClusterNodes...),
		poolSize: settings.PoolSize, minIdle: settings.MinIdle,
	}
	if resolved.poolSize == 0 {
		resolved.poolSize = 10
	}
	if resolved.poolSize < 0 {
		return connectionConfig{}, errors.New("server.cache.pool_size must be positive")
	}
	if resolved.minIdle == 0 {
		resolved.minIdle = 2
	}
	if resolved.minIdle < 0 || resolved.minIdle > resolved.poolSize {
		return connectionConfig{}, errors.New("server.cache.min_idle must be between 0 and pool_size")
	}
	timeout, err := parseDurationDefault(settings.Timeout, 5*time.Second, "server.cache.timeout")
	if err != nil {
		return connectionConfig{}, err
	}
	resolved.timeout = timeout
	if resolved.timeout <= 0 {
		return connectionConfig{}, errors.New("server.cache.timeout must be positive")
	}
	urlText := strings.TrimSpace(settings.URL)
	if urlText != "" {
		parsed, err := parseCacheURL(urlText)
		if err != nil {
			return connectionConfig{}, err
		}
		resolved.url = parsed.String()
		resolved.addr = parsed.Host
		resolved.database = 0
		if parsed.User != nil {
			resolved.username = parsed.User.Username()
			resolved.password, _ = parsed.User.Password()
		}
		if database := strings.TrimPrefix(parsed.Path, "/"); database != "" {
			resolved.database, err = strconv.Atoi(database)
			if err != nil || resolved.database < 0 {
				return connectionConfig{}, errors.New("server.cache.url contains an invalid database index")
			}
		}
	} else if len(resolved.clusterAddrs) == 0 || !resolved.cluster {
		port := settings.Port
		if port == 0 {
			port = 6379
		}
		if port < 1 || port > 65535 {
			return connectionConfig{}, errors.New("server.cache.port must be between 1 and 65535")
		}
		host := strings.TrimSpace(settings.Host)
		if host == "" {
			host = "localhost"
		}
		resolved.addr = net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
	}
	if resolved.database < 0 {
		return connectionConfig{}, errors.New("server.cache.db cannot be negative")
	}
	if resolved.cluster && resolved.url == "" && len(resolved.clusterAddrs) == 0 {
		return connectionConfig{}, errors.New("server.cache.cluster_nodes must contain at least one address when cluster is enabled")
	}
	if resolved.cluster {
		for _, address := range resolved.clusterAddrs {
			if _, _, err := net.SplitHostPort(address); err != nil {
				return connectionConfig{}, errors.New("server.cache.cluster_nodes contains an invalid host:port address")
			}
		}
	}
	tlsOn := false
	if settings.TLS != nil {
		tlsOn = *settings.TLS
	}
	if resolved.url != "" {
		parsed, _ := url.Parse(resolved.url)
		tlsOn = tlsOn || parsed.Scheme == "rediss"
	}
	if settings.TLSCA != "" || settings.TLSCert != "" || settings.TLSKey != "" {
		tlsOn = true
	}
	if settings.TLSCA != "" {
		if settings.TLS != nil && !*settings.TLS {
			return connectionConfig{}, errors.New("server.cache.tls cannot be false when server.cache.tls_ca is configured")
		}
	}
	if tlsOn {
		tlsConfig, err := cacheTLSConfig(settings, configDir)
		if err != nil {
			return connectionConfig{}, err
		}
		resolved.tlsConfig = tlsConfig
	}
	return resolved, nil
}

func parseCacheURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" {
		return nil, errors.New("server.cache.url must be a valid redis or valkey URL")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "redis", "rediss":
		parsed.Scheme = strings.ToLower(parsed.Scheme)
	case "valkey":
		parsed.Scheme = "redis"
	case "valkeys":
		parsed.Scheme = "rediss"
	default:
		return nil, errors.New("server.cache.url must use redis, rediss, valkey, or valkeys")
	}
	if parsed.Fragment != "" {
		return nil, errors.New("server.cache.url cannot contain a fragment")
	}
	return parsed, nil
}

func ignoredURLSettings(settings config.CacheConfig) []string {
	ignored := make([]string, 0, 5)
	if strings.TrimSpace(settings.Host) != "" {
		ignored = append(ignored, "server.cache.host")
	}
	if settings.Port != 0 && settings.Port != 6379 {
		ignored = append(ignored, "server.cache.port")
	}
	if settings.Username != "" {
		ignored = append(ignored, "server.cache.username")
	}
	if settings.Password != "" {
		ignored = append(ignored, "server.cache.password")
	}
	if settings.DB != 0 {
		ignored = append(ignored, "server.cache.db")
	}
	return ignored
}

func standaloneOptions(resolved connectionConfig) (*redis.Options, error) {
	var options *redis.Options
	var err error
	if resolved.url != "" {
		options, err = redis.ParseURL(resolved.url)
		if err != nil {
			return nil, errors.New("server.cache.url contains invalid connection options")
		}
	} else {
		options = &redis.Options{Addr: resolved.addr, Username: resolved.username, Password: resolved.password, DB: resolved.database}
	}
	applyPoolOptions(options, resolved)
	if resolved.tlsConfig != nil {
		options.TLSConfig = resolved.tlsConfig
	}
	return options, nil
}

func clusterOptions(resolved connectionConfig) (*redis.ClusterOptions, error) {
	var options *redis.ClusterOptions
	var err error
	if resolved.url != "" {
		options, err = redis.ParseClusterURL(resolved.url)
		if err != nil {
			return nil, errors.New("server.cache.url contains invalid cluster connection options")
		}
		if len(resolved.clusterAddrs) > 0 {
			options.Addrs = append([]string(nil), resolved.clusterAddrs...)
		}
	} else {
		options = &redis.ClusterOptions{Addrs: append([]string(nil), resolved.clusterAddrs...), Username: resolved.username, Password: resolved.password}
	}
	options.PoolSize = resolved.poolSize
	options.MinIdleConns = resolved.minIdle
	options.DialTimeout = resolved.timeout
	options.ReadTimeout = resolved.timeout
	options.WriteTimeout = resolved.timeout
	if resolved.tlsConfig != nil {
		options.TLSConfig = resolved.tlsConfig
	}
	return options, nil
}

func applyPoolOptions(options *redis.Options, resolved connectionConfig) {
	options.PoolSize = resolved.poolSize
	options.MinIdleConns = resolved.minIdle
	options.DialTimeout = resolved.timeout
	options.ReadTimeout = resolved.timeout
	options.WriteTimeout = resolved.timeout
}

func cacheTLSConfig(settings config.CacheConfig, configDir string) (*tls.Config, error) {
	if (settings.TLSCert == "") != (settings.TLSKey == "") {
		return nil, errors.New("server.cache.tls_cert and server.cache.tls_key must be configured together")
	}
	caPath, err := resolveTLSFile(configDir, settings.TLSCA, "server.cache.tls_ca", false)
	if err != nil {
		return nil, err
	}
	certPath, err := resolveTLSFile(configDir, settings.TLSCert, "server.cache.tls_cert", false)
	if err != nil {
		return nil, err
	}
	keyPath, err := resolveTLSFile(configDir, settings.TLSKey, "server.cache.tls_key", true)
	if err != nil {
		return nil, err
	}
	skipVerify := true
	if settings.TLSSkipVerify != nil {
		skipVerify = *settings.TLSSkipVerify
	} else if caPath != "" {
		skipVerify = false
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: skipVerify}
	if caPath != "" {
		certificate, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read server.cache.tls_ca: %w", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(certificate) {
			return nil, errors.New("server.cache.tls_ca contains no valid PEM certificates")
		}
		config.RootCAs = roots
	}
	if certPath != "" {
		certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, errors.New("server.cache.tls_cert and server.cache.tls_key are invalid")
		}
		config.Certificates = []tls.Certificate{certificate}
	}
	return config, nil
}

func resolveTLSFile(configDir, name, setting string, privateKey bool) (string, error) {
	if name == "" {
		return "", nil
	}
	if configDir == "" || !filepath.IsLocal(name) || filepath.Clean(name) != name || name == "." {
		return "", fmt.Errorf("%s must name a file inside config_dir/ssl", setting)
	}
	sslDir := filepath.Join(configDir, "ssl")
	root, err := filepath.EvalSymlinks(sslDir)
	if err != nil {
		return "", fmt.Errorf("resolve %s directory: %w", setting, err)
	}
	path := filepath.Join(sslDir, name)
	realPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve %s file: %w", setting, err)
	}
	relative, err := filepath.Rel(root, realPath)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%s resolves outside config_dir/ssl", setting)
	}
	info, err := os.Stat(realPath)
	if err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s must resolve to a regular file", setting)
	}
	if privateKey && runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return "", errors.New("server.cache.tls_key must not be accessible to group or other users")
	}
	return realPath, nil
}

func parseDurationDefault(value string, fallback time.Duration, setting string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s must be a valid duration", setting)
	}
	return duration, nil
}
