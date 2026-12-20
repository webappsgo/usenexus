package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ValidateCacheSettings validates the cache fields exposed by server configuration.
func ValidateCacheSettings(settings CacheConfig) error {
	kind := strings.ToLower(strings.TrimSpace(settings.Type))
	if kind == "" {
		kind = "memory"
	}
	if kind != "none" && kind != "memory" && kind != "redis" && kind != "valkey" {
		return errors.New("server.cache.type must be none, memory, redis, or valkey")
	}
	poolSize := settings.PoolSize
	if poolSize == 0 {
		poolSize = 10
	}
	if poolSize < 0 {
		return errors.New("server.cache.pool_size must be positive")
	}
	minIdle := settings.MinIdle
	if minIdle == 0 {
		minIdle = 2
	}
	if minIdle < 0 || minIdle > poolSize {
		return errors.New("server.cache.min_idle must be between 0 and pool_size")
	}
	timeout := strings.TrimSpace(settings.Timeout)
	if timeout != "" {
		value, err := time.ParseDuration(timeout)
		if err != nil || value <= 0 {
			return errors.New("server.cache.timeout must be a positive duration")
		}
	}
	ttl := strings.TrimSpace(settings.TTL)
	if ttl != "" {
		value, err := time.ParseDuration(ttl)
		if err != nil || value <= 0 {
			return errors.New("server.cache.ttl must be a positive duration")
		}
	}
	if (settings.TLSCert == "") != (settings.TLSKey == "") {
		return errors.New("server.cache.tls_cert and server.cache.tls_key must be configured together")
	}
	if settings.TLSCA != "" && settings.TLS != nil && !*settings.TLS {
		return errors.New("server.cache.tls cannot be false when server.cache.tls_ca is configured")
	}
	if kind == "memory" || kind == "none" {
		return nil
	}
	urlText := strings.TrimSpace(settings.URL)
	if urlText != "" {
		parsed, err := url.Parse(urlText)
		if err != nil || parsed.Host == "" || parsed.Fragment != "" {
			return errors.New("server.cache.url must be a valid redis or valkey URL")
		}
		switch strings.ToLower(parsed.Scheme) {
		case "redis", "rediss", "valkey", "valkeys":
		default:
			return errors.New("server.cache.url must use redis, rediss, valkey, or valkeys")
		}
		if database := strings.TrimPrefix(parsed.Path, "/"); database != "" {
			if strings.Contains(database, "/") {
				return errors.New("server.cache.url contains an invalid database index")
			}
			index, err := strconv.Atoi(database)
			if err != nil || index < 0 {
				return errors.New("server.cache.url contains an invalid database index")
			}
		}
	} else {
		port := settings.Port
		if port == 0 {
			port = 6379
		}
		if port < 1 || port > 65535 {
			return errors.New("server.cache.port must be between 1 and 65535")
		}
	}
	if settings.DB < 0 {
		return errors.New("server.cache.db cannot be negative")
	}
	if settings.Cluster {
		if kind != "redis" && kind != "valkey" {
			return errors.New("server.cache.cluster requires redis or valkey")
		}
		if urlText == "" && len(settings.ClusterNodes) == 0 {
			return errors.New("server.cache.cluster_nodes must contain at least one address when cluster is enabled")
		}
		for _, address := range settings.ClusterNodes {
			host, portText, err := net.SplitHostPort(strings.TrimSpace(address))
			port, portErr := strconv.Atoi(portText)
			if err != nil || host == "" || portErr != nil || port < 1 || port > 65535 {
				return errors.New("server.cache.cluster_nodes contains an invalid host:port address")
			}
		}
	}
	return nil
}

// SaveCacheSettings saves nonsecret cache values and keeps empty credential fields unchanged.
func SaveCacheSettings(configPath string, settings CacheConfig) error {
	return SaveCacheSettingsWithCredentialPolicy(configPath, settings, false, false)
}

// SaveCacheSettingsWithCredentialPolicy saves settings and credential changes as one recoverable operation.
func SaveCacheSettingsWithCredentialPolicy(configPath string, settings CacheConfig, clearURL, clearPassword bool) error {
	if clearURL && settings.URL != "" {
		return errors.New("cache URL cannot be replaced and cleared in the same update")
	}
	if clearPassword && settings.Password != "" {
		return errors.New("cache password cannot be replaced and cleared in the same update")
	}
	snapshots, err := snapshotCacheSettingsFiles(configPath)
	if err != nil {
		return err
	}
	if err := saveCacheSettings(configPath, settings, clearURL, clearPassword); err != nil {
		if restoreErr := restoreCacheSettingsFiles(snapshots); restoreErr != nil {
			return errors.Join(err, fmt.Errorf("restore prior cache settings: %w", restoreErr))
		}
		return err
	}
	return nil
}

func saveCacheSettings(configPath string, settings CacheConfig, clearURL, clearPassword bool) error {
	if strings.TrimSpace(configPath) == "" {
		return errors.New("server configuration path is required")
	}
	current, err := Load(configPath)
	if err != nil {
		return fmt.Errorf("load current cache settings: %w", err)
	}
	EncryptionKeyMu.Lock()
	defer EncryptionKeyMu.Unlock()
	if settings.URL == "" && !clearURL {
		settings.URL = current.Server.Cache.URL
	}
	if settings.Password == "" && !clearPassword {
		settings.Password = current.Server.Cache.Password
	}
	if err := ValidateCacheSettings(settings); err != nil {
		return err
	}

	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(secretPath); err != nil {
		return err
	}
	secretData, err := readCacheSecretDocument(secretPath)
	if err != nil {
		return err
	}
	secretRoot := secretData.Content[0]
	secretCache := ensureYAMLMapValue(ensureYAMLMapValue(secretRoot, "server"), "cache")
	removeURL := clearURL && settings.URL == ""
	removePassword := clearPassword && settings.Password == ""
	if removeURL || settings.URL == "" || !connectionStringHasCredential(settings.URL) {
		removeYAMLMapValue(secretCache, "url")
	} else {
		setYAMLScalar(secretCache, "url", settings.URL, "!!str")
	}
	if removePassword || settings.Password == "" {
		removeYAMLMapValue(secretCache, "password")
	} else {
		setYAMLScalar(secretCache, "password", settings.Password, "!!str")
	}
	if removeURL || removePassword || settings.Password != "" || (settings.URL != "" && connectionStringHasCredential(settings.URL)) {
		if err := saveYAMLConfig(secretPath, &secretData); err != nil {
			return fmt.Errorf("save cache credentials to secrets.yml: %w", err)
		}
		if err := os.Chmod(secretPath, 0600); err != nil {
			return fmt.Errorf("protect cache credentials: %w", err)
		}
	}

	_, document, err := readAreaDocumentForSave(configPath, "cache.yml")
	if err != nil {
		return err
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	cache := ensureYAMLMapValue(server, "cache")
	setYAMLScalar(cache, "type", strings.ToLower(strings.TrimSpace(settings.Type)), "!!str")
	if settings.Type == "" {
		setYAMLScalar(cache, "type", "memory", "!!str")
	}
	if settings.URL != "" && connectionStringHasCredential(settings.URL) {
		removeYAMLMapValue(cache, "url")
	} else {
		setYAMLScalar(cache, "url", settings.URL, "!!str")
	}
	setYAMLScalar(cache, "host", settings.Host, "!!str")
	setYAMLScalar(cache, "port", strconv.Itoa(settings.Port), "!!int")
	setYAMLScalar(cache, "db", strconv.Itoa(settings.DB), "!!int")
	setYAMLScalar(cache, "username", settings.Username, "!!str")
	removeYAMLMapValue(cache, "password")
	setCacheBool(cache, "tls", settings.TLS)
	setCacheBool(cache, "tls_skip_verify", settings.TLSSkipVerify)
	setYAMLScalar(cache, "tls_ca", settings.TLSCA, "!!str")
	setYAMLScalar(cache, "tls_cert", settings.TLSCert, "!!str")
	setYAMLScalar(cache, "tls_key", settings.TLSKey, "!!str")
	setYAMLScalar(cache, "pool_size", strconv.Itoa(settings.PoolSize), "!!int")
	setYAMLScalar(cache, "min_idle", strconv.Itoa(settings.MinIdle), "!!int")
	setYAMLScalar(cache, "timeout", settings.Timeout, "!!str")
	setYAMLScalar(cache, "prefix", settings.Prefix, "!!str")
	setYAMLScalar(cache, "ttl", settings.TTL, "!!str")
	setYAMLScalar(cache, "cluster", strconv.FormatBool(settings.Cluster), "!!bool")
	setYAMLSequence(cache, "cluster_nodes", settings.ClusterNodes)
	return saveAreaDocument(configPath, "cache.yml", document)
}

type cacheSettingsFileSnapshot struct {
	path   string
	data   []byte
	mode   os.FileMode
	exists bool
}

func snapshotCacheSettingsFiles(configPath string) ([]cacheSettingsFileSnapshot, error) {
	if strings.TrimSpace(configPath) == "" {
		return nil, errors.New("server configuration path is required")
	}
	layers, err := configurationWriteLayers(configPath)
	if err != nil {
		return nil, err
	}
	paths := append([]string(nil), layers...)
	paths = append(paths, filepath.Join(filepath.Dir(configPath), "server.d", "cache.yml"), filepath.Join(filepath.Dir(configPath), "secrets.yml"))
	seen := make(map[string]struct{}, len(paths))
	snapshots := make([]cacheSettingsFileSnapshot, 0, len(paths))
	for _, path := range paths {
		if _, ok := seen[path]; ok {
			continue
		}
		seen[path] = struct{}{}
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			snapshots = append(snapshots, cacheSettingsFileSnapshot{path: path})
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read cache settings source %s: %w", filepath.Base(path), err)
		}
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("inspect cache settings source %s: %w", filepath.Base(path), err)
		}
		snapshots = append(snapshots, cacheSettingsFileSnapshot{path: path, data: data, mode: info.Mode().Perm(), exists: true})
	}
	return snapshots, nil
}

func restoreCacheSettingsFiles(snapshots []cacheSettingsFileSnapshot) error {
	var restoreErr error
	for _, snapshot := range snapshots {
		if snapshot.exists {
			if err := os.WriteFile(snapshot.path, snapshot.data, snapshot.mode); err != nil {
				restoreErr = errors.Join(restoreErr, fmt.Errorf("restore %s: %w", filepath.Base(snapshot.path), err))
			} else if err := os.Chmod(snapshot.path, snapshot.mode); err != nil {
				restoreErr = errors.Join(restoreErr, fmt.Errorf("restore permissions on %s: %w", filepath.Base(snapshot.path), err))
			}
			continue
		}
		if err := os.Remove(snapshot.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			restoreErr = errors.Join(restoreErr, fmt.Errorf("remove new %s: %w", filepath.Base(snapshot.path), err))
		}
	}
	return restoreErr
}

// ClearCacheCredentials removes the saved cache URL and password from secrets.yml.
func ClearCacheCredentials(configPath string, clearURL, clearPassword bool) error {
	if strings.TrimSpace(configPath) == "" {
		return errors.New("server configuration path is required")
	}
	if !clearURL && !clearPassword {
		return nil
	}
	EncryptionKeyMu.Lock()
	defer EncryptionKeyMu.Unlock()
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(secretPath); err != nil {
		return err
	}
	document, err := readCacheSecretDocument(secretPath)
	if err != nil {
		return err
	}
	cache := ensureYAMLMapValue(ensureYAMLMapValue(document.Content[0], "server"), "cache")
	if clearURL {
		removeYAMLMapValue(cache, "url")
	}
	if clearPassword {
		removeYAMLMapValue(cache, "password")
	}
	if err := saveYAMLConfig(secretPath, &document); err != nil {
		return fmt.Errorf("clear cache credentials: %w", err)
	}
	return os.Chmod(secretPath, 0600)
}

func readCacheSecretDocument(path string) (yaml.Node, error) {
	var document yaml.Node
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return document, fmt.Errorf("read secrets.yml: %w", err)
	}
	if err == nil && len(data) > 0 {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return document, fmt.Errorf("parse secrets.yml: %w", err)
		}
	}
	if len(document.Content) == 0 {
		document = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if document.Content[0].Kind != yaml.MappingNode {
		return document, errors.New("secrets.yml must contain a mapping")
	}
	return document, nil
}

func setCacheBool(parent *yaml.Node, key string, value *bool) {
	if value == nil {
		removeYAMLMapValue(parent, key)
		return
	}
	setYAMLScalar(parent, key, strconv.FormatBool(*value), "!!bool")
}
