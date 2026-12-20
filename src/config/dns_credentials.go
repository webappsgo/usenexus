package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/go-acme/lego/v5/providers/dns"
	secretcrypt "github.com/webappsgo/usenexus/src/secret"
	"gopkg.in/yaml.v3"
)

type DNSCredentialStatus struct {
	Name string `json:"name"`
	Set  bool   `json:"set"`
}

var dnsCredentialNamePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,127}$`)

var commonDNSCredentialNames = map[string][]string{
	"cloudflare":   {"CF_DNS_API_TOKEN", "CF_API_EMAIL", "CF_API_KEY"},
	"route53":      {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION"},
	"digitalocean": {"DO_AUTH_TOKEN"},
	"godaddy":      {"GODADDY_API_KEY", "GODADDY_API_SECRET"},
	"namecheap":    {"NAMECHEAP_API_USER", "NAMECHEAP_API_KEY"},
	"rfc2136":      {"DNSUPDATE_NAMESERVER", "DNSUPDATE_TSIG_KEY", "DNSUPDATE_TSIG_SECRET", "DNSUPDATE_TSIG_ALGORITHM"},
	"dnsupdate":    {"DNSUPDATE_NAMESERVER", "DNSUPDATE_TSIG_KEY", "DNSUPDATE_TSIG_SECRET", "DNSUPDATE_TSIG_ALGORITHM"},
}

func loadDNSCredentials(configPath string, settings *LetsEncryptConfig, security SecurityConfig, warnings *[]string) error {
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(secretPath); err != nil {
		return err
	}
	var secretDocument yaml.Node
	secretData, err := os.ReadFile(secretPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read DNS credentials: %w", err)
	}
	if len(secretData) > 0 {
		if err := yaml.Unmarshal(secretData, &secretDocument); err != nil {
			return fmt.Errorf("parse DNS credentials: %w", err)
		}
		if err := rejectDuplicateYAMLKeys(&secretDocument); err != nil {
			return fmt.Errorf("parse DNS credentials: %w", err)
		}
	}
	if len(secretDocument.Content) == 0 {
		secretDocument = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	key, err := decodeEncryptionKey(security.EncryptionKey)
	if err != nil && (len(settings.DNSCredentials) > 0 || strings.Contains(string(secretData), "dns_credentials:")) {
		return errors.New("server encryption key is unavailable for DNS credentials")
	}
	secretValues := ensureYAMLMapValue(ensureYAMLMapValue(ensureYAMLMapValue(ensureYAMLMapValue(secretDocument.Content[0], "server"), "ssl"), "letsencrypt"), "dns_credentials")
	credentials := make(map[string]string)
	var legacyConfigDocument *yaml.Node
	for index := 0; index+1 < len(secretValues.Content); index += 2 {
		name, encoded := secretValues.Content[index].Value, secretValues.Content[index+1].Value
		if !dnsCredentialNamePattern.MatchString(name) {
			return fmt.Errorf("invalid DNS credential variable name %q", name)
		}
		if !strings.HasPrefix(encoded, "enc:v1:") {
			return fmt.Errorf("DNS credential %s is not encrypted at rest", name)
		}
		ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, "enc:v1:"))
		if err != nil {
			return fmt.Errorf("decode encrypted DNS credential %s", name)
		}
		plaintext, err := secretcrypt.Decrypt(key, ciphertext)
		if err != nil {
			return fmt.Errorf("decrypt DNS credential %s", name)
		}
		credentials[name] = string(plaintext)
	}
	migratedCredentials, migrated, migrationErr := migrateLegacyEncryptedDNSCredentials(configPath, settings.DNSProvider, key, settings.DNSCredentials, credentials, secretPath, &secretDocument, secretValues)
	for name, value := range migratedCredentials {
		credentials[name] = value
	}
	if migrationErr != nil {
		if warnings != nil {
			*warnings = append(*warnings, "configuration health degraded: legacy encrypted DNS credential migration failed: "+migrationErr.Error())
		}
	} else if migrated && warnings != nil {
		*warnings = append(*warnings, "Legacy encrypted DNS credentials were migrated to encrypted secrets.yml storage.")
	}
	if len(settings.DNSCredentials) > 0 {
		for name, value := range settings.DNSCredentials {
			if name == "" || value == "" {
				continue
			}
			if key == nil {
				return errors.New("server encryption key is unavailable for DNS credentials")
			}
			ciphertext, err := secretcrypt.Encrypt(key, []byte(value))
			if err != nil {
				return fmt.Errorf("encrypt legacy DNS credential %s", name)
			}
			setYAMLScalar(secretValues, name, "enc:v1:"+base64.StdEncoding.EncodeToString(ciphertext), "!!str")
			credentials[name] = value
		}
		configData, err := os.ReadFile(configPath)
		if err != nil {
			return fmt.Errorf("read configuration for DNS credential migration: %w", err)
		}
		var configDocument yaml.Node
		if err := yaml.Unmarshal(configData, &configDocument); err != nil {
			return fmt.Errorf("parse configuration for DNS credential migration: %w", err)
		}
		if len(configDocument.Content) > 0 {
			letsEncrypt := yamlMapChild(yamlMapChild(yamlMapChild(configDocument.Content[0], "server"), "ssl"), "letsencrypt")
			removeYAMLMapValue(letsEncrypt, "dns_credentials")
			legacyConfigDocument = &configDocument
		}
		if err := saveYAMLConfig(secretPath, &secretDocument); err != nil {
			return fmt.Errorf("persist encrypted DNS credentials: %w", err)
		}
		if legacyConfigDocument != nil {
			if err := saveYAMLConfig(configPath, legacyConfigDocument); err != nil {
				return fmt.Errorf("remove plaintext DNS credentials: %w", err)
			}
		}
		if warnings != nil {
			*warnings = append(*warnings, "Legacy DNS credentials were migrated to encrypted secrets.yml storage.")
		}
	}
	settings.DNSCredentials = credentials
	return nil
}

type legacyDNSCredentialSource struct {
	path   string
	data   []byte
	doc    yaml.Node
	values []*yaml.Node
}

func migrateLegacyEncryptedDNSCredentials(configPath, provider string, key []byte, configured, stored map[string]string, secretPath string, secretDocument *yaml.Node, secretValues *yaml.Node) (map[string]string, bool, error) {
	sources, err := readLegacyDNSCredentialSources(configPath)
	if err != nil {
		return nil, false, err
	}
	var affected []*legacyDNSCredentialSource
	for index := range sources {
		if len(sources[index].values) > 0 {
			affected = append(affected, &sources[index])
		}
	}
	if len(affected) == 0 {
		return nil, false, nil
	}
	for _, source := range affected {
		if err := ensureMigrationBackup(source.path, source.data); err != nil {
			return nil, false, err
		}
	}
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" {
		return nil, false, errors.New("legacy DNS credentials have no configured DNS provider")
	}
	supportedProvider := false
	for _, candidate := range dns.GetProviderCodes() {
		if provider == candidate {
			supportedProvider = true
			break
		}
	}
	if !supportedProvider {
		return nil, false, errors.New("legacy DNS credentials use an unsupported DNS provider")
	}
	if len(key) != 32 {
		return nil, false, errors.New("server encryption key is unavailable for legacy DNS credentials")
	}
	legacyCredentials := make(map[string]string)
	for _, source := range affected {
		for _, encryptedNode := range source.values {
			if encryptedNode.Kind != yaml.ScalarNode || encryptedNode.Tag != "!!str" || !strings.HasPrefix(encryptedNode.Value, "enc:v1:") {
				return nil, false, fmt.Errorf("legacy encrypted DNS credentials in %s have an invalid format", filepath.Base(source.path))
			}
			ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encryptedNode.Value, "enc:v1:"))
			if err != nil {
				return nil, false, fmt.Errorf("legacy encrypted DNS credentials in %s could not be decoded", filepath.Base(source.path))
			}
			plaintext, err := secretcrypt.Decrypt(key, ciphertext)
			if err != nil {
				return nil, false, fmt.Errorf("legacy encrypted DNS credentials in %s could not be decrypted", filepath.Base(source.path))
			}
			values, err := parseLegacyDNSCredentialJSON(plaintext)
			if err != nil {
				return nil, false, fmt.Errorf("legacy encrypted DNS credentials in %s contain invalid JSON", filepath.Base(source.path))
			}
			for name, value := range values {
				if !dnsCredentialNamePattern.MatchString(name) || len(value) > 4096 || strings.ContainsRune(value, '\x00') {
					return nil, false, fmt.Errorf("legacy encrypted DNS credential %s in %s is invalid", name, filepath.Base(source.path))
				}
				if _, exists := legacyCredentials[name]; exists {
					return nil, false, fmt.Errorf("legacy encrypted DNS credential %s collides across configuration files", name)
				}
				legacyCredentials[name] = value
			}
		}
	}
	for name := range legacyCredentials {
		if _, exists := configured[name]; exists {
			return nil, false, fmt.Errorf("legacy encrypted DNS credential %s collides with server configuration", name)
		}
	}
	newCredentials := make(map[string]string, len(legacyCredentials))
	changedSecrets := false
	for name, value := range legacyCredentials {
		if existing, exists := stored[name]; exists {
			if existing != value {
				return nil, false, fmt.Errorf("legacy encrypted DNS credential %s collides with an existing secret", name)
			}
			newCredentials[name] = value
			continue
		}
		ciphertext, err := secretcrypt.Encrypt(key, []byte(value))
		if err != nil {
			return nil, false, fmt.Errorf("legacy encrypted DNS credential %s could not be re-encrypted", name)
		}
		setYAMLScalar(secretValues, name, "enc:v1:"+base64.StdEncoding.EncodeToString(ciphertext), "!!str")
		newCredentials[name] = value
		changedSecrets = true
	}
	if changedSecrets {
		if err := saveYAMLConfig(secretPath, secretDocument); err != nil {
			return newCredentials, false, fmt.Errorf("encrypted DNS credentials could not be stored: %w", err)
		}
	}
	for _, source := range affected {
		letsEncrypt := yamlMapChild(yamlMapChild(yamlMapChild(source.doc.Content[0], "server"), "ssl"), "letsencrypt")
		dns01 := yamlMapChild(yamlMapChild(yamlMapChild(source.doc.Content[0], "server"), "ssl"), "dns01")
		removeYAMLMapValue(letsEncrypt, "credentials_encrypted")
		removeYAMLMapValue(dns01, "credentials_encrypted")
		if letsEncrypt != nil && len(letsEncrypt.Content) == 0 {
			ssl := yamlMapChild(yamlMapChild(source.doc.Content[0], "server"), "ssl")
			removeYAMLMapValue(ssl, "letsencrypt")
		}
		if dns01 != nil && len(dns01.Content) == 0 {
			ssl := yamlMapChild(yamlMapChild(source.doc.Content[0], "server"), "ssl")
			removeYAMLMapValue(ssl, "dns01")
		}
		if err := saveYAMLConfig(source.path, &source.doc); err != nil {
			return newCredentials, false, fmt.Errorf("legacy encrypted DNS credentials could not be removed from %s: %w", filepath.Base(source.path), err)
		}
	}
	return newCredentials, true, nil
}

func readLegacyDNSCredentialSources(configPath string) ([]legacyDNSCredentialSource, error) {
	paths := []string{configPath}
	directory, _, err := dropInDirectory(configPath)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(directory)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read DNS credential configuration drop-ins: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".orig") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		path := filepath.Join(directory, name)
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			if entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			resolved = path
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		paths = append(paths, resolved)
	}
	sort.Strings(paths)
	sources := make([]legacyDNSCredentialSource, 0, len(paths))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read legacy DNS credential configuration %s: %w", filepath.Base(path), err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			continue
		}
		if len(document.Content) == 0 {
			continue
		}
		if err := rejectDuplicateYAMLKeys(&document); err != nil {
			continue
		}
		server := yamlMapChild(document.Content[0], "server")
		ssl := yamlMapChild(server, "ssl")
		letsEncrypt := yamlMapChild(ssl, "letsencrypt")
		dns01 := yamlMapChild(ssl, "dns01")
		var values []*yaml.Node
		if value := yamlMapNode(dns01, "credentials_encrypted"); value != nil {
			values = append(values, value)
		}
		if value := yamlMapNode(letsEncrypt, "credentials_encrypted"); value != nil {
			values = append(values, value)
		}
		sources = append(sources, legacyDNSCredentialSource{path: path, data: data, doc: document, values: values})
	}
	return sources, nil
}

func parseLegacyDNSCredentialJSON(data []byte) (map[string]string, error) {
	if len(data) > 1<<20 {
		return nil, errors.New("credential JSON exceeds the maximum size")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, errors.New("credential JSON must be an object")
	}
	credentials := make(map[string]string)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, errors.New("credential JSON has an invalid key")
		}
		name, ok := token.(string)
		if !ok {
			return nil, errors.New("credential JSON has a non-string key")
		}
		if _, exists := credentials[name]; exists {
			return nil, fmt.Errorf("credential JSON repeats key %s", name)
		}
		var value string
		if err := decoder.Decode(&value); err != nil {
			return nil, fmt.Errorf("credential %s must have a string value", name)
		}
		credentials[name] = value
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return nil, errors.New("credential JSON object is incomplete")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("credential JSON has trailing data")
	}
	return credentials, nil
}

func decodeEncryptionKey(value string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		key, err = base64.RawStdEncoding.DecodeString(value)
	}
	if err != nil || len(key) != 32 {
		return nil, errors.New("encryption key is invalid")
	}
	return key, nil
}

func SaveDNSCredentials(configPath string, security SecurityConfig, provider string, updates map[string]*string, clearAll bool) ([]string, error) {
	EncryptionKeyMu.Lock()
	defer EncryptionKeyMu.Unlock()
	if key, exists, err := currentEncryptionKey(configPath); err != nil {
		return nil, err
	} else if exists {
		security.EncryptionKey = key
	}
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" {
		return nil, errors.New("a DNS provider must be configured")
	}
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(secretPath); err != nil {
		return nil, err
	}
	var document yaml.Node
	if data, err := os.ReadFile(secretPath); err == nil {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return nil, fmt.Errorf("parse DNS credentials: %w", err)
		}
		if err := rejectDuplicateYAMLKeys(&document); err != nil {
			return nil, fmt.Errorf("parse DNS credentials: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read DNS credentials: %w", err)
	}
	if len(document.Content) == 0 {
		document = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	key, err := decodeEncryptionKey(security.EncryptionKey)
	if err != nil && !clearAll {
		return nil, errors.New("server encryption key is unavailable for DNS credentials")
	}
	node := ensureYAMLMapValue(ensureYAMLMapValue(ensureYAMLMapValue(ensureYAMLMapValue(document.Content[0], "server"), "ssl"), "letsencrypt"), "dns_credentials")
	changed := make(map[string]struct{})
	if clearAll {
		for index := 0; index+1 < len(node.Content); index += 2 {
			changed[node.Content[index].Value] = struct{}{}
		}
		node.Content = nil
		updates = nil
	}
	for name, value := range updates {
		if !dnsCredentialNamePattern.MatchString(name) {
			return nil, fmt.Errorf("invalid DNS credential variable name %q", name)
		}
		if value == nil {
			removeYAMLMapValue(node, name)
			changed[name] = struct{}{}
			continue
		}
		if len(*value) > 4096 || strings.ContainsRune(*value, '\x00') {
			return nil, fmt.Errorf("DNS credential %s exceeds the allowed value length", name)
		}
		if *value == "" {
			continue
		}
		if key == nil {
			return nil, errors.New("server encryption key is unavailable for DNS credentials")
		}
		ciphertext, err := secretcrypt.Encrypt(key, []byte(*value))
		if err != nil {
			return nil, fmt.Errorf("encrypt DNS credential %s", name)
		}
		setYAMLScalar(node, name, "enc:v1:"+base64.StdEncoding.EncodeToString(ciphertext), "!!str")
		changed[name] = struct{}{}
	}
	if err := saveYAMLConfig(secretPath, &document); err != nil {
		return nil, fmt.Errorf("save encrypted DNS credentials: %w", err)
	}
	if err := os.Chmod(secretPath, 0600); err != nil {
		return nil, fmt.Errorf("protect DNS credentials: %w", err)
	}
	names := make([]string, 0, len(changed))
	for name := range changed {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

func ListDNSCredentialStatus(configPath, provider string) ([]DNSCredentialStatus, error) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	data, err := os.ReadFile(secretPath)
	if errors.Is(err, os.ErrNotExist) {
		data = nil
	} else if err != nil {
		return nil, err
	}
	var document yaml.Node
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return nil, fmt.Errorf("parse DNS credential status: %w", err)
		}
		if err := rejectDuplicateYAMLKeys(&document); err != nil {
			return nil, fmt.Errorf("parse DNS credential status: %w", err)
		}
	}
	node := yamlMapChild(yamlMapChild(yamlMapChild(yamlMapChild(nodeRoot(&document), "server"), "ssl"), "letsencrypt"), "dns_credentials")
	set := make(map[string]bool)
	if node != nil {
		for index := 0; index+1 < len(node.Content); index += 2 {
			set[node.Content[index].Value] = strings.HasPrefix(node.Content[index+1].Value, "enc:v1:")
		}
	}
	names := commonDNSCredentialNames[provider]
	known := make(map[string]struct{}, len(names))
	for _, name := range names {
		known[name] = struct{}{}
	}
	for name := range set {
		if _, exists := known[name]; !exists {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	status := make([]DNSCredentialStatus, 0, len(names))
	for _, name := range names {
		status = append(status, DNSCredentialStatus{Name: name, Set: set[name]})
	}
	return status, nil
}

func nodeRoot(document *yaml.Node) *yaml.Node {
	if document == nil || len(document.Content) == 0 {
		return nil
	}
	return document.Content[0]
}
