package config

import (
	"bytes"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/webappsgo/usenexus/src/server/scheduler"
	"gopkg.in/yaml.v3"
)

var lastGoodYAML = struct {
	sync.Mutex
	files   map[string][]byte
	configs map[string]Config
}{files: make(map[string][]byte), configs: make(map[string]Config)}

func configPathKey(path string) string {
	key, err := filepath.Abs(path)
	if err != nil {
		return filepath.Clean(path)
	}
	return key
}

func rememberConfig(path string, cfg Config) {
	lastGoodYAML.Lock()
	defer lastGoodYAML.Unlock()
	cfg.Warnings = append([]string(nil), cfg.Warnings...)
	lastGoodYAML.configs[configPathKey(path)] = cfg
}

func previousConfig(path, warning string) (Config, bool) {
	lastGoodYAML.Lock()
	defer lastGoodYAML.Unlock()
	cfg, ok := lastGoodYAML.configs[configPathKey(path)]
	if !ok {
		return Config{}, false
	}
	cfg.Warnings = append(append([]string(nil), cfg.Warnings...), warning)
	return cfg, true
}

func usableYAML(path string, data []byte) ([]byte, string) {
	var document yaml.Node
	parseErr := yaml.Unmarshal(data, &document)
	lastGoodYAML.Lock()
	defer lastGoodYAML.Unlock()
	key := configPathKey(path)
	if parseErr == nil && len(document.Content) > 0 {
		lastGoodYAML.files[key] = append([]byte(nil), data...)
		return data, ""
	}
	if previous := lastGoodYAML.files[key]; len(previous) > 0 {
		return append([]byte(nil), previous...), fmt.Sprintf("ignored invalid configuration file %s; using its last good copy", path)
	}
	return []byte("server: {}\n"), fmt.Sprintf("ignored invalid configuration file %s; using built-in defaults", path)
}

func mergeDropIns(configPath string, base []byte) ([]byte, []string, error) {
	return mergeDropInsWithPortOverride(configPath, base, false)
}

func mergeDropInsWithPortOverride(configPath string, base []byte, portOverridden bool) ([]byte, []string, error) {
	var merged yaml.Node
	if err := yaml.Unmarshal(base, &merged); err != nil {
		return nil, nil, fmt.Errorf("parse configuration: %w", err)
	}
	warnings := make([]string, 0)
	if len(merged.Content) == 0 {
		return base, warnings, nil
	}
	canPersistBase := configSourceMatches(configPath, base)
	baseLegacyServerKeys := legacyServerLayoutKeys(&merged)
	baseHasLegacyOverlaySections := hasLegacyOverlaySections(&merged)
	baseHasLegacyNotificationSettings := hasLegacyNotificationSettings(&merged)
	baseHasLegacyAuthTTLs := hasLegacyAuthTTLs(&merged)
	baseHasLegacyDatabaseSections := hasLegacyDatabaseSections(&merged)
	secretPassword, err := loadSMTPSecret(configPath)
	if err != nil {
		return nil, warnings, err
	}
	selectedInlinePassword := ""
	if err := migrateInlineSMTPPassword(configPath, configPath, base, &merged, canPersistBase, secretPassword != "", &selectedInlinePassword); err != nil {
		return nil, warnings, err
	}
	warnings = append(warnings, migrateLegacyOverlaySections(&merged, configPath, base, canPersistBase)...)
	warnings = append(warnings, migrateLegacyNotificationConfig(&merged, configPath, base, canPersistBase, nil)...)
	warnings = append(warnings, migrateLegacyAuthTTLs(&merged, configPath, base, canPersistBase, nil)...)
	warnings = append(warnings, migrateLegacyDatabaseSections(&merged, configPath, base, canPersistBase, nil)...)
	warnings = append(warnings, migrateLegacyRateLimitSection(&merged, configPath, base, canPersistBase)...)
	baseHasLegacyLokiToken := hasLegacyLokiToken(&merged)
	warnings = append(warnings, migrateLegacyLokiToken(configPath, configPath, base, &merged, canPersistBase, nil)...)
	normalizeCanonicalSections(merged.Content[0])
	normalizeCanonicalSMTP(merged.Content[0])
	baseHasLegacyKeys := baseHasLegacyOverlaySections || baseHasLegacyNotificationSettings || baseHasLegacyAuthTTLs || baseHasLegacyDatabaseSections || baseHasLegacyLokiToken || hasLegacyHTTPSPort(&merged) || hasLegacyAdminSettings(&merged) || hasLegacyBrandingLabels(&merged) || hasLegacyDNSProviderAliases(&merged) || hasLegacyLogging(&merged) || hasLegacySchedules(&merged) || hasLegacySchedulerLogRotation(&merged) || hasLegacyServerWeb(&merged) || hasLegacyRootDatabase(&merged) || hasLegacySecurityAliases(&merged) || hasLegacySEOBrandingAliases(&merged) || hasLegacyRemovedSettings(&merged) || hasLegacyUserConfiguration(&merged)
	warnings = append(warnings, removeDuplicateConfigKeys(&merged, configPath, "", false)...)
	warnings = append(warnings, sanitizeBaseNullKeys(&merged, configPath, "")...)
	warnings = append(warnings, migrateLegacyHTTPSPort(&merged, configPath, base, canPersistBase)...)
	warnings = append(warnings, migrateLegacyAdminSettings(&merged, configPath, base, canPersistBase, nil)...)
	warnings = append(warnings, migrateLegacyBrandingLabels(&merged, configPath, base, canPersistBase, nil)...)
	warnings = append(warnings, migrateLegacyDNSProviderAliases(&merged, configPath, base, canPersistBase, nil)...)
	warnings = append(warnings, migrateLegacyLogging(&merged, configPath, base, canPersistBase, nil)...)
	warnings = append(warnings, migrateLegacySchedules(&merged, configPath, base, canPersistBase, nil)...)
	warnings = append(warnings, migrateLegacySchedulerLogRotation(&merged, configPath, base, canPersistBase, nil)...)
	warnings = append(warnings, migrateLegacyServerWeb(&merged, configPath, base, canPersistBase, nil)...)
	warnings = append(warnings, migrateLegacySecurityAliases(&merged, configPath, base, canPersistBase, nil)...)
	warnings = append(warnings, migrateLegacySEOBrandingAliases(&merged, configPath, base, canPersistBase, nil)...)
	warnings = append(warnings, migrateLegacyRemovedSettings(&merged, configPath, base, canPersistBase)...)
	warnings = append(warnings, migrateLegacyUserConfiguration(&merged, configPath, base, canPersistBase, nil)...)
	if len(baseLegacyServerKeys) > 0 {
		warnings = append(warnings, migrateLegacyServerLayout(&merged, configPath, base, canPersistBase, baseLegacyServerKeys)...)
		normalizeCanonicalSections(merged.Content[0])
		normalizeCanonicalSMTP(merged.Content[0])
	}
	warnings = append(warnings, sanitizeInvalidListenPort(&merged, configPath, portOverridden, true)...)
	warnings = append(warnings, sanitizeTypedConfigValues(&merged, reflect.TypeOf(Config{}), configPath, "")...)
	warnings = append(warnings, unknownConfigurationWarnings(&merged, configPath)...)
	directory, layoutWarnings, err := dropInDirectory(configPath)
	warnings = append(warnings, layoutWarnings...)
	if err != nil {
		return nil, warnings, err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		if os.IsNotExist(err) {
			if len(warnings) == 0 && !baseHasLegacyKeys {
				return base, warnings, nil
			}
		} else {
			return nil, nil, fmt.Errorf("read configuration drop-ins: %w", err)
		}
	}
	root := merged.Content[0]
	serverConfig := yamlMapNode(root, "server")
	clusterConfig := yamlMapNode(serverConfig, "cluster")
	clusterMode := yamlMapNode(clusterConfig, "id") != nil
	sort.Slice(entries, func(i, j int) bool {
		if clusterMode && entries[i].Name() == "cluster.yml" {
			return false
		}
		if clusterMode && entries[j].Name() == "cluster.yml" {
			return true
		}
		return entries[i].Name() < entries[j].Name()
	})
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".orig") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		filename := filepath.Join(directory, name)
		resolved, err := filepath.EvalSymlinks(filename)
		if err != nil {
			if entry.Type()&fs.ModeSymlink != 0 {
				warnings = append(warnings, fmt.Sprintf("ignored configuration drop-in %s: could not resolve symlink", filename))
				continue
			}
			resolved = filename
		}
		resolved, err = filepath.Abs(resolved)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("ignored configuration drop-in %s: %v", filename, err))
			continue
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.Mode().IsRegular() {
			warnings = append(warnings, fmt.Sprintf("ignored configuration drop-in %s: not a regular file", filename))
			continue
		}
		data, err := os.ReadFile(resolved)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("ignored configuration drop-in %s: %v", filename, err))
			continue
		}
		data, warning := usableYAML(resolved, data)
		if warning != "" {
			warnings = append(warnings, warning)
		}
		var overlay yaml.Node
		if err := yaml.Unmarshal(data, &overlay); err != nil || len(overlay.Content) == 0 {
			continue
		}
		canPersistOverlay := configSourceMatches(resolved, data)
		overlayLegacyServerKeys := legacyServerLayoutKeys(&overlay)
		if entry.Type()&fs.ModeSymlink != 0 {
			canPersistOverlay = false
		}
		if err := migrateInlineSMTPPassword(configPath, resolved, data, &overlay, canPersistOverlay, secretPassword != "", &selectedInlinePassword); err != nil {
			return nil, warnings, err
		}
		warnings = append(warnings, migrateLegacyOverlaySections(&overlay, resolved, data, canPersistOverlay)...)
		warnings = append(warnings, migrateLegacyNotificationConfig(&overlay, resolved, data, canPersistOverlay, root)...)
		warnings = append(warnings, migrateLegacyDatabaseSections(&overlay, resolved, data, canPersistOverlay, root)...)
		warnings = append(warnings, migrateLegacyRateLimitSection(&overlay, resolved, data, canPersistOverlay)...)
		warnings = append(warnings, migrateLegacyLokiToken(configPath, resolved, data, &overlay, canPersistOverlay, root)...)
		normalizeCanonicalSections(overlay.Content[0])
		normalizeCanonicalSMTP(overlay.Content[0])
		warnings = append(warnings, reportNullConfigKeys(&overlay, filename, "")...)
		warnings = append(warnings, removeDuplicateConfigKeys(&overlay, filename, "", true)...)
		warnings = append(warnings, migrateLegacyHTTPSPort(&overlay, resolved, data, canPersistOverlay)...)
		warnings = append(warnings, migrateLegacyAdminSettings(&overlay, resolved, data, canPersistOverlay, root)...)
		warnings = append(warnings, migrateLegacyBrandingLabels(&overlay, resolved, data, canPersistOverlay, root)...)
		warnings = append(warnings, migrateLegacyDNSProviderAliases(&overlay, resolved, data, canPersistOverlay, root)...)
		warnings = append(warnings, migrateLegacyLogging(&overlay, resolved, data, canPersistOverlay, nil)...)
		warnings = append(warnings, migrateLegacySchedules(&overlay, resolved, data, canPersistOverlay, root)...)
		warnings = append(warnings, migrateLegacySchedulerLogRotation(&overlay, resolved, data, canPersistOverlay, root)...)
		warnings = append(warnings, migrateLegacyServerWeb(&overlay, resolved, data, canPersistOverlay, root)...)
		warnings = append(warnings, migrateLegacySecurityAliases(&overlay, resolved, data, canPersistOverlay, root)...)
		warnings = append(warnings, migrateLegacySEOBrandingAliases(&overlay, resolved, data, canPersistOverlay, root)...)
		warnings = append(warnings, migrateLegacyRemovedSettings(&overlay, resolved, data, canPersistOverlay)...)
		warnings = append(warnings, migrateLegacyAuthTTLs(&overlay, resolved, data, canPersistOverlay, root)...)
		warnings = append(warnings, sanitizeInvalidListenPort(&overlay, filename, portOverridden, false)...)
		warnings = append(warnings, migrateLegacyUserConfiguration(&overlay, resolved, data, canPersistOverlay, root)...)
		if len(overlayLegacyServerKeys) > 0 {
			warnings = append(warnings, migrateLegacyServerLayout(&overlay, resolved, data, canPersistOverlay, overlayLegacyServerKeys)...)
			normalizeCanonicalSections(overlay.Content[0])
			normalizeCanonicalSMTP(overlay.Content[0])
		}
		warnings = append(warnings, sanitizeTypedConfigValues(&overlay, reflect.TypeOf(Config{}), filename, "")...)
		warnings = append(warnings, unknownConfigurationWarnings(&overlay, filename)...)
		if name == "privacy.yml" || name == "privacy.yaml" {
			if server := yamlMapNode(overlay.Content[0], "server"); server != nil {
				removeYAMLMapValue(server, "privacy")
				removeYAMLMapValue(server, "tracking")
			}
		}
		promoteCanonicalServerSections(&overlay)
		promoteCanonicalServerAuth(&overlay)
		promoteServerCSRF(&overlay)
		promoteDatabaseSettings(&overlay)
		mergeYAMLNode(root, overlay.Content[0])
	}
	normalizeLegacyOverlaySections(&merged)
	var output bytes.Buffer
	encoder := yaml.NewEncoder(&output)
	if err := encoder.Encode(&merged); err != nil {
		return nil, warnings, fmt.Errorf("merge configuration drop-ins: %w", err)
	}
	if err := encoder.Close(); err != nil {
		return nil, warnings, fmt.Errorf("finish merged configuration: %w", err)
	}
	return output.Bytes(), warnings, nil
}

func migrateInlineSMTPPassword(configPath, sourcePath string, source []byte, document *yaml.Node, canPersist, secretIsAuthoritative bool, selectedPassword *string) error {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return nil
	}
	root := document.Content[0]
	paths := [][]string{
		{"notify", "email", "smtp_password"},
		{"server", "notifications", "email", "smtp", "password"},
		{"server", "email", "smtp", "password"},
	}
	inlineValues := make([]string, len(paths))
	for i, path := range paths {
		inlineValues[i] = yamlPathValue(document, path...)
	}
	inlinePassword := ""
	for _, value := range inlineValues {
		if value != "" {
			inlinePassword = value
			break
		}
	}
	changed := false
	for _, path := range paths {
		if legacyYAMLNodeAtPath(document, path) == nil {
			continue
		}
		removeYAMLPath(root, path)
		changed = true
	}
	if !changed {
		return nil
	}
	if inlinePassword != "" && !secretIsAuthoritative {
		*selectedPassword = inlinePassword
		if err := saveSMTPSecret(configPath, *selectedPassword); err != nil {
			return err
		}
	}
	if canPersist {
		if err := ensureMigrationBackup(sourcePath, source); err != nil {
			return fmt.Errorf("back up SMTP password configuration %s: %w", sourcePath, err)
		}
		if err := saveYAMLConfig(sourcePath, document); err != nil {
			return fmt.Errorf("remove inline SMTP password from %s: %w", sourcePath, err)
		}
	}
	return nil
}

func removeYAMLPath(root *yaml.Node, path []string) {
	if root == nil || len(path) == 0 {
		return
	}
	parent := root
	parents := make([]*yaml.Node, 0, len(path)-1)
	for _, part := range path[:len(path)-1] {
		parents = append(parents, parent)
		parent = yamlMapNode(parent, part)
		if parent == nil {
			return
		}
	}
	removeYAMLMapValue(parent, path[len(path)-1])
	for i := len(path) - 2; i >= 0; i-- {
		if parent == nil || len(parent.Content) != 0 {
			break
		}
		removeYAMLMapValue(parents[i], path[i])
		parent = parents[i]
	}
}

func hasLegacyOverlaySections(document *yaml.Node) bool {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return false
	}
	server := yamlMapNode(document.Content[0], "server")
	return yamlMapNode(server, "tor") != nil || yamlMapNode(server, "i2p") != nil
}

func hasLegacyNotificationSettings(document *yaml.Node) bool {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return false
	}
	server := yamlMapNode(document.Content[0], "server")
	return yamlMapNode(server, "notifications") != nil || yamlMapNode(server, "email") != nil
}

func migrateLegacyOverlaySections(document *yaml.Node, filename string, source []byte, canPersist bool) []string {
	if !hasLegacyOverlaySections(document) {
		return nil
	}
	root := document.Content[0]
	server := yamlMapNode(root, "server")
	sections := make([]string, 0, 2)
	for _, section := range []string{"tor", "i2p"} {
		legacy := yamlMapNode(server, section)
		if legacy == nil {
			continue
		}
		if yamlMapNode(root, section) == nil {
			setYAMLNode(root, section, legacy)
		}
		removeYAMLMapValue(server, section)
		sections = append(sections, "server."+section)
	}
	return persistLegacyConfigurationMigration(filename, source, document, canPersist, strings.Join(sections, ", "))
}

func migrateLegacyNotificationConfig(document *yaml.Node, filename string, source []byte, canPersist bool, priorLayers *yaml.Node) []string {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return nil
	}
	root := document.Content[0]
	server := yamlMapNode(root, "server")
	if server == nil || server.Kind != yaml.MappingNode {
		return nil
	}
	legacy := yamlMapNode(server, "notifications")
	changed := false
	for index := 0; legacy != nil && legacy.Kind == yaml.MappingNode && index+1 < len(legacy.Content); {
		key, value := legacy.Content[index].Value, legacy.Content[index+1]
		if key == "email" && value.Kind == yaml.MappingNode {
			changed = migrateLegacyNotificationEmail(value, document, priorLayers) || changed
			if len(value.Content) == 0 {
				removeYAMLMapValue(legacy, key)
				changed = true
				continue
			}
			index += 2
			continue
		}
		canonicalKey := key
		var canonicalPath []string
		switch key {
		case "backup_success":
			canonicalPath = []string{"notify", "email", "events_backup_complete"}
		case "backup_failure":
			canonicalPath = []string{"notify", "email", "events_backup_failed"}
		case "ssl_expiring":
			canonicalPath = []string{"notify", "email", "events_ssl_expiring"}
		case "ssl_expiring_days":
			canonicalPath = []string{"notify", "email", "ssl_expiring_days"}
		case "ssl_renewal_failed":
			canonicalPath = []string{"notify", "email", "events_ssl_renewal_failed"}
		case "security_alerts":
			canonicalPath = []string{"notify", "email", "events_security_alert"}
		case "update_available":
			canonicalPath = []string{"notify", "email", "events_update_available"}
		case "retention_days", "webui", "database_error", "disk_low":
			canonicalPath = []string{"notify", canonicalKey}
		default:
			index += 2
			continue
		}
		migrateCanonicalNotifyConfigValue(value, document, priorLayers, canonicalPath)
		removeYAMLMapValue(legacy, key)
		changed = true
	}
	if legacy != nil && len(legacy.Content) == 0 {
		removeYAMLMapValue(server, "notifications")
	}
	legacyEmail := yamlMapNode(server, "email")
	if legacyEmail != nil && legacyEmail.Kind == yaml.MappingNode {
		changed = migrateLegacyNotificationEmail(legacyEmail, document, priorLayers) || changed
		for _, field := range []string{"from_name", "from_email"} {
			value := yamlMapNode(legacyEmail, field)
			if value == nil {
				continue
			}
			migrateCanonicalNotifyConfigValue(value, document, priorLayers, []string{"notify", "email", field})
			removeYAMLMapValue(legacyEmail, field)
			changed = true
		}
		if len(legacyEmail.Content) == 0 {
			removeYAMLMapValue(server, "email")
		}
	}
	if !changed {
		return nil
	}
	return persistLegacyConfigurationMigration(filename, source, document, canPersist, "server.notifications.* and server.email.*")
}

func migrateLegacyNotificationEmail(email, document *yaml.Node, priorLayers *yaml.Node) bool {
	changed := false
	for index := 0; index+1 < len(email.Content); {
		key, value := email.Content[index].Value, email.Content[index+1]
		var target []string
		switch key {
		case "smtp":
			if value.Kind == yaml.MappingNode {
				for childIndex := 0; childIndex+1 < len(value.Content); {
					field, child := value.Content[childIndex].Value, value.Content[childIndex+1]
					canonicalField := map[string]string{"host": "smtp_host", "port": "smtp_port", "username": "smtp_username", "password": "smtp_password", "tls": "smtp_tls"}[field]
					if canonicalField == "" {
						childIndex += 2
						continue
					}
					migrateCanonicalNotifyConfigValue(child, document, priorLayers, []string{"notify", "email", canonicalField})
					removeYAMLMapValue(value, field)
					changed = true
				}
				if len(value.Content) == 0 {
					removeYAMLMapValue(email, key)
					continue
				}
			}
		case "from":
			if value.Kind == yaml.MappingNode {
				for childIndex := 0; childIndex+1 < len(value.Content); {
					field, child := value.Content[childIndex].Value, value.Content[childIndex+1]
					canonicalField := map[string]string{"name": "from_name", "email": "from_email"}[field]
					if canonicalField == "" {
						childIndex += 2
						continue
					}
					migrateCanonicalNotifyConfigValue(child, document, priorLayers, []string{"notify", "email", canonicalField})
					removeYAMLMapValue(value, field)
					changed = true
				}
				if len(value.Content) == 0 {
					removeYAMLMapValue(email, key)
					continue
				}
			}
		case "events":
			if value.Kind == yaml.MappingNode {
				for childIndex := 0; childIndex+1 < len(value.Content); {
					field, child := value.Content[childIndex].Value, value.Content[childIndex+1]
					migrateCanonicalNotifyConfigValue(child, document, priorLayers, []string{"notify", "email", "events_" + field})
					removeYAMLMapValue(value, field)
					changed = true
				}
				removeYAMLMapValue(email, key)
				continue
			}
		default:
			if strings.HasPrefix(key, "smtp_") || strings.HasPrefix(key, "from_") || strings.HasPrefix(key, "events_") || key == "ssl_expiring_days" {
				target = []string{"notify", "email", key}
			}
		}
		if len(target) > 0 {
			migrateCanonicalNotifyConfigValue(value, document, priorLayers, target)
			removeYAMLMapValue(email, key)
			changed = true
			continue
		}
		index += 2
	}
	return changed
}

func migrateCanonicalNotifyConfigValue(source, document, priorLayers *yaml.Node, path []string) {
	current := legacyYAMLNodeAtPath(document, path)
	if source.Kind == yaml.MappingNode {
		if current != nil && current.Kind != yaml.MappingNode {
			return
		}
		for index := 0; index+1 < len(source.Content); index += 2 {
			childPath := append(append([]string(nil), path...), source.Content[index].Value)
			migrateCanonicalNotifyConfigValue(source.Content[index+1], document, priorLayers, childPath)
		}
		return
	}
	if current == nil {
		parent := ensureLegacyYAMLMapPath(document, path[:len(path)-1])
		if parent != nil {
			setYAMLNode(parent, path[len(path)-1], source)
		}
	}
}

func hasLegacyLogging(document *yaml.Node) bool {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return false
	}
	server := yamlMapNode(document.Content[0], "server")
	return yamlMapNode(server, "logging") != nil
}

func hasLegacySchedules(document *yaml.Node) bool {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return false
	}
	server := yamlMapNode(document.Content[0], "server")
	return yamlMapNode(server, "schedule") != nil
}

func migrateLegacySchedules(document *yaml.Node, filename string, source []byte, canPersist bool, priorLayers *yaml.Node) []string {
	if !hasLegacySchedules(document) {
		return nil
	}
	server := yamlMapNode(document.Content[0], "server")
	legacy := yamlMapNode(server, "schedule")
	schedulerNode := yamlMapNode(document.Content[0], "scheduler")
	if schedulerNode != nil && schedulerNode.Kind != yaml.MappingNode {
		return preserveLegacySchedules(filename, source, canPersist, []string{"scheduler"})
	}
	if schedulerNode == nil {
		serverScheduler := yamlMapNode(server, "scheduler")
		if serverScheduler != nil && serverScheduler.Kind != yaml.MappingNode {
			return preserveLegacySchedules(filename, source, canPersist, []string{"server.scheduler"})
		}
		schedulerNode = ensureYAMLMapValue(document.Content[0], "scheduler")
	}
	if schedulerNode == nil {
		return nil
	}
	if schedulerNode.Kind != yaml.MappingNode {
		return preserveLegacySchedules(filename, source, canPersist, []string{"scheduler"})
	}
	if serverScheduler := yamlMapNode(server, "scheduler"); serverScheduler != nil {
		mergeYAMLNodeMissing(schedulerNode, serverScheduler)
	}
	knownTasks := DefaultSchedulerConfig().Tasks
	invalid := make([]string, 0)
	if legacy.Kind != yaml.MappingNode {
		invalid = append(invalid, "server.schedule")
	} else {
		for index := 0; index+1 < len(legacy.Content); index += 2 {
			id := legacy.Content[index].Value
			value := legacy.Content[index+1]
			if _, ok := knownTasks[id]; !ok || value.Kind != yaml.ScalarNode || value.Tag != "!!str" || strings.TrimSpace(value.Value) == "" {
				invalid = append(invalid, "server.schedule."+id)
				continue
			}
			if _, err := scheduler.ParseSchedule(value.Value); err != nil {
				invalid = append(invalid, "server.schedule."+id)
				continue
			}
			destination := []string{"scheduler", id, "schedule"}
			if legacyYAMLNodeAtPath(document, destination) != nil || legacyYAMLNodeAtPath(priorLayers, destination) != nil {
				continue
			}
			task := yamlMapNode(schedulerNode, id)
			if task == nil {
				task = ensureYAMLMapValue(schedulerNode, id)
			}
			if task.Kind != yaml.MappingNode || yamlMapNode(task, "schedule") != nil {
				continue
			}
			setYAMLNode(task, "schedule", value)
		}
	}
	removeYAMLMapValue(server, "schedule")
	warnings := persistLegacyConfigurationMigration(filename, source, document, canPersist, "server.schedule.{id}")
	if len(invalid) > 0 {
		if canPersist {
			if err := ensureMigrationBackup(filename, source); err != nil {
				warnings = append(warnings, fmt.Sprintf("legacy scheduler values could not be backed up in %s: %v", filename, err))
			}
		}
		warnings = append(warnings, fmt.Sprintf("legacy scheduler values with unknown task IDs or invalid schedules were preserved in %s.bak: %s", filename, strings.Join(invalid, ", ")))
	}
	return warnings
}

func hasLegacySchedulerLogRotation(document *yaml.Node) bool {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return false
	}
	root := document.Content[0]
	scheduler := yamlMapNode(root, "scheduler")
	if scheduler == nil {
		scheduler = yamlMapNode(yamlMapNode(root, "server"), "scheduler")
	}
	return yamlMapNode(scheduler, "log_rotation") != nil
}

func migrateLegacySchedulerLogRotation(document *yaml.Node, filename string, source []byte, canPersist bool, priorLayers *yaml.Node) []string {
	if !hasLegacySchedulerLogRotation(document) {
		return nil
	}
	root := document.Content[0]
	scheduler := yamlMapNode(root, "scheduler")
	if scheduler == nil {
		scheduler = yamlMapNode(yamlMapNode(root, "server"), "scheduler")
	}
	legacy := yamlMapNode(scheduler, "log_rotation")
	if legacy.Kind != yaml.MappingNode {
		return []string{fmt.Sprintf("legacy configuration key %s:scheduler.log_rotation was preserved because it is not a mapping", filename)}
	}
	compress := yamlMapNode(legacy, "compress")
	if compress != nil {
		globalPath := []string{"server", "logs", "defaults", "compress"}
		if legacyYAMLNodeAtPath(document, globalPath) == nil && legacyYAMLNodeAtPath(priorLayers, globalPath) == nil {
			migrateLegacyConfigValue(compress, document, priorLayers, globalPath)
		}
		removeYAMLMapValue(legacy, "compress")
	}
	if len(legacy.Content) == 0 {
		removeYAMLMapValue(scheduler, "log_rotation")
	}
	return persistLegacyConfigurationMigration(filename, source, document, canPersist, "scheduler.log_rotation.compress")
}

func preserveLegacySchedules(filename string, source []byte, canPersist bool, keys []string) []string {
	if canPersist {
		if err := ensureMigrationBackup(filename, source); err != nil {
			return []string{fmt.Sprintf("legacy scheduler values could not be backed up in %s: %v", filename, err)}
		}
	}
	return []string{fmt.Sprintf("legacy scheduler values were preserved in %s.bak because their destination is invalid: %s", filename, strings.Join(keys, ", "))}
}

func migrateLegacyLogging(document *yaml.Node, filename string, source []byte, canPersist bool, priorLayers *yaml.Node) []string {
	if !hasLegacyLogging(document) {
		return nil
	}
	root := document.Content[0]
	server := yamlMapNode(root, "server")
	legacy := yamlMapNode(server, "logging")
	logs := yamlMapNode(server, "logs")
	if legacy.Kind == yaml.MappingNode && (logs == nil || logs.Kind == yaml.MappingNode) {
		for index := 0; index+1 < len(legacy.Content); index += 2 {
			key := legacy.Content[index].Value
			value := legacy.Content[index+1]
			if key == "access_format" {
				migrateLegacyConfigValue(value, document, priorLayers, []string{"server", "logs", "access", "format"})
				continue
			}
			migrateLegacyConfigValue(value, document, priorLayers, []string{"server", "logs", key})
		}
	}
	removeYAMLMapValue(server, "logging")
	return persistLegacyConfigurationMigration(filename, source, document, canPersist, "server.logging.*")
}

func migrateLegacyConfigValue(source *yaml.Node, document *yaml.Node, priorLayers *yaml.Node, path []string) {
	current := legacyYAMLNodeAtPath(document, path)
	prior := legacyYAMLNodeAtPath(priorLayers, path)
	if source.Kind == yaml.MappingNode {
		if current != nil && current.Kind != yaml.MappingNode || prior != nil && prior.Kind != yaml.MappingNode {
			return
		}
		for index := 0; index+1 < len(source.Content); index += 2 {
			childPath := append(append([]string(nil), path...), source.Content[index].Value)
			migrateLegacyConfigValue(source.Content[index+1], document, priorLayers, childPath)
		}
		return
	}
	if current == nil && prior == nil {
		parent := ensureLegacyYAMLMapPath(document, path[:len(path)-1])
		if parent != nil {
			setYAMLNode(parent, path[len(path)-1], source)
		}
	}
}

func hasLegacyServerWeb(document *yaml.Node) bool {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return false
	}
	return yamlMapNode(yamlMapNode(document.Content[0], "server"), "web") != nil
}

func hasLegacyRootDatabase(document *yaml.Node) bool {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return false
	}
	return yamlMapNode(document.Content[0], "database") != nil
}

func hasLegacySecurityAliases(document *yaml.Node) bool {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return false
	}
	root := document.Content[0]
	server := yamlMapNode(root, "server")
	security := yamlMapNode(server, "security")
	web := yamlMapNode(root, "web")
	securityHeaders := yamlMapNode(server, "security_headers")
	return yamlMapNode(security, "hsts") != nil || yamlMapNode(security, "nel") != nil || yamlMapNode(security, "headers") != nil || yamlMapNode(security, "csrf") != nil || yamlMapNode(web, "csrf") != nil || securityHeaders != nil
}

func migrateLegacySecurityAliases(document *yaml.Node, filename string, source []byte, canPersist bool, priorLayers *yaml.Node) []string {
	if !hasLegacySecurityAliases(document) {
		return nil
	}
	changed := false
	for _, mapping := range []struct {
		from []string
		to   []string
	}{
		{from: []string{"server", "security", "hsts"}, to: []string{"web", "hsts"}},
		{from: []string{"server", "security", "nel"}, to: []string{"web", "headers", "nel"}},
		{from: []string{"server", "security", "headers", "clear_site_data"}, to: []string{"web", "headers", "clear_site_data"}},
		{from: []string{"server", "security", "csrf"}, to: []string{"server", "csrf"}},
		{from: []string{"web", "csrf"}, to: []string{"server", "csrf"}},
	} {
		legacy := legacyYAMLNodeAtPath(document, mapping.from)
		if legacy == nil {
			continue
		}
		migrateLegacyConfigValue(legacy, document, priorLayers, mapping.to)
		removeLegacyYAMLPath(document, mapping.from)
		changed = true
	}
	root := document.Content[0]
	server := yamlMapNode(root, "server")
	securityHeaders := yamlMapNode(server, "security_headers")
	if securityHeaders != nil {
		if securityHeaders.Kind == yaml.MappingNode {
			if enabled := yamlMapNode(securityHeaders, "hsts"); enabled != nil {
				migrateLegacyConfigValue(enabled, document, priorLayers, []string{"web", "hsts", "enabled"})
			}
			if maxAge := yamlMapNode(securityHeaders, "hsts_max_age"); maxAge != nil {
				migrateLegacyConfigValue(maxAge, document, priorLayers, []string{"web", "hsts", "max_age_seconds"})
			}
		}
		removeYAMLMapValue(server, "security_headers")
		changed = true
	}
	security := yamlMapNode(server, "security")
	if headers := yamlMapNode(security, "headers"); headers != nil {
		if headers.Kind == yaml.MappingNode {
			for index := 0; index+1 < len(headers.Content); index += 2 {
				if headers.Content[index].Value == "clear_site_data" {
					continue
				}
				removeYAMLMapValue(headers, headers.Content[index].Value)
				index -= 2
			}
		}
		if len(headers.Content) == 0 {
			removeYAMLMapValue(security, "headers")
		}
		changed = true
	}
	if !changed {
		return nil
	}
	return persistLegacyConfigurationMigration(filename, source, document, canPersist, "legacy security aliases")
}

func removeLegacyYAMLPath(root *yaml.Node, path []string) {
	if len(path) == 0 {
		return
	}
	parent := legacyYAMLNodeAtPath(root, path[:len(path)-1])
	removeYAMLMapValue(parent, path[len(path)-1])
	for len(path) > 1 {
		if parent == nil || parent.Kind != yaml.MappingNode || len(parent.Content) != 0 {
			return
		}
		path = path[:len(path)-1]
		grandparent := legacyYAMLNodeAtPath(root, path[:len(path)-1])
		removeYAMLMapValue(grandparent, path[len(path)-1])
		parent = grandparent
	}
}

func hasLegacySEOBrandingAliases(document *yaml.Node) bool {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return false
	}
	root := document.Content[0]
	for _, path := range [][]string{
		{"server", "seo", "default_title"}, {"server", "seo", "default_description"},
		{"server", "seo", "opengraph", "image"}, {"server", "seo", "opengraph", "description"},
		{"server", "seo", "twitter", "site"}, {"server", "seo", "enabled"},
		{"server", "seo", "sitemap", "enabled"}, {"server", "seo", "feed", "enabled"},
		{"server", "branding", "logo_url"}, {"server", "branding", "favicon_url"},
		{"server", "branding", "primary_color"}, {"server", "branding", "footer_text"},
		{"server", "branding", "theme_color"}, {"server", "branding", "source_code_url"},
		{"web", "favicon_url"}, {"web", "ui", "favicon"}, {"web", "ui", "logo"},
		{"web", "footer", "custom_html"},
	} {
		if legacyYAMLNodeAtPath(root, path) != nil {
			return true
		}
	}
	return false
}

func migrateLegacySEOBrandingAliases(document *yaml.Node, filename string, source []byte, canPersist bool, priorLayers *yaml.Node) []string {
	if !hasLegacySEOBrandingAliases(document) {
		return nil
	}
	root := document.Content[0]
	changed := false
	move := func(from, to []string) {
		legacy := legacyYAMLNodeAtPath(root, from)
		if legacy == nil {
			return
		}
		migrateLegacyConfigValue(legacy, document, priorLayers, to)
		removeLegacyYAMLPath(document, from)
		changed = true
	}
	moveBrandingDefault := func(from, to []string) {
		legacy := legacyYAMLNodeAtPath(root, from)
		if legacy == nil {
			return
		}
		current := legacyYAMLNodeAtPath(root, to)
		prior := legacyYAMLNodeAtPath(priorLayers, to)
		if legacyYAMLValueSet(current) || legacyYAMLValueSet(prior) {
			removeLegacyYAMLPath(document, from)
			changed = true
			return
		}
		if current != nil {
			removeLegacyYAMLPath(document, to)
		}
		if legacy.Kind == yaml.ScalarNode {
			if parent := ensureLegacyYAMLMapPath(document, to[:len(to)-1]); parent != nil {
				setYAMLNode(parent, to[len(to)-1], legacy)
			}
		}
		removeLegacyYAMLPath(document, from)
		changed = true
	}
	moveBrandingDefault([]string{"server", "seo", "default_title"}, []string{"server", "branding", "title"})
	moveBrandingDefault([]string{"server", "seo", "default_description"}, []string{"server", "branding", "description"})
	move([]string{"server", "seo", "opengraph", "image"}, []string{"server", "seo", "og_image"})
	move([]string{"server", "seo", "twitter", "site"}, []string{"server", "seo", "twitter_handle"})
	for _, path := range [][]string{
		{"server", "seo", "opengraph", "description"}, {"server", "seo", "enabled"},
		{"server", "seo", "sitemap", "enabled"}, {"server", "seo", "feed", "enabled"},
		{"server", "branding", "theme_color"}, {"server", "branding", "source_code_url"},
	} {
		if legacyYAMLNodeAtPath(root, path) != nil {
			removeLegacyYAMLPath(document, path)
			changed = true
		}
	}
	move([]string{"server", "branding", "logo_url"}, []string{"server", "branding", "logo"})
	move([]string{"server", "branding", "favicon_url"}, []string{"server", "branding", "favicon"})
	move([]string{"server", "branding", "primary_color"}, []string{"web", "ui", "accent"})
	move([]string{"web", "favicon_url"}, []string{"server", "branding", "favicon"})
	move([]string{"web", "ui", "favicon"}, []string{"server", "branding", "favicon"})
	move([]string{"web", "ui", "logo"}, []string{"server", "branding", "logo"})
	for _, entry := range []struct {
		from      []string
		paragraph bool
	}{
		{from: []string{"server", "branding", "footer_text"}, paragraph: true},
		{from: []string{"web", "footer", "custom_html"}},
	} {
		legacy := legacyYAMLNodeAtPath(root, entry.from)
		if legacy == nil {
			continue
		}
		if legacy.Kind != yaml.ScalarNode {
			continue
		}
		target := []string{"server", "branding", "content", "footer"}
		if legacyYAMLNodeAtPath(root, target) == nil && legacyYAMLNodeAtPath(priorLayers, target) == nil {
			body := legacy.Value
			if entry.paragraph {
				body = "<p>" + html.EscapeString(body) + "</p>"
			}
			content := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: "format"},
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: "html"},
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: "body"},
				{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
					{Kind: yaml.ScalarNode, Tag: "!!str", Value: "default"},
					{Kind: yaml.ScalarNode, Tag: "!!str", Value: body},
				}},
			}}
			if parent := ensureLegacyYAMLMapPath(document, target[:len(target)-1]); parent != nil {
				setYAMLNode(parent, target[len(target)-1], content)
			}
		}
		removeLegacyYAMLPath(document, entry.from)
		changed = true
	}
	if !changed {
		return nil
	}
	return persistLegacyConfigurationMigration(filename, source, document, canPersist, "legacy SEO and branding keys")
}

func legacyYAMLValueSet(node *yaml.Node) bool {
	return node != nil && (node.Kind != yaml.ScalarNode || node.Tag != "!!null" && strings.TrimSpace(node.Value) != "")
}

func hasLegacyRemovedSettings(document *yaml.Node) bool {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return false
	}
	root := document.Content[0]
	for _, path := range legacyRemovedSettingPaths() {
		if legacyYAMLNodeAtPath(root, path) != nil {
			return true
		}
	}
	return false
}

func legacyRemovedSettingPaths() [][]string {
	return [][]string{
		{"web", "llms", "enabled"}, {"server", "privacy", "content"}, {"server", "mcp"},
		{"server", "rate_limit", "enabled"}, {"server", "rate_limit", "requests"}, {"server", "rate_limit", "window"},
		{"server", "scheduler", "enabled"}, {"server", "maintenance_mode"},
		{"server", "i18n", "auto_detect"}, {"server", "i18n", "rtl_languages"},
		{"server", "i18n", "show_selector"}, {"server", "i18n", "translations_dir"},
		{"server", "geoip", "enabled"}, {"server", "geoip", "dir"}, {"server", "geoip", "databases"}, {"server", "geoip", "country_mode"},
		{"server", "database", "sqlite"}, {"server", "database", "cache", "enabled"}, {"server", "database", "cache", "offline_mode"},
		{"db", "sqlite"}, {"db", "cache", "enabled"}, {"db", "cache", "offline_mode"},
		{"server", "metrics", "endpoint"}, {"server", "notifications", "email_enabled"},
		{"server", "notifications", "webhook_enabled"}, {"server", "secret_key"},
		{"web", "permissions_policy"}, {"web", "honor_dnt"}, {"web", "robots", "ai_bots"},
	}
}

func migrateLegacyRemovedSettings(document *yaml.Node, filename string, source []byte, canPersist bool) []string {
	if !hasLegacyRemovedSettings(document) {
		return nil
	}
	for _, path := range legacyRemovedSettingPaths() {
		if legacyYAMLNodeAtPath(document, path) != nil {
			removeLegacyYAMLPath(document, path)
		}
	}
	return persistLegacyConfigurationMigration(filename, source, document, canPersist, "removed legacy settings")
}

func hasLegacyDatabaseSections(document *yaml.Node) bool {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return false
	}
	root := document.Content[0]
	return yamlMapNode(yamlMapNode(root, "server"), "database") != nil || yamlMapNode(root, "database") != nil
}

func migrateLegacyDatabaseSections(document *yaml.Node, filename string, source []byte, canPersist bool, priorLayers *yaml.Node) []string {
	_ = priorLayers
	if !hasLegacyDatabaseSections(document) {
		return nil
	}
	root := document.Content[0]
	if canonical := yamlMapNode(root, "db"); canonical != nil && canonical.Kind != yaml.MappingNode {
		return []string{fmt.Sprintf("legacy database settings in %s were ignored because canonical db is invalid", filename)}
	}
	for _, legacy := range []*yaml.Node{yamlMapNode(yamlMapNode(root, "server"), "database"), yamlMapNode(root, "database")} {
		if legacy == nil {
			continue
		}
		if legacy.Kind != yaml.MappingNode {
			continue
		}
		for index := 0; index+1 < len(legacy.Content); index += 2 {
			key, value := legacy.Content[index].Value, legacy.Content[index+1]
			if key == "primary" {
				if value.Kind == yaml.MappingNode {
					for childIndex := 0; childIndex+1 < len(value.Content); childIndex += 2 {
						migrateLegacyConfigValue(value.Content[childIndex+1], document, nil, []string{"db", value.Content[childIndex].Value})
					}
				}
				continue
			}
			if key == "type" {
				key = "driver"
			}
			migrateLegacyConfigValue(value, document, nil, []string{"db", key})
		}
	}
	removeYAMLMapValue(yamlMapNode(root, "server"), "database")
	removeYAMLMapValue(root, "database")
	return persistLegacyConfigurationMigration(filename, source, document, canPersist, "server.database.* and database.*")
}

func migrateLegacyRateLimitSection(document *yaml.Node, filename string, source []byte, canPersist bool) []string {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return nil
	}
	root := document.Content[0]
	server := yamlMapNode(root, "server")
	if server == nil {
		return nil
	}
	changed := false
	canonical := yamlMapNode(root, "limit")
	if canonical == nil {
		canonical = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setYAMLNode(root, "limit", canonical)
	}
	for _, alias := range []string{"rate_limit", "limits"} {
		legacy := yamlMapNode(server, alias)
		if legacy == nil {
			continue
		}
		if legacy.Kind != yaml.MappingNode {
			return []string{fmt.Sprintf("legacy configuration key %s:server.%s was preserved because it is not a mapping", filename, alias)}
		}
		if canonical.Kind != yaml.MappingNode {
			return []string{fmt.Sprintf("legacy configuration key %s:server.%s was preserved because canonical limit is not a mapping", filename, alias)}
		}
		mergeYAMLNodeMissing(canonical, legacy)
		removeYAMLMapValue(server, alias)
		changed = true
	}
	if !changed {
		if len(canonical.Content) == 0 {
			removeYAMLMapValue(root, "limit")
		}
		return nil
	}
	return persistLegacyConfigurationMigration(filename, source, document, canPersist, "server.rate_limit and server.limits")
}

func hasLegacyLokiToken(document *yaml.Node) bool {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return false
	}
	metrics := yamlMapNode(document.Content[0], "metrics")
	loki := yamlMapNode(metrics, "loki")
	token := yamlMapNode(loki, "token")
	return token != nil && token.Kind == yaml.ScalarNode
}

func migrateLegacyLokiToken(configPath, filename string, source []byte, document *yaml.Node, canPersist bool, priorLayers *yaml.Node) []string {
	if !hasLegacyLokiToken(document) {
		return nil
	}
	root := document.Content[0]
	metrics := yamlMapNode(root, "metrics")
	loki := yamlMapNode(metrics, "loki")
	token := yamlMapNode(loki, "token")
	if token.Tag == "!!null" {
		removeYAMLMapValue(loki, "token")
		return persistLegacyConfigurationMigration(filename, source, document, canPersist, "metrics.loki.token")
	}
	if token.Kind != yaml.ScalarNode {
		return []string{fmt.Sprintf("legacy configuration key %s:metrics.loki.token was preserved because it is not a scalar", filename)}
	}
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(secretPath); err != nil {
		return []string{fmt.Sprintf("legacy metrics.loki.token in %s could not be moved to secrets.yml: %v", filename, err)}
	}
	secretData, err := os.ReadFile(secretPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return []string{fmt.Sprintf("legacy metrics.loki.token in %s could not be moved to secrets.yml: %v", filename, err)}
	}
	var secrets yaml.Node
	if len(secretData) > 0 {
		if err := yaml.Unmarshal(secretData, &secrets); err != nil {
			return []string{fmt.Sprintf("legacy metrics.loki.token in %s could not be moved to secrets.yml: %v", filename, err)}
		}
	}
	if len(secrets.Content) == 0 {
		secrets = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	secretRoot := secrets.Content[0]
	secretMetrics := ensureYAMLMapValue(secretRoot, "metrics")
	secretLoki := ensureYAMLMapValue(secretMetrics, "loki")
	secretToken := ensureYAMLMapValue(secretLoki, "token")
	priorToken := legacyLokiPushToken(priorLayers)
	if yamlMapNode(secretToken, "push") == nil && priorToken == nil {
		setYAMLScalar(secretToken, "push", token.Value, "!!str")
		if err := saveYAMLConfig(secretPath, &secrets); err != nil {
			removeYAMLMapValue(loki, "token")
			setYAMLScalar(ensureYAMLMapValue(ensureYAMLMapValue(root, "metrics"), "loki"), "token", token.Value, "!!str")
			return []string{fmt.Sprintf("legacy metrics.loki.token in %s was applied for this start but could not be moved to secrets.yml", filename)}
		}
		if err := os.Chmod(secretPath, 0600); err != nil {
			removeYAMLMapValue(loki, "token")
			setYAMLScalar(ensureYAMLMapValue(ensureYAMLMapValue(root, "metrics"), "loki"), "token", token.Value, "!!str")
			return []string{fmt.Sprintf("legacy metrics.loki.token in %s was applied for this start but could not protect secrets.yml: %v", filename, err)}
		}
	}
	removeYAMLMapValue(loki, "token")
	if len(loki.Content) == 0 {
		removeYAMLMapValue(metrics, "loki")
	}
	if len(metrics.Content) == 0 {
		removeYAMLMapValue(root, "metrics")
	}
	return persistLegacyConfigurationMigration(filename, source, document, canPersist, "metrics.loki.token")
}

func legacyLokiPushToken(document *yaml.Node) *yaml.Node {
	if document == nil {
		return nil
	}
	root := document
	if root.Kind == yaml.DocumentNode {
		if len(root.Content) == 0 {
			return nil
		}
		root = root.Content[0]
	}
	metrics := yamlMapNode(root, "metrics")
	if metrics == nil {
		metrics = yamlMapNode(yamlMapNode(root, "server"), "metrics")
	}
	return yamlMapNode(yamlMapNode(yamlMapNode(metrics, "loki"), "token"), "push")
}

func legacyServerLayoutKeys(document *yaml.Node) map[string]struct{} {
	keys := make(map[string]struct{})
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return keys
	}
	server := yamlMapNode(document.Content[0], "server")
	if server == nil || server.Kind != yaml.MappingNode {
		return keys
	}
	for index := 0; index+1 < len(server.Content); index += 2 {
		if !legacyServerIdentityKey(server.Content[index].Value) {
			keys[server.Content[index].Value] = struct{}{}
		}
	}
	return keys
}

func legacyServerIdentityKey(key string) bool {
	switch key {
	case "address", "port", "https_port", "fqdn", "baseurl", "public_origin", "mode", "api_version", "pid", "daemonize", "admin_path", "token":
		return true
	default:
		return false
	}
}

func migrateLegacyServerLayout(document *yaml.Node, filename string, source []byte, canPersist bool, sourceKeys map[string]struct{}) []string {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return nil
	}
	root := document.Content[0]
	server := yamlMapNode(root, "server")
	if server == nil || server.Kind != yaml.MappingNode {
		return nil
	}
	changed := false
	for index := 0; index+1 < len(server.Content); {
		keyNode, value := server.Content[index], server.Content[index+1]
		key := keyNode.Value
		if _, found := sourceKeys[key]; !found || legacyServerIdentityKey(key) || key == "rate_limit" || key == "limits" || key == "pages" || key == "ssl" && hasLegacyDNSProviderAliases(document) {
			index += 2
			continue
		}
		migrateLegacyServerValue(value, document, []string{"server", key}, []*yaml.Node{keyNode}, []*yaml.Node{value})
		server.Content = append(server.Content[:index], server.Content[index+2:]...)
		changed = true
	}
	if !changed {
		return nil
	}
	if len(server.Content) == 0 {
		removeYAMLMapValue(root, "server")
	}
	return persistLegacyConfigurationMigration(filename, source, document, canPersist, "server.{section}.*")
}

func migrateLegacyServerValue(source, document *yaml.Node, sourcePath []string, sourceKeys, sourceValues []*yaml.Node) {
	if source.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(source.Content); index += 2 {
			childPath := append(append([]string(nil), sourcePath...), source.Content[index].Value)
			childKeys := append(append([]*yaml.Node(nil), sourceKeys...), source.Content[index])
			childValues := append(append([]*yaml.Node(nil), sourceValues...), source.Content[index+1])
			migrateLegacyServerValue(source.Content[index+1], document, childPath, childKeys, childValues)
		}
		preserveLegacyServerKeyComments(document, sourcePath, sourceKeys, sourceValues)
		return
	}
	targetPath := legacyServerTargetPath(sourcePath)
	if len(targetPath) > 0 {
		migrateLegacyConfigValue(source, document, nil, targetPath)
	}
	preserveLegacyServerKeyComments(document, sourcePath, sourceKeys, sourceValues)
}

func preserveLegacyServerKeyComments(document *yaml.Node, sourcePath []string, sourceKeys, sourceValues []*yaml.Node) {
	for index, sourceKey := range sourceKeys {
		prefixLength := len(sourcePath) - len(sourceKeys) + index + 1
		path := legacyServerTargetPath(sourcePath[:prefixLength])
		if len(path) == 0 {
			continue
		}
		targetKey := legacyYAMLKeyAtPath(document, path)
		if targetKey == nil {
			continue
		}
		if targetKey.Line == 0 {
			targetKey.Line = sourceKey.Line
		}
		targetKey.HeadComment = appendYAMLComment(targetKey.HeadComment, sourceKey.HeadComment)
		targetKey.LineComment = appendYAMLComment(targetKey.LineComment, sourceKey.LineComment)
		targetKey.FootComment = appendYAMLComment(targetKey.FootComment, sourceKey.FootComment)
		if index < len(sourceValues) {
			targetKey.HeadComment = appendYAMLComment(targetKey.HeadComment, sourceValues[index].HeadComment)
			targetKey.LineComment = appendYAMLComment(targetKey.LineComment, sourceValues[index].LineComment)
			targetKey.FootComment = appendYAMLComment(targetKey.FootComment, sourceValues[index].FootComment)
		}
	}
}

func appendYAMLComment(existing, incoming string) string {
	if incoming == "" || existing == incoming {
		return existing
	}
	if existing == "" {
		return incoming
	}
	return existing + "\n" + incoming
}

func legacyYAMLKeyAtPath(root *yaml.Node, path []string) *yaml.Node {
	if root != nil && root.Kind == yaml.DocumentNode {
		if len(root.Content) == 0 {
			return nil
		}
		root = root.Content[0]
	}
	for index, part := range path {
		if root == nil || root.Kind != yaml.MappingNode {
			return nil
		}
		for entry := 0; entry+1 < len(root.Content); entry += 2 {
			if root.Content[entry].Value == part {
				if index == len(path)-1 {
					return root.Content[entry]
				}
				root = root.Content[entry+1]
				break
			}
		}
	}
	return nil
}

func legacyServerTargetPath(sourcePath []string) []string {
	if len(sourcePath) < 2 || sourcePath[0] != "server" {
		return nil
	}
	path := append([]string(nil), sourcePath[1:]...)
	if len(path) == 1 && path[0] == "pidfile" {
		return []string{"server", "pid"}
	}
	if len(path) == 1 && path[0] == "admin_path" {
		return []string{"server", "admin_path"}
	}
	if path[0] == "cors" {
		path = append([]string{"web", "cors"}, path[1:]...)
	} else if path[0] == "csrf" {
		path = append([]string{"web", "csrf"}, path[1:]...)
	} else if len(path) == 1 && (path[0] == "title" || path[0] == "description") {
		path = []string{"branding", path[0]}
	} else if len(path) == 2 && path[0] == "admin" && path[1] == "email" {
		path = []string{"contact", "admin", "email"}
	} else if len(path) >= 3 && path[0] == "logs" && path[1] == "loki" {
		path[0] = "metrics"
		switch path[2] {
		case "push_url":
			path[2] = "url"
		case "tenant_id":
			path[2] = "tenant"
		case "auth_bearer_token":
			path = append(path[:2], append([]string{"token", "push"}, path[3:]...)...)
		}
	} else if len(path) >= 4 && path[0] == "metrics" && path[1] == "auth" && path[2] == "tokens" {
		service := path[3]
		tail := append([]string(nil), path[4:]...)
		if service == "loki" {
			path = append([]string{"metrics", "loki", "token", "pull"}, tail...)
		} else {
			path = append([]string{"metrics", service, "token"}, tail...)
		}
	} else if len(path) >= 3 && path[0] == "email" && path[1] == "smtp" {
		field := path[2]
		if field == "password" {
			field = "smtp_password"
		} else {
			field = "smtp_" + field
		}
		path = append([]string{"notify", "email", field}, path[3:]...)
	} else if len(path) >= 2 && path[0] == "email" && (path[1] == "from_name" || path[1] == "from_email") {
		path = append([]string{"notify", "email", path[1]}, path[2:]...)
	} else if len(path) >= 4 && path[0] == "notifications" && path[1] == "email" && path[2] == "smtp" {
		field := path[3]
		if field == "password" {
			field = "smtp_password"
		} else {
			field = "smtp_" + field
		}
		path = append([]string{"notify", "email", field}, path[4:]...)
	} else if len(path) >= 3 && path[0] == "notifications" && path[1] == "email" && (path[2] == "from_name" || path[2] == "from_email") {
		path = append([]string{"notify", "email", path[2]}, path[3:]...)
	} else {
		sections := map[string]string{
			"logs": "log", "logging": "log", "database": "db", "rate_limit": "limit", "limits": "limit",
			"notifications": "notify", "users": "user", "orgs": "org", "pages": "page", "tokens": "token", "trusted_proxies": "proxy",
		}
		if canonical, ok := sections[path[0]]; ok {
			path[0] = canonical
		}
	}
	if len(path) > 1 && path[0] == "log" {
		last := len(path) - 1
		switch path[last] {
		case "format":
			path[last] = "type"
		case "filename":
			path[last] = "file"
		}
	}
	if len(path) > 4 && !legacyLanguageMapPath(path) {
		path = append(append([]string(nil), path[:3]...), strings.Join(path[3:], "_"))
	}
	return path
}

func legacyLanguageMapPath(path []string) bool {
	if len(path) < 2 || path[0] != "branding" {
		return false
	}
	if path[1] == "tagline" || path[1] == "description" {
		return true
	}
	return len(path) >= 5 && path[1] == "content" && path[3] == "body"
}

func migrateLegacyServerWeb(document *yaml.Node, filename string, source []byte, canPersist bool, priorLayers *yaml.Node) []string {
	if !hasLegacyServerWeb(document) {
		return nil
	}
	root := document.Content[0]
	server := yamlMapNode(root, "server")
	legacy := yamlMapNode(server, "web")
	if legacy.Kind != yaml.MappingNode {
		return []string{fmt.Sprintf("legacy configuration key %s:server.web was preserved because it is not a mapping", filename)}
	}
	unknownCookieKeys := make([]string, 0)
	changed := false
	for index := 0; index+1 < len(legacy.Content); index += 2 {
		key := legacy.Content[index].Value
		value := legacy.Content[index+1]
		if key == "cookie_consent" {
			if value.Kind != yaml.MappingNode {
				unknownCookieKeys = append(unknownCookieKeys, "server.web.cookie_consent")
				continue
			}
			for childIndex := 0; childIndex+1 < len(value.Content); childIndex += 2 {
				childKey := value.Content[childIndex].Value
				childValue := value.Content[childIndex+1]
				switch childKey {
				case "message":
					migrateLegacyConfigValue(childValue, document, priorLayers, []string{"server", "privacy", "consent", "message"})
					removeYAMLMapValue(value, childKey)
					changed = true
					childIndex -= 2
				case "policy_url":
					migrateLegacyConfigValue(childValue, document, priorLayers, []string{"server", "privacy", "consent", "policy", "url"})
					removeYAMLMapValue(value, childKey)
					changed = true
					childIndex -= 2
				case "enabled":
					removeYAMLMapValue(value, childKey)
					changed = true
					childIndex -= 2
				default:
					unknownCookieKeys = append(unknownCookieKeys, "server.web.cookie_consent."+childKey)
				}
			}
			if len(value.Content) == 0 {
				removeYAMLMapValue(legacy, key)
				index -= 2
			}
			continue
		}
		migrateLegacyServerValue(value, document, []string{"server", "web", key}, []*yaml.Node{legacy.Content[index]}, []*yaml.Node{value})
		removeYAMLMapValue(legacy, key)
		changed = true
		index -= 2
	}
	if len(legacy.Content) == 0 {
		removeYAMLMapValue(server, "web")
	}
	var warnings []string
	if changed {
		warnings = persistLegacyConfigurationMigration(filename, source, document, canPersist, "server.web.*")
	}
	if len(unknownCookieKeys) > 0 {
		warnings = append(warnings, fmt.Sprintf("unknown legacy cookie-consent settings were preserved in %s: %s", filename, strings.Join(unknownCookieKeys, ", ")))
	}
	return warnings
}

func ensureLegacyYAMLMapPath(root *yaml.Node, path []string) *yaml.Node {
	if root != nil && root.Kind == yaml.DocumentNode {
		if len(root.Content) == 0 {
			return nil
		}
		root = root.Content[0]
	}
	for _, part := range path {
		if root == nil || root.Kind != yaml.MappingNode {
			return nil
		}
		next := yamlMapNode(root, part)
		if next == nil {
			next = ensureYAMLMapValue(root, part)
		}
		if next.Kind != yaml.MappingNode {
			return nil
		}
		root = next
	}
	if root == nil || root.Kind != yaml.MappingNode {
		return nil
	}
	return root
}

func legacyYAMLNodeAtPath(root *yaml.Node, path []string) *yaml.Node {
	if root != nil && root.Kind == yaml.DocumentNode {
		if len(root.Content) == 0 {
			return nil
		}
		root = root.Content[0]
	}
	for _, part := range path {
		root = yamlMapNode(root, part)
		if root == nil {
			return nil
		}
	}
	return root
}

func configSourceMatches(path string, data []byte) bool {
	source, err := os.ReadFile(path)
	return err == nil && bytes.Equal(source, data)
}

func hasLegacyHTTPSPort(document *yaml.Node) bool {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return false
	}
	server := yamlMapNode(document.Content[0], "server")
	return yamlMapNode(server, "https_port") != nil
}

func hasLegacyAdminSettings(document *yaml.Node) bool {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return false
	}
	server := yamlMapNode(document.Content[0], "server")
	admin := yamlMapNode(server, "admin")
	if admin == nil || admin.Kind != yaml.MappingNode {
		return false
	}
	for _, key := range []string{"email", "path", "password", "token", "username", "two_factor"} {
		if yamlMapNode(admin, key) != nil {
			return true
		}
	}
	return false
}

func hasLegacyBrandingLabels(document *yaml.Node) bool {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return false
	}
	server := yamlMapNode(document.Content[0], "server")
	return yamlMapNode(server, "title") != nil || yamlMapNode(server, "description") != nil
}

func hasLegacyDNSProviderAliases(document *yaml.Node) bool {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return false
	}
	server := yamlMapNode(document.Content[0], "server")
	ssl := yamlMapNode(server, "ssl")
	dns01 := yamlMapNode(ssl, "dns01")
	letsEncrypt := yamlMapNode(ssl, "letsencrypt")
	return yamlMapNode(dns01, "provider") != nil || yamlMapNode(letsEncrypt, "provider") != nil
}

func migrateLegacyDNSProviderAliases(document *yaml.Node, filename string, source []byte, canPersist bool, priorLayers *yaml.Node) []string {
	if !hasLegacyDNSProviderAliases(document) {
		return nil
	}
	root := document.Content[0]
	server := yamlMapNode(root, "server")
	ssl := yamlMapNode(server, "ssl")
	dns01 := yamlMapNode(ssl, "dns01")
	letsEncrypt := yamlMapNode(ssl, "letsencrypt")
	legacyDNS01 := yamlMapNode(dns01, "provider")
	legacyLetsEncrypt := yamlMapNode(letsEncrypt, "provider")
	canonical := yamlMapNode(letsEncrypt, "dns_provider")
	priorCanonical := false
	if priorLayers != nil {
		priorServer := yamlMapNode(priorLayers, "server")
		priorSSL := yamlMapNode(priorServer, "ssl")
		priorLetsEncrypt := yamlMapNode(priorSSL, "letsencrypt")
		priorCanonical = yamlMapNode(priorLetsEncrypt, "dns_provider") != nil
	}
	if canonical != nil || priorCanonical {
		removeYAMLMapValue(dns01, "provider")
		removeYAMLMapValue(letsEncrypt, "provider")
	} else {
		if legacyDNS01 != nil && (legacyDNS01.Kind != yaml.ScalarNode || legacyDNS01.Tag != "!!str") || legacyLetsEncrypt != nil && (legacyLetsEncrypt.Kind != yaml.ScalarNode || legacyLetsEncrypt.Tag != "!!str") {
			return preserveLegacyDNSProviderAliases(filename, source, canPersist, "malformed legacy DNS provider alias")
		}
		if legacyDNS01 != nil && legacyLetsEncrypt != nil && legacyDNS01.Value != legacyLetsEncrypt.Value {
			return preserveLegacyDNSProviderAliases(filename, source, canPersist, "conflicting legacy DNS provider aliases were preserved")
		}
		legacy := legacyDNS01
		if legacy == nil {
			legacy = legacyLetsEncrypt
		}
		if legacy != nil {
			if letsEncrypt == nil {
				letsEncrypt = ensureYAMLMapValue(ssl, "letsencrypt")
			}
			if letsEncrypt.Kind != yaml.MappingNode {
				return preserveLegacyDNSProviderAliases(filename, source, canPersist, "invalid server.ssl.letsencrypt mapping")
			}
			letsEncrypt.Content = append(letsEncrypt.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "dns_provider"}, legacy)
			removeYAMLMapValue(dns01, "provider")
			removeYAMLMapValue(letsEncrypt, "provider")
		}
	}
	if dns01 != nil && len(dns01.Content) == 0 {
		removeYAMLMapValue(ssl, "dns01")
	}
	if letsEncrypt != nil && len(letsEncrypt.Content) == 0 {
		removeYAMLMapValue(ssl, "letsencrypt")
	}
	return persistLegacyConfigurationMigration(filename, source, document, canPersist, "server.ssl.dns01.provider/server.ssl.letsencrypt.provider")
}

func preserveLegacyDNSProviderAliases(filename string, source []byte, canPersist bool, reason string) []string {
	warning := fmt.Sprintf("configuration health degraded: %s in %s", reason, filename)
	if canPersist {
		if err := ensureMigrationBackup(filename, source); err != nil {
			warning += "; byte-for-byte backup could not be written"
		}
	}
	return []string{warning}
}

func migrateLegacyHTTPSPort(document *yaml.Node, filename string, source []byte, canPersist bool) []string {
	if document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return nil
	}
	root := document.Content[0]
	server := yamlMapNode(root, "server")
	if server == nil {
		return nil
	}
	legacy := yamlMapNode(server, "https_port")
	if legacy == nil {
		return nil
	}
	if legacy.Kind != yaml.ScalarNode || legacy.Tag != "!!int" {
		removeYAMLMapValue(server, "https_port")
		return persistLegacyConfigurationMigration(filename, source, document, canPersist, "server.https_port")
	}
	httpsPort, err := strconv.Atoi(legacy.Value)
	if err != nil || httpsPort <= 0 || httpsPort > 65535 {
		removeYAMLMapValue(server, "https_port")
		return persistLegacyConfigurationMigration(filename, source, document, canPersist, "server.https_port")
	}
	port := yamlMapNode(server, "port")
	if port != nil && port.Kind == yaml.ScalarNode {
		if httpPort, _, dual, parseErr := ParsePortSpec(port.Value); parseErr == nil && !dual {
			port.Value = fmt.Sprintf("%d,%d", httpPort, httpsPort)
			port.Tag = "!!str"
			port.Style = yaml.DoubleQuotedStyle
		}
	}
	removeYAMLMapValue(server, "https_port")
	return persistLegacyConfigurationMigration(filename, source, document, canPersist, "server.https_port")
}

func migrateLegacyAdminSettings(document *yaml.Node, filename string, source []byte, canPersist bool, priorLayers *yaml.Node) []string {
	if !hasLegacyAdminSettings(document) {
		return nil
	}
	root := document.Content[0]
	server := yamlMapNode(root, "server")
	if server == nil {
		server = ensureYAMLMapValue(root, "server")
	}
	legacyAdmin := yamlMapNode(server, "admin")
	if value := yamlMapNode(legacyAdmin, "email"); value != nil {
		if !hasCanonicalAdministratorValue(priorLayers, "email") {
			contact := yamlMapNode(root, "contact")
			if contact == nil {
				contact = ensureYAMLMapValue(root, "contact")
			}
			if contact.Kind == yaml.MappingNode {
				adminContact := yamlMapNode(contact, "admin")
				if adminContact == nil {
					adminContact = ensureYAMLMapValue(contact, "admin")
				}
				if adminContact.Kind == yaml.MappingNode && yamlMapNode(adminContact, "email") == nil {
					adminContact.Content = append(adminContact.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "email"}, value)
				}
			}
		}
		removeYAMLMapValue(legacyAdmin, "email")
	}
	if value := yamlMapNode(legacyAdmin, "path"); value != nil {
		if yamlMapNode(server, "admin_path") == nil && !hasCanonicalAdministratorValue(priorLayers, "path") {
			server.Content = append(server.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "admin_path"}, value)
		}
		removeYAMLMapValue(legacyAdmin, "path")
	}
	for _, key := range []string{"password", "token", "username", "two_factor"} {
		removeYAMLMapValue(legacyAdmin, key)
	}
	if len(legacyAdmin.Content) == 0 {
		removeYAMLMapValue(server, "admin")
	}
	return persistLegacyConfigurationMigration(filename, source, document, canPersist, "server.admin.*")
}

func hasCanonicalAdministratorValue(document *yaml.Node, field string) bool {
	if document == nil {
		return false
	}
	if document.Kind == yaml.DocumentNode {
		if len(document.Content) == 0 {
			return false
		}
		document = document.Content[0]
	}
	server := yamlMapNode(document, "server")
	if field == "path" {
		return yamlMapNode(server, "admin_path") != nil
	}
	contact := yamlMapNode(document, "contact")
	admin := yamlMapNode(contact, "admin")
	if yamlMapNode(admin, "email") != nil {
		return true
	}
	serverContact := yamlMapNode(yamlMapNode(document, "server"), "contact")
	return yamlMapNode(yamlMapNode(serverContact, "admin"), "email") != nil
}

func migrateLegacyBrandingLabels(document *yaml.Node, filename string, source []byte, canPersist bool, priorLayers *yaml.Node) []string {
	if !hasLegacyBrandingLabels(document) {
		return nil
	}
	root := document.Content[0]
	server := yamlMapNode(root, "server")
	branding := yamlMapNode(root, "branding")
	for _, field := range []string{"title", "description"} {
		legacy := yamlMapNode(server, field)
		if legacy == nil {
			continue
		}
		if !hasCanonicalBrandingValue(priorLayers, field) {
			if branding == nil {
				branding = ensureYAMLMapValue(root, "branding")
			}
			if branding.Kind == yaml.MappingNode && yamlMapNode(branding, field) == nil {
				branding.Content = append(branding.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: field}, legacy)
			}
		}
		removeYAMLMapValue(server, field)
	}
	return persistLegacyConfigurationMigration(filename, source, document, canPersist, "server.title/server.description")
}

func hasCanonicalBrandingValue(document *yaml.Node, field string) bool {
	if document == nil {
		return false
	}
	if document.Kind == yaml.DocumentNode {
		if len(document.Content) == 0 {
			return false
		}
		document = document.Content[0]
	}
	branding := yamlMapNode(document, "branding")
	if yamlMapNode(branding, field) != nil {
		return true
	}
	serverBranding := yamlMapNode(yamlMapNode(document, "server"), "branding")
	return yamlMapNode(serverBranding, field) != nil
}

func persistLegacyConfigurationMigration(filename string, source []byte, document *yaml.Node, canPersist bool, legacyKey string) []string {
	if canPersist {
		if err := ensureMigrationBackup(filename, source); err == nil {
			err = saveYAMLConfig(filename, document)
			if err == nil {
				return nil
			}
		}
	}
	return []string{fmt.Sprintf("legacy configuration key %s:%s was applied for this start but the file could not be rewritten", filename, legacyKey)}
}

func sanitizeInvalidListenPort(document *yaml.Node, filename string, portOverridden, preserveInvalid bool) []string {
	shadowed := portOverridden
	if value, overridden := os.LookupEnv("PORT"); overridden && strings.TrimSpace(value) != "" {
		shadowed = true
	}
	if document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return nil
	}
	server := yamlMapNode(document.Content[0], "server")
	if server == nil {
		return nil
	}
	for index := 0; index+1 < len(server.Content); index += 2 {
		key, value := server.Content[index], server.Content[index+1]
		if key.Value != "port" {
			continue
		}
		if value.Kind == yaml.ScalarNode {
			if _, _, _, err := ParsePortSpec(value.Value); err == nil {
				return nil
			}
		}
		if preserveInvalid && value.Kind != yaml.ScalarNode {
			*value = yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "0", Line: value.Line}
		} else if !preserveInvalid || shadowed {
			removeYAMLMapValue(server, "port")
		}
		if shadowed {
			return nil
		}
		fallback := "lower layer applies"
		if preserveInvalid {
			fallback = "using a random available port"
		}
		return []string{fmt.Sprintf("invalid configuration key %s:%d server.port; %s", filename, key.Line, fallback)}
	}
	return nil
}

func hasLegacyUserConfiguration(document *yaml.Node) bool {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return false
	}
	root := document.Content[0]
	return yamlMapNode(root, "users") != nil || yamlMapNode(yamlMapNode(root, "server"), "users") != nil
}

func hasLegacyAuthTTLs(document *yaml.Node) bool {
	paths := [][]string{
		{"server", "auth", "email_verify_ttl"}, {"auth", "email_verify_ttl"},
		{"server", "auth", "password_reset_ttl"}, {"auth", "password_reset_ttl"},
	}
	for _, path := range paths {
		if legacyYAMLNodeAtPath(document, path) != nil {
			return true
		}
	}
	return false
}

func migrateLegacyAuthTTLs(document *yaml.Node, filename string, source []byte, canPersist bool, priorLayers *yaml.Node) []string {
	if !hasLegacyAuthTTLs(document) {
		return nil
	}
	for _, mapping := range []struct {
		from []string
		to   []string
	}{
		{from: []string{"server", "auth", "email_verify_ttl"}, to: []string{"user", "registration", "email_verify_ttl"}},
		{from: []string{"auth", "email_verify_ttl"}, to: []string{"user", "registration", "email_verify_ttl"}},
		{from: []string{"server", "auth", "password_reset_ttl"}, to: []string{"user", "password_reset_ttl"}},
		{from: []string{"auth", "password_reset_ttl"}, to: []string{"user", "password_reset_ttl"}},
	} {
		legacy := legacyYAMLNodeAtPath(document, mapping.from)
		if legacy == nil {
			continue
		}
		migrateLegacyConfigValue(legacy, document, priorLayers, mapping.to)
		removeLegacyYAMLPath(document, mapping.from)
	}
	return persistLegacyConfigurationMigration(filename, source, document, canPersist, "legacy authentication TTL settings")
}

func migrateLegacyUserConfiguration(document *yaml.Node, filename string, source []byte, canPersist bool, priorLayers *yaml.Node) []string {
	if !hasLegacyUserConfiguration(document) {
		return nil
	}
	root := document.Content[0]
	server := yamlMapNode(root, "server")
	legacySections := []struct {
		parent *yaml.Node
		key    string
		name   string
	}{
		{parent: root, key: "users", name: "users"},
		{parent: server, key: "users", name: "server.users"},
	}
	changed := false
	for _, legacy := range legacySections {
		value := yamlMapNode(legacy.parent, legacy.key)
		if value == nil {
			continue
		}
		if value.Kind != yaml.MappingNode {
			return []string{fmt.Sprintf("legacy configuration section %s:%s has an invalid shape and was preserved", filename, legacy.name)}
		}
		migrateLegacyConfigValue(value, document, priorLayers, []string{"user"})
		removeYAMLMapValue(legacy.parent, legacy.key)
		changed = true
	}
	if !changed {
		return nil
	}
	return persistLegacyConfigurationMigration(filename, source, document, canPersist, "users/server.users")
}

func unknownConfigurationWarnings(node *yaml.Node, filename string) []string {
	return unknownConfigWarnings(node, reflect.TypeOf(Config{}), filename, "", false)
}

func sanitizeTypedConfigValues(node *yaml.Node, configType reflect.Type, filename, prefix string) []string {
	for configType.Kind() == reflect.Pointer {
		configType = configType.Elem()
	}
	if node.Kind == yaml.DocumentNode {
		var warnings []string
		for _, child := range node.Content {
			warnings = append(warnings, sanitizeTypedConfigValues(child, configType, filename, prefix)...)
		}
		return warnings
	}
	if configType.Kind() == reflect.Map && node.Kind == yaml.MappingNode {
		var warnings []string
		retained := node.Content[:0]
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			fullKey := joinConfigKey(prefix, key.Value)
			if value.Tag != "!!null" && !validConfigurationNode(value, configType.Elem()) {
				warnings = append(warnings, fmt.Sprintf("invalid configuration key %s:%d %s; lower layer applies", filename, key.Line, fullKey))
				continue
			}
			retained = append(retained, key, value)
			warnings = append(warnings, sanitizeTypedConfigValues(value, configType.Elem(), filename, fullKey)...)
		}
		node.Content = retained
		return warnings
	}
	if configType.Kind() != reflect.Struct || node.Kind != yaml.MappingNode {
		return nil
	}
	fields := make(map[string]reflect.Type, configType.NumField())
	for index := 0; index < configType.NumField(); index++ {
		field := configType.Field(index)
		if field.PkgPath != "" {
			continue
		}
		tag := strings.Split(field.Tag.Get("yaml"), ",")[0]
		if tag == "-" {
			continue
		}
		if tag == "" {
			tag = strings.ToLower(field.Name[:1]) + field.Name[1:]
		}
		fields[tag] = field.Type
	}
	var warnings []string
	retained := node.Content[:0]
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		fullKey := joinConfigKey(prefix, key.Value)
		if prefix == "" && key.Value == "auth" {
			if value.Tag != "!!null" && value.Kind != yaml.MappingNode {
				warnings = append(warnings, fmt.Sprintf("invalid configuration key %s:%d auth; lower layer applies", filename, key.Line))
				continue
			}
			warnings = append(warnings, sanitizeCanonicalAuthValues(value, filename)...)
			retained = append(retained, key, value)
			continue
		}
		fieldType, ok := fields[key.Value]
		if !ok && prefix == "" {
			if key.Value == "db" {
				fieldType, ok = reflect.TypeOf(DatabaseConfig{}), true
			} else if key.Value == "scheduler" {
				fieldType, ok = reflect.TypeOf(SchedulerConfig{}), true
			} else if serverField, exists := canonicalServerSections()[key.Value]; exists {
				serverType := reflect.TypeOf(ServerConfig{})
				for fieldIndex := 0; fieldIndex < serverType.NumField(); fieldIndex++ {
					field := serverType.Field(fieldIndex)
					if strings.Split(field.Tag.Get("yaml"), ",")[0] == serverField {
						fieldType, ok = field.Type, true
						break
					}
				}
			}
		}
		if prefix == "scheduler" && key.Value != "timezone" && key.Value != "catch_up_window" {
			if _, known := DefaultSchedulerConfig().Tasks[key.Value]; !known {
				retained = append(retained, key, value)
				continue
			}
			fieldType, ok = reflect.TypeOf(SchedulerTaskConfig{}), true
		}
		if ok && fullKey != "server.port" && !validConfigurationNode(value, fieldType) {
			warnings = append(warnings, fmt.Sprintf("invalid configuration key %s:%d %s; lower layer applies", filename, key.Line, fullKey))
			continue
		}
		retained = append(retained, key, value)
		if ok && value.Tag != "!!null" {
			warnings = append(warnings, sanitizeTypedConfigValues(value, fieldType, filename, fullKey)...)
		}
	}
	node.Content = retained
	return warnings
}

func canonicalAuthFieldType(key string) (reflect.Type, bool) {
	if key == "partial_session_ttl" {
		return reflect.TypeOf(""), true
	}
	configType := reflect.TypeOf(ExternalAuthConfig{})
	for index := 0; index < configType.NumField(); index++ {
		field := configType.Field(index)
		if strings.Split(field.Tag.Get("yaml"), ",")[0] == key {
			return field.Type, true
		}
	}
	return nil, false
}

func sanitizeCanonicalAuthValues(node *yaml.Node, filename string) []string {
	if node.Kind != yaml.MappingNode {
		return nil
	}
	var warnings []string
	retained := node.Content[:0]
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		fieldType, ok := canonicalAuthFieldType(key.Value)
		if !ok {
			retained = append(retained, key, value)
			continue
		}
		fullKey := "auth." + key.Value
		if value.Tag != "!!null" && !validConfigurationNode(value, fieldType) {
			warnings = append(warnings, fmt.Sprintf("invalid configuration key %s:%d %s; lower layer applies", filename, key.Line, fullKey))
			continue
		}
		retained = append(retained, key, value)
		if value.Tag != "!!null" {
			warnings = append(warnings, sanitizeTypedConfigValues(value, fieldType, filename, fullKey)...)
		}
	}
	node.Content = retained
	return warnings
}

func validConfigurationNode(node *yaml.Node, valueType reflect.Type) bool {
	for valueType.Kind() == reflect.Pointer {
		valueType = valueType.Elem()
	}
	if node.Tag == "!!null" || valueType.Kind() == reflect.Interface {
		return true
	}
	switch valueType.Kind() {
	case reflect.Struct:
		if node.Kind == yaml.MappingNode {
			return true
		}
		return reflect.PointerTo(valueType).Implements(reflect.TypeOf((*yaml.Unmarshaler)(nil)).Elem()) && node.Decode(reflect.New(valueType).Interface()) == nil
	case reflect.Map:
		return node.Kind == yaml.MappingNode
	case reflect.Slice, reflect.Array:
		if node.Kind != yaml.SequenceNode {
			return false
		}
		for _, child := range node.Content {
			if !validConfigurationNode(child, valueType.Elem()) {
				return false
			}
		}
		return true
	case reflect.Bool:
		return node.Kind == yaml.ScalarNode
	case reflect.String:
		return node.Kind == yaml.ScalarNode
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		return node.Kind == yaml.ScalarNode && node.Decode(reflect.New(valueType).Interface()) == nil
	default:
		return true
	}
}

func unknownSecretConfigurationWarnings(node *yaml.Node, filename string) []string {
	return unknownConfigWarnings(node, reflect.TypeOf(Config{}), filename, "", true)
}

func sanitizeBaseNullKeys(node *yaml.Node, filename, prefix string) []string {
	if node.Kind == yaml.DocumentNode {
		var warnings []string
		for _, child := range node.Content {
			warnings = append(warnings, sanitizeBaseNullKeys(child, filename, prefix)...)
		}
		return warnings
	}
	if node.Kind != yaml.MappingNode {
		return nil
	}
	var warnings []string
	retained := node.Content[:0]
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		fullKey := joinConfigKey(prefix, key.Value)
		if value.Tag == "!!null" {
			warnings = append(warnings, fmt.Sprintf("invalid configuration key %s:%d %s: explicit null; using default", filename, key.Line, fullKey))
			continue
		}
		retained = append(retained, key, value)
		warnings = append(warnings, sanitizeBaseNullKeys(value, filename, fullKey)...)
	}
	node.Content = retained
	return warnings
}

func reportNullConfigKeys(node *yaml.Node, filename, prefix string) []string {
	if node.Kind == yaml.DocumentNode {
		var warnings []string
		for _, child := range node.Content {
			warnings = append(warnings, reportNullConfigKeys(child, filename, prefix)...)
		}
		return warnings
	}
	if node.Kind != yaml.MappingNode {
		return nil
	}
	counts := make(map[string]int, len(node.Content)/2)
	for index := 0; index+1 < len(node.Content); index += 2 {
		counts[node.Content[index].Value]++
	}
	var warnings []string
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		fullKey := joinConfigKey(prefix, key.Value)
		if value.Tag == "!!null" && counts[key.Value] == 1 {
			warnings = append(warnings, fmt.Sprintf("invalid configuration key %s:%d %s: explicit null; using default", filename, key.Line, fullKey))
		}
		warnings = append(warnings, reportNullConfigKeys(value, filename, fullKey)...)
	}
	return warnings
}

func unknownConfigWarnings(node *yaml.Node, configType reflect.Type, filename, prefix string, secretsFile bool) []string {
	for configType.Kind() == reflect.Pointer {
		configType = configType.Elem()
	}
	switch node.Kind {
	case yaml.DocumentNode:
		var warnings []string
		for _, child := range node.Content {
			warnings = append(warnings, unknownConfigWarnings(child, configType, filename, prefix, secretsFile)...)
		}
		return warnings
	case yaml.SequenceNode:
		if configType.Kind() != reflect.Slice && configType.Kind() != reflect.Array {
			return nil
		}
		var warnings []string
		for _, child := range node.Content {
			warnings = append(warnings, unknownConfigWarnings(child, configType.Elem(), filename, prefix, secretsFile)...)
		}
		return warnings
	case yaml.MappingNode:
		if configType.Kind() == reflect.Map {
			var warnings []string
			for index := 0; index+1 < len(node.Content); index += 2 {
				key, value := node.Content[index], node.Content[index+1]
				fullKey := joinConfigKey(prefix, key.Value)
				warnings = append(warnings, unknownConfigWarnings(value, configType.Elem(), filename, fullKey, secretsFile)...)
			}
			return warnings
		}
		if configType.Kind() != reflect.Struct {
			return nil
		}
		fields := make(map[string]reflect.Type, configType.NumField())
		for index := 0; index < configType.NumField(); index++ {
			field := configType.Field(index)
			if field.PkgPath != "" {
				continue
			}
			tag := strings.Split(field.Tag.Get("yaml"), ",")[0]
			if tag == "-" {
				continue
			}
			if tag == "" {
				tag = strings.ToLower(field.Name[:1]) + field.Name[1:]
			}
			fields[tag] = field.Type
		}
		if prefix == "log" {
			fields["syslog"] = reflect.TypeOf(SyslogLogConfig{})
			fields["custom"] = reflect.TypeOf("")
			fields["rotate"] = reflect.TypeOf("")
			fields["keep"] = reflect.TypeOf("")
			fields["compress"] = reflect.TypeOf(false)
		}
		if prefix == "" {
			fields["limit"] = reflect.TypeOf(map[string]any{})
		}
		if strings.HasPrefix(prefix, "log.") {
			fields["type"] = reflect.TypeOf("")
			fields["file"] = reflect.TypeOf("")
		}
		if prefix == "notify.email" {
			fields["smtp_host"] = reflect.TypeOf("")
			fields["smtp_port"] = reflect.TypeOf(int(0))
			fields["smtp_username"] = reflect.TypeOf("")
			fields["smtp_password"] = reflect.TypeOf("")
			fields["smtp_tls"] = reflect.TypeOf("")
			fields["from_name"] = reflect.TypeOf("")
			fields["from_email"] = reflect.TypeOf("")
		}
		if prefix == "metrics" {
			fields["allow_unauthenticated"] = reflect.TypeOf(false)
			tokenConfig := reflect.TypeOf(struct {
				Token string `yaml:"token"`
			}{})
			fields["prometheus"] = tokenConfig
			fields["grafana"] = tokenConfig
			fields["loki"] = reflect.TypeOf(struct {
				MaxEntries  int               `yaml:"max_entries"`
				MaxAge      string            `yaml:"max_age"`
				Enabled     bool              `yaml:"enabled"`
				Debug       bool              `yaml:"debug"`
				URL         string            `yaml:"url"`
				Tenant      string            `yaml:"tenant"`
				Token       map[string]string `yaml:"token"`
				Username    string            `yaml:"username"`
				Password    string            `yaml:"password"`
				Environment string            `yaml:"environment"`
				Labels      map[string]string `yaml:"labels"`
				BatchSize   int               `yaml:"batch_size"`
				Flush       string            `yaml:"flush_interval"`
				Queue       int               `yaml:"queue_capacity"`
			}{})
		}
		var warnings []string
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			fullKey := joinConfigKey(prefix, key.Value)
			if secretsFile && fullKey == "db" {
				warnings = append(warnings, unknownSecretSubtreeWarnings(value, filename, fullKey)...)
				continue
			}
			if fullKey == "db" {
				warnings = append(warnings, unknownConfigWarnings(value, reflect.TypeOf(DatabaseConfig{}), filename, fullKey, secretsFile)...)
				continue
			}
			if prefix == "" && key.Value == "auth" {
				if secretsFile {
					warnings = append(warnings, unknownSecretSubtreeWarnings(value, filename, fullKey)...)
				} else {
					warnings = append(warnings, unknownCanonicalAuthWarnings(value, filename)...)
				}
				continue
			}
			fieldType, ok := fields[key.Value]
			if prefix == "scheduler" && key.Value != "timezone" && key.Value != "catch_up_window" {
				if _, known := DefaultSchedulerConfig().Tasks[key.Value]; !known {
					warnings = append(warnings, fmt.Sprintf("unknown configuration key %s:%d %s; ignoring", filename, key.Line, fullKey))
					continue
				}
				fieldType, ok = reflect.TypeOf(SchedulerTaskConfig{}), true
			}
			if !ok && prefix == "" {
				if key.Value == "scheduler" {
					fieldType, ok = reflect.TypeOf(SchedulerConfig{}), true
				} else if serverField, exists := canonicalServerSections()[key.Value]; exists {
					serverType := reflect.TypeOf(ServerConfig{})
					for fieldIndex := 0; fieldIndex < serverType.NumField(); fieldIndex++ {
						field := serverType.Field(fieldIndex)
						if strings.Split(field.Tag.Get("yaml"), ",")[0] == serverField {
							fieldType, ok = field.Type, true
							break
						}
					}
					if secretsFile {
						warnings = append(warnings, unknownSecretSubtreeWarnings(value, filename, fullKey)...)
						continue
					}
				}
			}
			if !ok {
				if fullKey == "server.schedule" || fullKey == "server.web" || fullKey == "database" {
					continue
				}
				if fullKey == "server.ssl.dns01" {
					if value.Kind != yaml.MappingNode {
						warnings = append(warnings, fmt.Sprintf("unknown configuration key %s:%d %s; ignoring", filename, key.Line, fullKey))
						continue
					}
					for childIndex := 0; childIndex+1 < len(value.Content); childIndex += 2 {
						childKey := value.Content[childIndex]
						if childKey.Value != "provider" && childKey.Value != "credentials_encrypted" {
							warnings = append(warnings, fmt.Sprintf("unknown configuration key %s:%d %s; ignoring", filename, childKey.Line, joinConfigKey(fullKey, childKey.Value)))
						}
					}
					continue
				}
				if fullKey == "server.ssl.letsencrypt.provider" || fullKey == "server.ssl.letsencrypt.credentials_encrypted" {
					continue
				}
				if isLegacyAppSecretPath(fullKey) {
					continue
				}
				if fullKey == "server.token" {
					continue
				}
				if secretsFile && knownSecretPathOrPrefix(fullKey) {
					if knownSecretPath(fullKey) {
						continue
					}
					warnings = append(warnings, unknownSecretSubtreeWarnings(value, filename, fullKey)...)
					continue
				}
				warnings = append(warnings, fmt.Sprintf("unknown configuration key %s:%d %s; ignoring", filename, key.Line, fullKey))
				continue
			}
			warnings = append(warnings, unknownConfigWarnings(value, fieldType, filename, fullKey, secretsFile)...)
		}
		return warnings
	}
	return nil
}

func unknownCanonicalAuthWarnings(node *yaml.Node, filename string) []string {
	if node.Kind != yaml.MappingNode {
		return nil
	}
	var warnings []string
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		fieldType, ok := canonicalAuthFieldType(key.Value)
		if !ok {
			warnings = append(warnings, fmt.Sprintf("unknown configuration key %s:%d auth.%s; ignoring", filename, key.Line, key.Value))
			continue
		}
		warnings = append(warnings, unknownConfigWarnings(value, fieldType, filename, "auth."+key.Value, false)...)
	}
	return warnings
}

func isLegacyAppSecretPath(path string) bool {
	for _, field := range legacyAppSecretFields {
		if path == "server.security."+field.key {
			return true
		}
	}
	return false
}

func knownSecretPath(path string) bool {
	switch path {
	case "server.token",
		"security.encryption_key",
		"security.encryption_key_version",
		"server.security.encryption_key",
		"server.security.encryption_key_version",
		"server.notifications.email.smtp.password",
		"server.email.smtp.password",
		"notify.email.smtp_password",
		"cache.password",
		"cache.url",
		"server.cache.password",
		"server.builds.egress_proxy_token",
		"db.password",
		"db.token",
		"db.url",
		"ssl.letsencrypt.dns_credentials",
		"server.cache.url",
		"server.pages.contact.captcha_secret_key",
		"server.ssl.letsencrypt.dns_credentials",
		"data.cve.api_key",
		"backup.encryption_password",
		"server.backup.encryption_password",
		"auth.oidc.providers.client_secret",
		"auth.ldap.providers.bind_password",
		"auth.saml.providers.sp_private_key_pem",
		"server.auth.oidc.providers.client_secret",
		"server.auth.ldap.providers.bind_password",
		"server.auth.saml.providers.sp_private_key_pem":
		return true
	}
	parts := strings.Split(path, ".")
	if len(parts) == 3 && parts[0] == "metrics" {
		if parts[1] == "prometheus" || parts[1] == "grafana" {
			return parts[2] == "token"
		}
	}
	if len(parts) == 4 && parts[0] == "metrics" && parts[1] == "loki" && parts[2] == "token" {
		return parts[3] == "push" || parts[3] == "pull"
	}
	if len(parts) == 3 && parts[0] == "metrics" && parts[1] == "loki" {
		return parts[2] == "username" || parts[2] == "password"
	}
	if len(parts) == 4 && parts[0] == "contact" && parts[1] != "" && parts[2] == "webhooks" {
		name := parts[3]
		return name == "telegram" || name == "discord" || name == "slack" || name == "generic" || strings.HasSuffix(name, "_secret")
	}
	if len(parts) == 5 && parts[0] == "auth" && parts[1] == "oidc" && parts[2] == "providers" {
		return parts[4] == "client_secret" || parts[4] == "name"
	}
	if len(parts) == 5 && parts[0] == "auth" && parts[1] == "ldap" && parts[2] == "providers" {
		return parts[4] == "bind_password" || parts[4] == "name"
	}
	if len(parts) == 5 && parts[0] == "auth" && parts[1] == "saml" && parts[2] == "providers" {
		return parts[4] == "sp_private_key_pem" || parts[4] == "name"
	}
	if len(parts) == 5 && parts[0] == "server" && parts[1] == "metrics" && parts[2] == "auth" && parts[3] == "tokens" {
		return parts[4] == "prometheus" || parts[4] == "grafana" || parts[4] == "loki"
	}
	if len(parts) == 6 && parts[0] == "server" && parts[1] == "logs" && parts[2] == "remote" && parts[3] == "loki" && parts[4] == "auth" {
		return parts[5] == "bearer_token" || parts[5] == "username" || parts[5] == "password"
	}
	if len(parts) == 5 && parts[0] == "server" && parts[1] == "contact" && parts[3] == "webhooks" {
		role := parts[2]
		if role != "admin" && role != "security" && role != "abuse" && role != "general" {
			return false
		}
		name := parts[4]
		return name == "telegram" || name == "discord" || name == "slack" || name == "generic" || strings.HasSuffix(name, "_secret")
	}
	return false
}

func knownSecretPathOrPrefix(path string) bool {
	if knownSecretPath(path) {
		return true
	}
	for _, candidate := range []string{
		"data.cve.api_key",
		"security.encryption_key",
		"security.encryption_key_version",
		"server.token",
		"server.security.encryption_key",
		"server.security.encryption_key_version",
		"server.notifications.email.smtp.password",
		"server.email.smtp.password",
		"notify.email.smtp_password",
		"cache.password",
		"cache.url",
		"server.cache.password",
		"server.builds.egress_proxy_token",
		"db",
		"db.password",
		"db.token",
		"db.url",
		"ssl.letsencrypt.dns_credentials",
		"server.cache.url",
		"server.pages.contact.captcha_secret_key",
		"server.ssl.letsencrypt.dns_credentials",
		"server.backup.encryption_password",
		"backup.encryption_password",
		"auth.oidc.providers.client_secret",
		"auth.ldap.providers.bind_password",
		"auth.saml.providers.sp_private_key_pem",
		"metrics.prometheus.token",
		"metrics.grafana.token",
		"metrics.loki.token.push",
		"metrics.loki.token.pull",
		"metrics.loki.username",
		"metrics.loki.password",
		"contact.admin.webhooks.telegram_secret",
		"contact.security.webhooks.discord_secret",
		"contact.abuse.webhooks.slack_secret",
		"contact.general.webhooks.generic_secret",
		"server.auth.oidc.providers.client_secret",
		"server.auth.ldap.providers.bind_password",
		"server.auth.saml.providers.sp_private_key_pem",
		"server.metrics.auth.tokens.prometheus",
		"server.metrics.auth.tokens.grafana",
		"server.metrics.auth.tokens.loki",
		"server.logs.remote.loki.auth.bearer_token",
		"server.logs.remote.loki.auth.username",
		"server.logs.remote.loki.auth.password",
	} {
		if strings.HasPrefix(candidate, path+".") {
			return true
		}
	}
	parts := strings.Split(path, ".")
	if len(parts) == 4 && parts[0] == "auth" && parts[2] == "providers" && (parts[1] == "oidc" || parts[1] == "ldap" || parts[1] == "saml") {
		return true
	}
	if len(parts) <= 4 && strings.Join(parts[:min(len(parts), 4)], ".") == "server.contact" {
		return true
	}
	if len(parts) <= 4 && strings.Join(parts[:min(len(parts), 4)], ".") == "server.metrics.auth.tokens" {
		return true
	}
	return false
}

func unknownSecretSubtreeWarnings(node *yaml.Node, filename, prefix string) []string {
	if node.Kind == yaml.SequenceNode {
		var warnings []string
		for _, child := range node.Content {
			childPrefix := prefix
			if child.Kind == yaml.MappingNode {
				if name := yamlMapValue(child, "name"); name != "" {
					childPrefix = joinConfigKey(prefix, name)
				}
			}
			warnings = append(warnings, unknownSecretSubtreeWarnings(child, filename, childPrefix)...)
		}
		return warnings
	}
	if node.Kind != yaml.MappingNode {
		return []string{fmt.Sprintf("unknown configuration key %s:%d %s; ignoring", filename, node.Line, prefix)}
	}
	var warnings []string
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		fullKey := joinConfigKey(prefix, key.Value)
		if knownSecretPath(fullKey) {
			continue
		}
		if knownSecretPathOrPrefix(fullKey) {
			warnings = append(warnings, unknownSecretSubtreeWarnings(value, filename, fullKey)...)
			continue
		}
		warnings = append(warnings, fmt.Sprintf("unknown configuration key %s:%d %s; ignoring", filename, key.Line, fullKey))
	}
	return warnings
}

func joinConfigKey(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

func removeDuplicateConfigKeys(node *yaml.Node, filename, prefix string, resetToDefault bool) []string {
	if node.Kind == yaml.DocumentNode {
		var warnings []string
		for _, child := range node.Content {
			warnings = append(warnings, removeDuplicateConfigKeys(child, filename, prefix, resetToDefault)...)
		}
		return warnings
	}
	if node.Kind == yaml.SequenceNode {
		var warnings []string
		for _, child := range node.Content {
			warnings = append(warnings, removeDuplicateConfigKeys(child, filename, prefix, resetToDefault)...)
		}
		return warnings
	}
	if node.Kind != yaml.MappingNode {
		return nil
	}
	counts := make(map[string]int, len(node.Content)/2)
	lines := make(map[string]int, len(node.Content)/2)
	for index := 0; index+1 < len(node.Content); index += 2 {
		key := node.Content[index]
		counts[key.Value]++
		lines[key.Value] = key.Line
	}
	duplicates := make(map[string]bool)
	var warnings []string
	for index := 0; index+1 < len(node.Content); index += 2 {
		key := node.Content[index]
		if counts[key.Value] < 2 || duplicates[key.Value] {
			continue
		}
		duplicates[key.Value] = true
		fullKey := key.Value
		if prefix != "" {
			fullKey = prefix + "." + key.Value
		}
		warnings = append(warnings, fmt.Sprintf("invalid configuration key %s:%d %s: duplicate key; using default", filename, lines[key.Value], fullKey))
	}
	retained := node.Content[:0]
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		if duplicates[key.Value] {
			if resetToDefault && index == firstDuplicateKeyIndex(node.Content, key.Value) {
				retained = append(retained, key, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null", Line: key.Line})
			}
			continue
		}
		retained = append(retained, key, value)
		fullKey := key.Value
		if prefix != "" {
			fullKey = prefix + "." + key.Value
		}
		warnings = append(warnings, removeDuplicateConfigKeys(value, filename, fullKey, resetToDefault)...)
	}
	node.Content = retained
	return warnings
}

func firstDuplicateKeyIndex(content []*yaml.Node, name string) int {
	for index := 0; index+1 < len(content); index += 2 {
		if content[index].Value == name {
			return index
		}
	}
	return -1
}

func rejectDuplicateYAMLKeys(node *yaml.Node) error {
	if node.Kind == yaml.MappingNode {
		seen := make(map[string]bool, len(node.Content)/2)
		for index := 0; index+1 < len(node.Content); index += 2 {
			key := node.Content[index]
			if seen[key.Value] {
				return fmt.Errorf("duplicate key %q at line %d", key.Value, key.Line)
			}
			seen[key.Value] = true
		}
	}
	for _, child := range node.Content {
		if err := rejectDuplicateYAMLKeys(child); err != nil {
			return err
		}
	}
	return nil
}

func mergeYAMLNode(destination, source *yaml.Node) {
	if destination.Kind != yaml.MappingNode || source.Kind != yaml.MappingNode {
		*destination = *source
		return
	}
	for index := 0; index+1 < len(source.Content); index += 2 {
		key, value := source.Content[index], source.Content[index+1]
		found := -1
		for current := 0; current+1 < len(destination.Content); current += 2 {
			if destination.Content[current].Value == key.Value {
				found = current
				break
			}
		}
		if value.Tag == "!!null" {
			if found >= 0 {
				destination.Content = append(destination.Content[:found], destination.Content[found+2:]...)
			}
			continue
		}
		if found < 0 {
			destination.Content = append(destination.Content, key, value)
			continue
		}
		mergeYAMLNode(destination.Content[found+1], value)
	}
}
