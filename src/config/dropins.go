package config

import (
	"bytes"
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
	baseHasLegacyKeys := hasLegacyHTTPSPort(&merged) || hasLegacyAdminSettings(&merged) || hasLegacyBrandingLabels(&merged) || hasLegacyDNSProviderAliases(&merged) || hasLegacyLogging(&merged) || hasLegacySchedules(&merged) || hasLegacyServerWeb(&merged) || hasLegacyRootDatabase(&merged) || hasLegacySecurityAliases(&merged) || hasLegacySEOBrandingAliases(&merged) || hasLegacyRemovedSettings(&merged)
	warnings = append(warnings, removeDuplicateConfigKeys(&merged, configPath, "", false)...)
	warnings = append(warnings, sanitizeBaseNullKeys(&merged, configPath, "")...)
	warnings = append(warnings, migrateLegacyHTTPSPort(&merged, configPath, base, configSourceMatches(configPath, base))...)
	warnings = append(warnings, migrateLegacyAdminSettings(&merged, configPath, base, configSourceMatches(configPath, base), nil)...)
	warnings = append(warnings, migrateLegacyBrandingLabels(&merged, configPath, base, configSourceMatches(configPath, base), nil)...)
	warnings = append(warnings, migrateLegacyDNSProviderAliases(&merged, configPath, base, configSourceMatches(configPath, base), nil)...)
	warnings = append(warnings, migrateLegacyLogging(&merged, configPath, base, configSourceMatches(configPath, base), nil)...)
	warnings = append(warnings, migrateLegacySchedules(&merged, configPath, base, configSourceMatches(configPath, base), nil)...)
	warnings = append(warnings, migrateLegacyServerWeb(&merged, configPath, base, configSourceMatches(configPath, base), nil)...)
	warnings = append(warnings, migrateLegacyRootDatabase(&merged, configPath, base, configSourceMatches(configPath, base), nil)...)
	warnings = append(warnings, migrateLegacySecurityAliases(&merged, configPath, base, configSourceMatches(configPath, base), nil)...)
	warnings = append(warnings, migrateLegacySEOBrandingAliases(&merged, configPath, base, configSourceMatches(configPath, base), nil)...)
	warnings = append(warnings, migrateLegacyRemovedSettings(&merged, configPath, base, configSourceMatches(configPath, base))...)
	warnings = append(warnings, moveLegacyRootConfigKeys(merged.Content[0], configPath)...)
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
		warnings = append(warnings, reportNullConfigKeys(&overlay, filename, "")...)
		warnings = append(warnings, removeDuplicateConfigKeys(&overlay, filename, "", true)...)
		warnings = append(warnings, migrateLegacyHTTPSPort(&overlay, resolved, data, configSourceMatches(resolved, data))...)
		warnings = append(warnings, migrateLegacyAdminSettings(&overlay, resolved, data, configSourceMatches(resolved, data), root)...)
		warnings = append(warnings, migrateLegacyBrandingLabels(&overlay, resolved, data, configSourceMatches(resolved, data), root)...)
		warnings = append(warnings, migrateLegacyDNSProviderAliases(&overlay, resolved, data, configSourceMatches(resolved, data), root)...)
		warnings = append(warnings, migrateLegacyLogging(&overlay, resolved, data, configSourceMatches(resolved, data), root)...)
		warnings = append(warnings, migrateLegacySchedules(&overlay, resolved, data, configSourceMatches(resolved, data), root)...)
		warnings = append(warnings, migrateLegacyServerWeb(&overlay, resolved, data, configSourceMatches(resolved, data), root)...)
		warnings = append(warnings, migrateLegacyRootDatabase(&overlay, resolved, data, configSourceMatches(resolved, data), root)...)
		warnings = append(warnings, migrateLegacySecurityAliases(&overlay, resolved, data, configSourceMatches(resolved, data), root)...)
		warnings = append(warnings, migrateLegacySEOBrandingAliases(&overlay, resolved, data, configSourceMatches(resolved, data), root)...)
		warnings = append(warnings, migrateLegacyRemovedSettings(&overlay, resolved, data, configSourceMatches(resolved, data))...)
		warnings = append(warnings, sanitizeInvalidListenPort(&overlay, filename, portOverridden, false)...)
		warnings = append(warnings, moveLegacyRootConfigKeys(overlay.Content[0], filename)...)
		warnings = append(warnings, sanitizeTypedConfigValues(&overlay, reflect.TypeOf(Config{}), filename, "")...)
		warnings = append(warnings, unknownConfigurationWarnings(&overlay, filename)...)
		if name == "privacy.yml" || name == "privacy.yaml" {
			if server := yamlMapNode(overlay.Content[0], "server"); server != nil {
				removeYAMLMapValue(server, "privacy")
				removeYAMLMapValue(server, "tracking")
			}
		}
		if name == "notifications.yml" || name == "notifications.yaml" {
			if server := yamlMapNode(overlay.Content[0], "server"); server != nil {
				removeYAMLMapValue(server, "notifications")
			}
		}
		mergeYAMLNode(root, overlay.Content[0])
	}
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
	tasks := yamlMapNode(yamlMapNode(server, "scheduler"), "tasks")
	if tasks != nil && tasks.Kind != yaml.MappingNode {
		return preserveLegacySchedules(filename, source, canPersist, []string{"server.scheduler.tasks"})
	}
	if tasks == nil {
		schedulerNode := yamlMapNode(server, "scheduler")
		if schedulerNode != nil && schedulerNode.Kind != yaml.MappingNode {
			return preserveLegacySchedules(filename, source, canPersist, []string{"server.scheduler"})
		}
		tasks = ensureYAMLMapValue(ensureYAMLMapValue(server, "scheduler"), "tasks")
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
			destination := []string{"server", "scheduler", "tasks", id, "schedule"}
			if legacyYAMLNodeAtPath(document, destination) != nil || legacyYAMLNodeAtPath(priorLayers, destination) != nil {
				continue
			}
			task := yamlMapNode(tasks, id)
			if task == nil {
				task = ensureYAMLMapValue(tasks, id)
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

func migrateLegacyRootDatabase(document *yaml.Node, filename string, source []byte, canPersist bool, priorLayers *yaml.Node) []string {
	if !hasLegacyRootDatabase(document) {
		return nil
	}
	root := document.Content[0]
	legacy := yamlMapNode(root, "database")
	if legacy.Kind != yaml.MappingNode {
		return []string{fmt.Sprintf("legacy configuration key %s:database was preserved because it is not a mapping", filename)}
	}
	server := yamlMapNode(root, "server")
	if server == nil {
		server = ensureYAMLMapValue(root, "server")
	}
	database := yamlMapNode(server, "database")
	if database != nil && database.Kind != yaml.MappingNode {
		removeYAMLMapValue(root, "database")
		return persistLegacyConfigurationMigration(filename, source, document, canPersist, "database.*")
	}
	var warnings []string
	for index := 0; index+1 < len(legacy.Content); index += 2 {
		key := legacy.Content[index].Value
		value := legacy.Content[index+1]
		if key == "primary" {
			if value.Kind != yaml.MappingNode {
				warnings = append(warnings, fmt.Sprintf("legacy configuration key %s:database.primary was preserved in its backup because it is not a mapping", filename))
				continue
			}
			for childIndex := 0; childIndex+1 < len(value.Content); childIndex += 2 {
				migrateLegacyConfigValue(value.Content[childIndex+1], document, priorLayers, []string{"server", "database", value.Content[childIndex].Value})
			}
			continue
		}
		destination := key
		if key == "type" {
			destination = "driver"
		}
		migrateLegacyConfigValue(value, document, priorLayers, []string{"server", "database", destination})
	}
	removeYAMLMapValue(root, "database")
	warnings = append(warnings, persistLegacyConfigurationMigration(filename, source, document, canPersist, "database.*")...)
	return warnings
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
		migrateLegacyConfigValue(value, document, priorLayers, []string{"web", key})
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
	server := yamlMapNode(document.Content[0], "server")
	legacyAdmin := yamlMapNode(server, "admin")
	if value := yamlMapNode(legacyAdmin, "email"); value != nil {
		if !hasCanonicalAdministratorValue(priorLayers, "email") {
			contact := yamlMapNode(server, "contact")
			if contact == nil {
				contact = ensureYAMLMapValue(server, "contact")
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
	contact := yamlMapNode(server, "contact")
	admin := yamlMapNode(contact, "admin")
	return yamlMapNode(admin, "email") != nil
}

func migrateLegacyBrandingLabels(document *yaml.Node, filename string, source []byte, canPersist bool, priorLayers *yaml.Node) []string {
	if !hasLegacyBrandingLabels(document) {
		return nil
	}
	server := yamlMapNode(document.Content[0], "server")
	branding := yamlMapNode(server, "branding")
	for _, field := range []string{"title", "description"} {
		legacy := yamlMapNode(server, field)
		if legacy == nil {
			continue
		}
		if !hasCanonicalBrandingValue(priorLayers, field) {
			if branding == nil {
				branding = ensureYAMLMapValue(server, "branding")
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
	server := yamlMapNode(document, "server")
	branding := yamlMapNode(server, "branding")
	return yamlMapNode(branding, field) != nil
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

func moveLegacyRootConfigKeys(root *yaml.Node, filename string) []string {
	var warnings []string
	for _, key := range []string{"users"} {
		legacy := yamlMapNode(root, key)
		if legacy == nil {
			continue
		}
		server := ensureYAMLMapValue(root, "server")
		if yamlMapNode(server, key) == nil {
			server.Content = append(server.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, legacy)
			warnings = append(warnings, fmt.Sprintf("legacy configuration key %s:%s loaded as server.%s; file not rewritten", filename, key, key))
		} else {
			warnings = append(warnings, fmt.Sprintf("legacy configuration key %s:%s ignored because server.%s is configured", filename, key, key))
		}
		removeYAMLMapValue(root, key)
	}
	return warnings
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
		fieldType, ok := fields[key.Value]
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
		var warnings []string
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			fullKey := joinConfigKey(prefix, key.Value)
			fieldType, ok := fields[key.Value]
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
		"server.security.encryption_key",
		"server.security.encryption_key_version",
		"server.notifications.email.smtp.password",
		"server.cache.password",
		"server.builds.egress_proxy_token",
		"server.database.password",
		"server.database.token",
		"server.database.url",
		"server.cache.url",
		"server.pages.contact.captcha_secret_key",
		"server.ssl.letsencrypt.dns_credentials",
		"data.cve.api_key",
		"server.backup.encryption_password",
		"server.auth.oidc.providers.client_secret",
		"server.auth.ldap.providers.bind_password",
		"server.auth.saml.providers.sp_private_key_pem":
		return true
	}
	parts := strings.Split(path, ".")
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
		"server.token",
		"server.security.encryption_key",
		"server.security.encryption_key_version",
		"server.notifications.email.smtp.password",
		"server.cache.password",
		"server.builds.egress_proxy_token",
		"server.database.password",
		"server.database.token",
		"server.database.url",
		"server.cache.url",
		"server.pages.contact.captcha_secret_key",
		"server.ssl.letsencrypt.dns_credentials",
		"server.backup.encryption_password",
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
	if len(parts) <= 4 && strings.Join(parts[:min(len(parts), 4)], ".") == "server.contact" {
		return true
	}
	if len(parts) <= 4 && strings.Join(parts[:min(len(parts), 4)], ".") == "server.metrics.auth.tokens" {
		return true
	}
	return false
}

func unknownSecretSubtreeWarnings(node *yaml.Node, filename, prefix string) []string {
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
