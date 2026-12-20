package config

import (
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

type configWithoutYAMLHook Config

// UnmarshalYAML accepts the project's full boolean vocabulary in YAML fields.
func (cfg *Config) UnmarshalYAML(node *yaml.Node) error {
	if cfg == nil {
		return nil
	}
	normalizeLegacyOverlaySections(node)
	normalizeCanonicalSections(node)
	normalizeCanonicalSMTP(node)
	normalizeYAMLBooleans(node, reflect.ValueOf(cfg).Elem(), "")
	if err := node.Decode((*configWithoutYAMLHook)(cfg)); err != nil {
		return err
	}
	cfg.Server.Users = cfg.Users
	root := node
	if node.Kind == yaml.DocumentNode && len(node.Content) > 0 {
		root = node.Content[0]
	}
	if web := yamlMapNode(root, "web"); yamlMapNode(web, "csrf") != nil {
		cfg.Server.CSRF = cfg.Web.CSRF
	}
	if canonicalDatabase := yamlMapNode(root, "db"); canonicalDatabase != nil {
		if err := canonicalDatabase.Decode(&cfg.Database); err != nil {
			return err
		}
		cfg.Server.Database = cfg.Database
	} else if serverNode := yamlMapNode(root, "server"); yamlMapNode(serverNode, "database") == nil {
		if legacyDatabase := yamlMapNode(root, "database"); legacyDatabase != nil {
			settings := cfg.Server.Database
			if err := legacyDatabase.Decode(&settings); err != nil {
				return err
			}
			cfg.Server.Database = settings
		}
	}
	cfg.Database = cfg.Server.Database
	return nil
}

func normalizeCanonicalSMTP(document *yaml.Node) {
	root := document
	if document != nil && document.Kind == yaml.DocumentNode {
		if len(document.Content) == 0 {
			return
		}
		root = document.Content[0]
	}
	if root == nil || root.Kind != yaml.MappingNode {
		return
	}
	profiles := yamlMapNode(root, "smtp")
	if profiles == nil || profiles.Kind != yaml.MappingNode {
		return
	}
	for _, profile := range []struct{ name, legacy string }{
		{name: "mx", legacy: "smtp_in"},
		{name: "submission", legacy: "smtp_submission"},
		{name: "smtps", legacy: "smtps"},
	} {
		canonical := yamlMapNode(profiles, profile.name)
		if canonical == nil {
			continue
		}
		if legacy := yamlMapNode(root, profile.legacy); legacy != nil && legacy.Kind == yaml.MappingNode && canonical.Kind == yaml.MappingNode {
			mergeYAMLNodeMissing(canonical, legacy)
		}
		setYAMLNode(root, profile.legacy, canonical)
	}
	removeYAMLMapValue(root, "smtp")
}

func promoteCanonicalSMTP(document *yaml.Node) {
	root := document
	if document != nil && document.Kind == yaml.DocumentNode {
		if len(document.Content) == 0 {
			return
		}
		root = document.Content[0]
	}
	if root == nil || root.Kind != yaml.MappingNode {
		return
	}
	profiles := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, profile := range []struct{ name, legacy string }{
		{name: "mx", legacy: "smtp_in"},
		{name: "submission", legacy: "smtp_submission"},
		{name: "smtps", legacy: "smtps"},
	} {
		settings := yamlMapNode(root, profile.legacy)
		if settings == nil {
			continue
		}
		if profile.name == "mx" {
			if yamlMapNode(settings, "mode") == nil {
				setYAMLNode(settings, "mode", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "public_mx"})
			}
			if yamlMapNode(settings, "trusted_networks") == nil {
				setYAMLNode(settings, "trusted_networks", &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"})
			}
		}
		setYAMLNode(profiles, profile.name, settings)
		removeYAMLMapValue(root, profile.legacy)
	}
	if len(profiles.Content) > 0 {
		setYAMLNode(root, "smtp", profiles)
	}
}

func normalizeLegacyOverlaySections(document *yaml.Node) {
	normalizeLegacyRootSection(document, "tor")
	normalizeLegacyRootSection(document, "i2p")
}

func normalizeLegacyRootSection(document *yaml.Node, section string) {
	if document == nil {
		return
	}
	root := document
	if document.Kind == yaml.DocumentNode {
		if len(document.Content) == 0 {
			return
		}
		root = document.Content[0]
	}
	if root.Kind != yaml.MappingNode {
		return
	}
	server := yamlMapNode(root, "server")
	if server == nil {
		return
	}
	legacySection := yamlMapNode(server, section)
	if legacySection == nil {
		return
	}
	if yamlMapNode(root, section) == nil {
		setYAMLNode(root, section, legacySection)
	}
	removeYAMLMapValue(server, section)
}

func normalizeCanonicalSections(document *yaml.Node) {
	if document == nil {
		return
	}
	root := document
	if document.Kind == yaml.DocumentNode {
		if len(document.Content) == 0 {
			return
		}
		root = document.Content[0]
	}
	if root.Kind != yaml.MappingNode {
		return
	}
	normalizeCanonicalServerAuth(root)
	promoteServerCSRF(root)
	normalizeCanonicalMetrics(root)
	normalizeCanonicalProxy(root)
	normalizeLegacyScheduler(root)
	normalizeLegacyHealthz(root)
	if notifications := yamlMapNode(root, "notify"); notifications != nil {
		normalizeCanonicalNotify(notifications)
	}
	if logs := yamlMapNode(root, "log"); logs != nil {
		normalizeCanonicalLogSettings(logs)
	}
	normalizeCanonicalLimit(root)
	sections := canonicalServerSections()
	server := yamlMapNode(root, "server")
	if server == nil || server.Kind != yaml.MappingNode {
		server = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setYAMLNode(root, "server", server)
	}
	for index := 0; index+1 < len(root.Content); {
		key, value := root.Content[index], root.Content[index+1]
		target, recognized := sections[key.Value]
		if !recognized {
			index += 2
			continue
		}
		if existing := yamlMapNode(server, target); existing != nil {
			if key.Value == "notify" {
				mergeYAMLNodeMissing(value, existing)
				for serverIndex := 0; serverIndex+1 < len(server.Content); serverIndex += 2 {
					if server.Content[serverIndex].Value == target {
						server.Content[serverIndex+1] = value
						break
					}
				}
			} else {
				mergeYAMLNode(existing, value)
			}
		} else {
			server.Content = append(server.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: target}, value)
		}
		root.Content = append(root.Content[:index], root.Content[index+2:]...)
	}
}

func normalizeLegacyHealthz(root *yaml.Node) {
	server := yamlMapNode(root, "server")
	legacy := yamlMapNode(server, "healthz")
	if legacy == nil {
		return
	}
	canonical := yamlMapNode(root, "healthz")
	if canonical == nil {
		setYAMLNode(root, "healthz", legacy)
	} else {
		mergeYAMLNodeMissing(canonical, legacy)
	}
	removeYAMLMapValue(server, "healthz")
}

func normalizeLegacyScheduler(root *yaml.Node) {
	server := yamlMapNode(root, "server")
	legacy := yamlMapNode(server, "scheduler")
	canonical := yamlMapNode(root, "scheduler")
	if legacy == nil && canonical == nil {
		return
	}
	if canonical == nil && legacy != nil {
		setYAMLNode(root, "scheduler", legacy)
	} else if canonical != nil && legacy != nil {
		mergeYAMLNodeMissing(canonical, legacy)
	}
	if legacy != nil {
		removeYAMLMapValue(server, "scheduler")
	}
	canonical = yamlMapNode(root, "scheduler")
	if tasks := yamlMapNode(canonical, "tasks"); tasks != nil {
		mergeYAMLNodeMissing(canonical, tasks)
		removeYAMLMapValue(canonical, "tasks")
	}
}

func normalizeCanonicalProxy(root *yaml.Node) {
	proxy := yamlMapNode(root, "proxy")
	if proxy == nil || proxy.Kind != yaml.MappingNode {
		return
	}
	server := ensureYAMLMapValue(root, "server")
	trusted := ensureYAMLMapValue(server, "trusted_proxies")
	for _, pair := range [][2]string{{"trusted", "additional"}, {"ip_header", "client_ip_header"}} {
		value := yamlMapNode(proxy, pair[0])
		if value == nil {
			continue
		}
		if yamlMapNode(trusted, pair[1]) == nil {
			setYAMLNode(trusted, pair[1], value)
		}
		removeYAMLMapValue(proxy, pair[0])
	}
	if len(proxy.Content) == 0 {
		removeYAMLMapValue(root, "proxy")
	}
}

func normalizeCanonicalServerAuth(document *yaml.Node) {
	if document == nil {
		return
	}
	root := document
	if document.Kind == yaml.DocumentNode {
		if len(document.Content) == 0 {
			return
		}
		root = document.Content[0]
	}
	canonical := yamlMapNode(root, "auth")
	if canonical == nil || canonical.Kind != yaml.MappingNode {
		return
	}
	server := yamlMapNode(root, "server")
	if server == nil {
		server = ensureYAMLMapValue(root, "server")
	}
	serverAuth := yamlMapNode(server, "auth")
	if serverAuth == nil {
		serverAuth = ensureYAMLMapValue(server, "auth")
	}
	for _, name := range []string{"oidc", "ldap", "saml"} {
		value := yamlMapNode(canonical, name)
		if value == nil {
			continue
		}
		if existing := yamlMapNode(serverAuth, name); existing != nil && value.Kind == yaml.MappingNode && existing.Kind == yaml.MappingNode {
			mergeYAMLNodeMissing(value, existing)
		}
		setYAMLNode(serverAuth, name, value)
		removeYAMLMapValue(canonical, name)
	}
	if len(serverAuth.Content) == 0 {
		removeYAMLMapValue(server, "auth")
	}
	if len(canonical.Content) == 0 {
		removeYAMLMapValue(root, "auth")
	}
}

func promoteCanonicalServerAuth(document *yaml.Node) {
	if document == nil {
		return
	}
	root := document
	if document.Kind == yaml.DocumentNode {
		if len(document.Content) == 0 {
			return
		}
		root = document.Content[0]
	}
	server := yamlMapNode(root, "server")
	serverAuth := yamlMapNode(server, "auth")
	if serverAuth == nil {
		return
	}
	canonical := yamlMapNode(root, "auth")
	if canonical == nil {
		setYAMLNode(root, "auth", serverAuth)
	} else if canonical.Kind == yaml.MappingNode && serverAuth.Kind == yaml.MappingNode {
		mergeYAMLNodeMissing(canonical, serverAuth)
	}
	removeYAMLMapValue(server, "auth")
}

func promoteServerCSRF(document *yaml.Node) {
	if document == nil {
		return
	}
	root := document
	if document.Kind == yaml.DocumentNode {
		if len(document.Content) == 0 {
			return
		}
		root = document.Content[0]
	}
	server := yamlMapNode(root, "server")
	csrf := yamlMapNode(server, "csrf")
	if csrf == nil {
		return
	}
	web := yamlMapNode(root, "web")
	if web == nil {
		web = ensureYAMLMapValue(root, "web")
	}
	canonical := yamlMapNode(web, "csrf")
	if canonical == nil {
		setYAMLNode(web, "csrf", csrf)
	} else if canonical.Kind == yaml.MappingNode && csrf.Kind == yaml.MappingNode {
		mergeYAMLNodeMissing(canonical, csrf)
	}
	removeYAMLMapValue(server, "csrf")
}

func canonicalServerSections() map[string]string {
	sections := make(map[string]string)
	for _, section := range canonicalServerSectionOrder() {
		sections[section.canonical] = section.server
	}
	return sections
}

func canonicalServerSectionOrder() []struct{ canonical, server string } {
	return []struct{ canonical, server string }{
		{"cache", "cache"}, {"log", "logs"}, {"metrics", "metrics"}, {"ssl", "ssl"},
		{"compression", "compression"}, {"session", "session"},
		{"security", "security"}, {"import", "import"}, {"restore", "restore"},
		{"proxy", "trusted_proxies"}, {"url_detection", "url_detection"}, {"org", "orgs"},
		{"notify", "notifications"}, {"token", "tokens"}, {"contact", "contact"},
		{"maintenance", "maintenance"}, {"backup", "backup"},
		{"update", "update"}, {"tor", "tor"}, {"i2p", "i2p"}, {"geoip", "geoip"},
		{"privacy", "privacy"}, {"compliance", "compliance"}, {"tracking", "tracking"},
		{"branding", "branding"}, {"seo", "seo"}, {"page", "pages"}, {"i18n", "i18n"},
		{"features", "features"}, {"webhooks", "webhooks"},
	}
}

func promoteCanonicalServerSections(document *yaml.Node) {
	if document == nil {
		return
	}
	root := document
	if document.Kind == yaml.DocumentNode {
		if len(document.Content) == 0 {
			return
		}
		root = document.Content[0]
	}
	server := yamlMapNode(root, "server")
	if server == nil {
		return
	}
	for _, section := range canonicalServerSectionOrder() {
		legacy := yamlMapNode(server, section.server)
		if legacy == nil {
			continue
		}
		canonical := yamlMapNode(root, section.canonical)
		if canonical == nil {
			setYAMLNode(root, section.canonical, legacy)
		} else if canonical.Kind == yaml.MappingNode && legacy.Kind == yaml.MappingNode {
			mergeYAMLNodeMissing(canonical, legacy)
		}
		removeYAMLMapValue(server, section.server)
	}
	promoteCanonicalLimit(root, server)
	promoteCanonicalNotify(yamlMapNode(root, "notify"))
	promoteCanonicalLogSettings(yamlMapNode(root, "log"))
	promoteCanonicalMetrics(root)
	proxy := yamlMapNode(root, "proxy")
	if proxy != nil && proxy.Kind == yaml.MappingNode {
		for _, pair := range [][2]string{{"additional", "trusted"}, {"client_ip_header", "ip_header"}} {
			value := yamlMapNode(proxy, pair[0])
			if value == nil {
				continue
			}
			setYAMLNode(proxy, pair[1], value)
			removeYAMLMapValue(proxy, pair[0])
		}
	}
}

func normalizeCanonicalMetrics(root *yaml.Node) {
	metrics := yamlMapNode(root, "metrics")
	if metrics == nil || metrics.Kind != yaml.MappingNode {
		return
	}
	auth := ensureYAMLMapValue(metrics, "auth")
	tokens := ensureYAMLMapValue(auth, "tokens")
	if allow := yamlMapNode(metrics, "allow_unauthenticated"); allow != nil {
		if yamlMapNode(auth, "allow_unauthenticated") == nil {
			setYAMLNode(auth, "allow_unauthenticated", allow)
		}
		removeYAMLMapValue(metrics, "allow_unauthenticated")
	}
	for _, service := range []string{"prometheus", "grafana"} {
		serviceConfig := yamlMapNode(metrics, service)
		if token := yamlMapNode(serviceConfig, "token"); token != nil {
			if yamlMapNode(tokens, service) == nil {
				setYAMLNode(tokens, service, token)
				for index := 0; index+1 < len(tokens.Content); index += 2 {
					if tokens.Content[index].Value == service {
						tokens.Content[index].Line = token.Line
						break
					}
				}
			}
			removeYAMLMapValue(serviceConfig, "token")
			if len(serviceConfig.Content) == 0 {
				removeYAMLMapValue(metrics, service)
			}
		}
	}
	loki := yamlMapNode(metrics, "loki")
	if loki == nil || loki.Kind != yaml.MappingNode {
		return
	}
	token := yamlMapNode(loki, "token")
	if pull := yamlMapNode(token, "pull"); pull != nil && yamlMapNode(tokens, "loki") == nil {
		setYAMLNode(tokens, "loki", pull)
		removeYAMLMapValue(token, "pull")
		if len(token.Content) == 0 {
			removeYAMLMapValue(loki, "token")
		}
	}
	if !hasCanonicalLokiDeliverySettings(loki) {
		return
	}
	log := ensureYAMLMapValue(root, "log")
	remote := ensureYAMLMapValue(log, "remote")
	remoteLoki := ensureYAMLMapValue(remote, "loki")
	for _, field := range []struct{ canonical, internal string }{
		{"enabled", "enabled"}, {"debug", "forward_debug"}, {"url", "push_url"}, {"tenant", "tenant_id"},
		{"username", "username"}, {"password", "password"}, {"environment", "environment"},
		{"batch_size", "batch_size"}, {"flush_interval", "flush_interval"}, {"queue_capacity", "queue_capacity"},
	} {
		value := yamlMapNode(loki, field.canonical)
		if value == nil {
			continue
		}
		target := remoteLoki
		key := field.internal
		switch field.canonical {
		case "username", "password":
			authConfig := ensureYAMLMapValue(remoteLoki, "auth")
			target = authConfig
		case "environment":
			target = ensureYAMLMapValue(remoteLoki, "labels")
		}
		if yamlMapNode(target, key) == nil {
			setYAMLNode(target, key, value)
		}
		removeYAMLMapValue(loki, field.canonical)
	}
	if labels := yamlMapNode(loki, "labels"); labels != nil {
		if existing := yamlMapNode(remoteLoki, "labels"); existing == nil {
			setYAMLNode(remoteLoki, "labels", labels)
		} else if existing.Kind == yaml.MappingNode && labels.Kind == yaml.MappingNode {
			mergeYAMLNodeMissing(existing, labels)
		}
		removeYAMLMapValue(loki, "labels")
	}
	if token := yamlMapNode(loki, "token"); token != nil {
		if push := yamlMapNode(token, "push"); push != nil {
			authConfig := ensureYAMLMapValue(remoteLoki, "auth")
			if yamlMapNode(authConfig, "bearer_token") == nil {
				setYAMLNode(authConfig, "bearer_token", push)
			}
			removeYAMLMapValue(token, "push")
		}
		if len(token.Content) == 0 {
			removeYAMLMapValue(loki, "token")
		}
	}
	if yamlMapNode(remoteLoki, "auth") != nil {
		authConfig := yamlMapNode(remoteLoki, "auth")
		if yamlMapNode(authConfig, "type") == nil {
			if yamlMapNode(authConfig, "bearer_token") != nil {
				setYAMLNode(authConfig, "type", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "bearer"})
			} else if yamlMapNode(authConfig, "username") != nil || yamlMapNode(authConfig, "password") != nil {
				setYAMLNode(authConfig, "type", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "basic"})
			}
		}
	}
}

func hasCanonicalLokiDeliverySettings(loki *yaml.Node) bool {
	for _, key := range []string{"enabled", "debug", "url", "tenant", "username", "password", "environment", "labels", "batch_size", "flush_interval", "queue_capacity"} {
		if yamlMapNode(loki, key) != nil {
			return true
		}
	}
	token := yamlMapNode(loki, "token")
	return yamlMapNode(token, "push") != nil
}

func promoteCanonicalMetrics(root *yaml.Node) {
	metrics := yamlMapNode(root, "metrics")
	if metrics == nil || metrics.Kind != yaml.MappingNode {
		return
	}
	auth := yamlMapNode(metrics, "auth")
	tokens := yamlMapNode(auth, "tokens")
	if allow := yamlMapNode(auth, "allow_unauthenticated"); allow != nil && yamlMapNode(metrics, "allow_unauthenticated") == nil {
		setYAMLNode(metrics, "allow_unauthenticated", allow)
		removeYAMLMapValue(auth, "allow_unauthenticated")
	}
	for _, service := range []string{"prometheus", "grafana"} {
		if token := yamlMapNode(tokens, service); token != nil {
			if token.Value != "" {
				serviceConfig := ensureYAMLMapValue(metrics, service)
				if yamlMapNode(serviceConfig, "token") == nil {
					setYAMLNode(serviceConfig, "token", token)
				}
			}
			removeYAMLMapValue(tokens, service)
		}
	}
	loki := ensureYAMLMapValue(metrics, "loki")
	log := yamlMapNode(root, "log")
	remote := yamlMapNode(log, "remote")
	remoteLoki := yamlMapNode(remote, "loki")
	if remoteLoki == nil {
		return
	}
	for _, field := range []struct{ internal, canonical string }{
		{"enabled", "enabled"}, {"forward_debug", "debug"}, {"push_url", "url"}, {"tenant_id", "tenant"},
		{"batch_size", "batch_size"}, {"flush_interval", "flush_interval"}, {"queue_capacity", "queue_capacity"},
	} {
		if value := yamlMapNode(remoteLoki, field.internal); value != nil {
			if yamlMapNode(loki, field.canonical) == nil {
				setYAMLNode(loki, field.canonical, value)
			}
			removeYAMLMapValue(remoteLoki, field.internal)
		}
	}
	if labels := yamlMapNode(remoteLoki, "labels"); labels != nil {
		if environment := yamlMapNode(labels, "environment"); environment != nil && yamlMapNode(loki, "environment") == nil {
			setYAMLNode(loki, "environment", environment)
		}
	}
	if authConfig := yamlMapNode(remoteLoki, "auth"); authConfig != nil {
		for _, field := range []struct{ internal, canonical string }{{"username", "username"}, {"password", "password"}} {
			if value := yamlMapNode(authConfig, field.internal); value != nil && yamlMapNode(loki, field.canonical) == nil {
				setYAMLNode(loki, field.canonical, value)
			}
		}
		if value := yamlMapNode(authConfig, "bearer_token"); value != nil {
			token := ensureYAMLMapValue(loki, "token")
			if yamlMapNode(token, "push") == nil {
				setYAMLNode(token, "push", value)
			}
		}
		removeYAMLMapValue(authConfig, "type")
		removeYAMLMapValue(authConfig, "bearer_token")
		removeYAMLMapValue(authConfig, "username")
		removeYAMLMapValue(authConfig, "password")
		if len(authConfig.Content) == 0 {
			removeYAMLMapValue(remoteLoki, "auth")
		}
	}
	if labels := yamlMapNode(remoteLoki, "labels"); labels != nil {
		if yamlMapNode(loki, "labels") == nil {
			setYAMLNode(loki, "labels", labels)
		}
		removeYAMLMapValue(remoteLoki, "labels")
	}
	if token := yamlMapNode(tokens, "loki"); token != nil {
		if token.Value != "" {
			tokenConfig := ensureYAMLMapValue(loki, "token")
			if yamlMapNode(tokenConfig, "pull") == nil {
				setYAMLNode(tokenConfig, "pull", token)
			}
		}
		removeYAMLMapValue(tokens, "loki")
	}
	if len(remoteLoki.Content) == 0 {
		removeYAMLMapValue(remote, "loki")
	}
	if len(remote.Content) == 0 {
		removeYAMLMapValue(log, "remote")
	}
}

func promoteDatabaseSettings(document *yaml.Node) {
	if document == nil {
		return
	}
	root := document
	if document.Kind == yaml.DocumentNode {
		if len(document.Content) == 0 {
			return
		}
		root = document.Content[0]
	}
	server := yamlMapNode(root, "server")
	legacy := yamlMapNode(server, "database")
	if legacy == nil {
		return
	}
	canonical := yamlMapNode(root, "db")
	if canonical == nil {
		setYAMLNode(root, "db", legacy)
	} else if canonical.Kind == yaml.MappingNode && legacy.Kind == yaml.MappingNode {
		mergeYAMLNodeMissing(canonical, legacy)
	}
	removeYAMLMapValue(server, "database")
}

func normalizeCanonicalLimit(root *yaml.Node) {
	limit := yamlMapNode(root, "limit")
	if limit == nil || limit.Kind != yaml.MappingNode {
		return
	}
	server := ensureYAMLMapValue(root, "server")
	rate := ensureYAMLMapValue(server, "rate_limit")
	limits := ensureYAMLMapValue(server, "limits")
	rateKeys := map[string]bool{"read": true, "write": true, "health": true, "strict": true, "auth_failures": true, "file_upload": true, "global_burst": true, "auth": true}
	for index := 0; index+1 < len(limit.Content); {
		key, value := limit.Content[index], limit.Content[index+1]
		target := limits
		if rateKeys[key.Value] {
			target = rate
		}
		if existing := yamlMapNode(target, key.Value); existing == nil {
			setYAMLNode(target, key.Value, value)
		} else {
			mergeYAMLNode(existing, value)
		}
		removeYAMLMapValue(limit, key.Value)
	}
	removeYAMLMapValue(root, "limit")
}

func promoteCanonicalLimit(root, server *yaml.Node) {
	limit := yamlMapNode(root, "limit")
	if limit == nil {
		limit = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setYAMLNode(root, "limit", limit)
	}
	for _, key := range []string{"limits", "rate_limit"} {
		section := yamlMapNode(server, key)
		if section != nil {
			mergeYAMLNodeMissing(limit, section)
			removeYAMLMapValue(server, key)
		}
	}
	if len(limit.Content) == 0 {
		removeYAMLMapValue(root, "limit")
	}
}

func normalizeCanonicalLogSettings(logs *yaml.Node) {
	if logs == nil || logs.Kind != yaml.MappingNode {
		return
	}
	defaults := yamlMapNode(logs, "defaults")
	if defaults == nil {
		defaults = ensureYAMLMapValue(logs, "defaults")
	}
	for _, key := range []string{"custom", "rotate", "keep", "compress"} {
		legacy := yamlMapNode(logs, key)
		if legacy == nil {
			continue
		}
		if yamlMapNode(defaults, key) == nil {
			setYAMLNode(defaults, key, legacy)
		}
		removeYAMLMapValue(logs, key)
	}
	for _, kind := range []string{"access", "server", "error", "security", "debug", "audit"} {
		settings := yamlMapNode(logs, kind)
		for _, field := range []struct{ canonical, internal string }{{"type", "format"}, {"file", "filename"}} {
			if value := yamlMapNode(settings, field.canonical); value != nil {
				if yamlMapNode(settings, field.internal) == nil {
					setYAMLNode(settings, field.internal, value)
				}
				removeYAMLMapValue(settings, field.canonical)
			}
		}
	}
	if syslog := yamlMapNode(logs, "syslog"); syslog != nil {
		remote := ensureYAMLMapValue(logs, "remote")
		if existing := yamlMapNode(remote, "syslog"); existing == nil {
			setYAMLNode(remote, "syslog", syslog)
		} else if existing.Kind == yaml.MappingNode && syslog.Kind == yaml.MappingNode {
			mergeYAMLNodeMissing(existing, syslog)
		}
		removeYAMLMapValue(logs, "syslog")
	}
}

func promoteCanonicalLogSettings(logs *yaml.Node) {
	if logs == nil || logs.Kind != yaml.MappingNode {
		return
	}
	defaults := yamlMapNode(logs, "defaults")
	for _, key := range []string{"custom", "rotate", "keep", "compress"} {
		if value := yamlMapNode(defaults, key); value != nil {
			if yamlMapNode(logs, key) == nil {
				setYAMLNode(logs, key, value)
			}
			removeYAMLMapValue(defaults, key)
		}
	}
	if defaults != nil && len(defaults.Content) == 0 {
		removeYAMLMapValue(logs, "defaults")
	}
	for _, kind := range []string{"access", "server", "error", "security", "debug", "audit"} {
		settings := yamlMapNode(logs, kind)
		for _, field := range []struct{ internal, canonical string }{{"format", "type"}, {"filename", "file"}} {
			if value := yamlMapNode(settings, field.internal); value != nil {
				if yamlMapNode(settings, field.canonical) == nil {
					setYAMLNode(settings, field.canonical, value)
				}
				removeYAMLMapValue(settings, field.internal)
			}
		}
	}
	remote := yamlMapNode(logs, "remote")
	if syslog := yamlMapNode(remote, "syslog"); syslog != nil {
		if existing := yamlMapNode(logs, "syslog"); existing == nil {
			setYAMLNode(logs, "syslog", syslog)
		} else if existing.Kind == yaml.MappingNode && syslog.Kind == yaml.MappingNode {
			mergeYAMLNodeMissing(existing, syslog)
		}
		removeYAMLMapValue(remote, "syslog")
		if len(remote.Content) == 0 {
			removeYAMLMapValue(logs, "remote")
		}
	}
}

func mergeYAMLNodeMissing(destination, source *yaml.Node) {
	if destination == nil || source == nil || destination.Kind != yaml.MappingNode || source.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(source.Content); index += 2 {
		key, value := source.Content[index], source.Content[index+1]
		existing := yamlMapNode(destination, key.Value)
		if existing == nil {
			destination.Content = append(destination.Content, key, value)
			continue
		}
		mergeYAMLNodeMissing(existing, value)
	}
}

func normalizeCanonicalNotify(notifications *yaml.Node) {
	email := yamlMapNode(notifications, "email")
	if email == nil {
		return
	}
	smtp := ensureYAMLMapValue(email, "smtp")
	from := ensureYAMLMapValue(email, "from")
	for _, field := range []struct{ source, section, target string }{
		{source: "smtp_host", section: "smtp", target: "host"},
		{source: "smtp_port", section: "smtp", target: "port"},
		{source: "smtp_username", section: "smtp", target: "username"},
		{source: "smtp_password", section: "smtp", target: "password"},
		{source: "smtp_tls", section: "smtp", target: "tls"},
		{source: "from_name", section: "from", target: "name"},
		{source: "from_email", section: "from", target: "email"},
	} {
		value := yamlNodeAtPath(email, []string{field.source})
		if value == nil {
			continue
		}
		section := smtp
		if field.section == "from" {
			section = from
		}
		setYAMLNode(section, field.target, value)
		removeYAMLMapValue(email, field.source)
	}
	if value := yamlNodeAtPath(email, []string{"ssl_expiring_days"}); value != nil {
		setYAMLNode(notifications, "ssl_expiring_days", value)
		removeYAMLMapValue(email, "ssl_expiring_days")
	}
	for index := 0; index+1 < len(email.Content); {
		key := email.Content[index].Value
		if !strings.HasPrefix(key, "events_") {
			index += 2
			continue
		}
		events := ensureYAMLMapValue(email, "events")
		setYAMLNode(events, strings.TrimPrefix(key, "events_"), email.Content[index+1])
		removeYAMLMapValue(email, key)
	}
}

func promoteCanonicalNotify(notifications *yaml.Node) {
	if notifications == nil || notifications.Kind != yaml.MappingNode {
		return
	}
	email := yamlMapNode(notifications, "email")
	if email == nil {
		return
	}
	for _, field := range []struct{ source, section, target string }{
		{source: "host", section: "smtp", target: "smtp_host"},
		{source: "port", section: "smtp", target: "smtp_port"},
		{source: "username", section: "smtp", target: "smtp_username"},
		{source: "password", section: "smtp", target: "smtp_password"},
		{source: "tls", section: "smtp", target: "smtp_tls"},
		{source: "name", section: "from", target: "from_name"},
		{source: "email", section: "from", target: "from_email"},
	} {
		section := yamlMapNode(email, field.section)
		value := yamlMapNode(section, field.source)
		if value == nil {
			continue
		}
		if yamlMapNode(email, field.target) == nil {
			setYAMLNode(email, field.target, value)
		}
		removeYAMLMapValue(section, field.source)
		if len(section.Content) == 0 {
			removeYAMLMapValue(email, field.section)
		}
	}
	if events := yamlMapNode(email, "events"); events != nil && events.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(events.Content); index += 2 {
			key, value := events.Content[index], events.Content[index+1]
			flatKey := "events_" + key.Value
			if yamlMapNode(email, flatKey) == nil {
				setYAMLNode(email, flatKey, value)
			}
		}
		removeYAMLMapValue(email, "events")
	}
	if value := yamlMapNode(email, "ssl_expiring_days"); value != nil {
		if yamlMapNode(notifications, "ssl_expiring_days") == nil {
			setYAMLNode(notifications, "ssl_expiring_days", value)
		}
		removeYAMLMapValue(email, "ssl_expiring_days")
	}
}

func normalizeYAMLBooleans(node *yaml.Node, target reflect.Value, path string) {
	if target.IsValid() && target.Kind() == reflect.Pointer {
		if target.IsNil() {
			return
		}
		target = target.Elem()
	}
	if !target.IsValid() {
		return
	}
	switch node.Kind {
	case yaml.MappingNode:
		for index := 0; index+1 < len(node.Content); index += 2 {
			keyNode, valueNode := node.Content[index], node.Content[index+1]
			key := keyNode.Value
			childPath := key
			if path != "" {
				childPath = path + "." + key
			}
			child := yamlFieldValue(target, key)
			if path == "scheduler" && key != "timezone" && key != "catch_up_window" {
				child = reflect.ValueOf(SchedulerTaskConfig{})
			}
			if child.IsValid() {
				normalizeYAMLBooleans(valueNode, child, childPath)
			}
		}
	case yaml.SequenceNode:
		if target.Kind() != reflect.Slice && target.Kind() != reflect.Array {
			return
		}
		for index, item := range node.Content {
			child := reflect.Zero(target.Type().Elem())
			if target.Kind() == reflect.Slice && target.Len() > index {
				child = target.Index(index)
			}
			normalizeYAMLBooleans(item, child, path)
		}
	case yaml.ScalarNode:
		if target.Kind() != reflect.Bool || node.Tag == "!!null" {
			return
		}
		value := ParseBoolOrDefault(path, node.Value, target.Bool())
		node.Value = map[bool]string{true: "true", false: "false"}[value]
		node.Tag = "!!bool"
		node.Style = 0
	}
}

func yamlFieldValue(target reflect.Value, key string) reflect.Value {
	switch target.Kind() {
	case reflect.Struct:
		typeOf := target.Type()
		for index := 0; index < target.NumField(); index++ {
			field := typeOf.Field(index)
			name := strings.Split(field.Tag.Get("yaml"), ",")[0]
			if name == "" {
				name = field.Name
			}
			if name == key && target.Field(index).CanInterface() {
				return target.Field(index)
			}
		}
	case reflect.Map:
		if target.Type().Key().Kind() == reflect.String {
			value := target.MapIndex(reflect.ValueOf(key).Convert(target.Type().Key()))
			if value.IsValid() {
				return value
			}
			return reflect.Zero(target.Type().Elem())
		}
	}
	return reflect.Value{}
}
