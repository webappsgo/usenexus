package server

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/css"
)

var cssIDSelector = regexp.MustCompile(`#[-_a-zA-Z][-_a-zA-Z0-9]*`)
var cssClassSelector = regexp.MustCompile(`\.([-_a-zA-Z][-_a-zA-Z0-9]*)`)
var cssBareElementSubject = regexp.MustCompile(`(?:^|[\s>+~])([a-zA-Z][a-zA-Z0-9-]*)$`)
var cssAllowedOwnedElements = map[string]map[string]bool{
	"toggle":      {"input": true, "label": true},
	"info-list":   {"dt": true, "dd": true},
	"data-table":  {"th": true, "td": true},
	"code-block":  {"pre": true},
	"page-header": {"h1": true, "p": true},
	"tag":         {"a": true, "form": true},
}
var cssTokenProperty = map[string]bool{
	"color": true, "font-size": true, "margin": true, "margin-block": true,
	"margin-block-end": true, "margin-block-start": true, "margin-inline": true,
	"margin-inline-end": true, "margin-inline-start": true, "padding": true,
	"padding-block": true, "padding-block-end": true, "padding-block-start": true,
	"padding-inline": true, "padding-inline-end": true, "padding-inline-start": true,
	"gap": true, "border-radius": true,
}
var cssCatalogClasses = map[string]bool{
	"admin-footer": true, "alert": true, "alert-error": true, "alert-info": true, "alert-success": true, "alert-title": true, "alert-warning": true,
	"api-token": true, "avatar": true, "badge": true, "badge-debug": true, "badge-development": true, "badge-error": true, "badge-info": true, "badge-lg": true, "badge-neutral": true, "badge-ok": true, "badge-production": true, "badge-sm": true, "badge-warning": true,
	"breadcrumb": true, "break-anywhere": true, "btn": true, "btn-accept": true, "btn-danger": true, "btn-decline": true, "btn-ghost": true, "btn-icon": true, "btn-lg": true, "btn-primary": true, "btn-secondary": true, "btn-sm": true, "btn-xl": true,
	"check": true, "check-box": true, "check-label": true, "cluster": true, "code-block": true, "container": true, "container-lg": true, "container-md": true, "container-sm": true, "cookie-banner": true,
	"copy-btn": true, "copy-icon": true, "copy-text": true, "copy-value": true, "data-table": true, "dropdown-item": true, "empty-state": true, "empty-state-icon": true, "empty-state-lg": true, "empty-state-message": true, "empty-state-title": true, "empty-state-xl": true,
	"feature-disabled": true, "feature-enabled": true, "feature-list": true, "form-actions": true, "form-group": true, "form-group-error": true, "form-group-help": true, "form-group-label": true,
	"footer-i2p": true, "footer-onion": true, "gap-1": true, "gap-2": true, "gap-3": true, "gap-4": true, "gap-6": true, "grid": true, "hash": true,
	"hide-when-installed": true, "hub-desc": true, "hub-item": true, "hub-link": true, "hub-list": true, "hub-title": true, "icon": true, "icon--mirror": true, "icon-lg": true, "icon-sm": true, "icon-xl": true, "info-label": true, "info-list": true, "info-value": true, "input": true, "input-lg": true, "input-sm": true, "ip-address": true, "offline-indicator": true, "offline-indicator-visible": true,
	"long-string": true, "mb-0": true, "mb-1": true, "mb-2": true, "mb-3": true, "mb-4": true, "mb-6": true, "mb-8": true, "modal": true, "modal-actions": true, "modal-body": true,
	"nav-checkbox": true, "nav-close": true, "nav-link": true, "nav-links": true, "nav-overlay": true, "nav-panel": true, "nav-toggle": true, "node-item": true, "node-list": true, "no-print": true, "notification-bell": true, "nowrap": true,
	"onion-address": true, "page-header": true, "policy-link": true, "profile-menu": true, "section-card": true, "section-card--flush": true, "sidebar": true, "site-banner": true, "site-banner-close": true, "site-banner-dismiss": true, "site-banner-error": true, "site-banner-icon": true, "site-banner-info": true, "site-banner-success": true, "site-banner-text": true, "site-banner-warning": true,
	"debug-component-frame": true, "filter-bar": true, "filter-bar-field": true, "hub-icon": true, "page-header--hero": true, "pagination": true, "pagination-info": true, "pagination-link": true, "progress": true, "progress-lg": true, "progress-sm": true, "result-actions": true, "result-desc": true, "result-item": true, "result-list": true, "result-list--grid": true, "result-meta": true, "result-title": true, "search-form": true, "search-form--lead": true, "search-form-row": true, "stat": true, "stat-label": true, "stat-value": true, "stats-grid": true, "tag": true, "tag--removable": true, "tag-list": true, "tag-meta": true, "tag-remove": true,
	"site-brand": true, "site-footer": true, "site-header": true, "site-header-actions": true, "site-header-link": true, "skip-link": true, "sr-only": true, "sr-only-focusable": true, "stack": true, "stack-6": true, "status": true, "status-banner": true, "status-error": true, "status-info": true, "status-neutral": true, "status-ok": true, "status-text": true, "status-warning": true, "spinner": true,
	"table-wrapper": true, "text-center": true, "text-end": true, "text-mono": true, "text-muted": true, "text-start": true, "theme-auto": true, "theme-dark": true, "theme-light": true, "tile": true, "tile-icon": true, "tile-label": true, "tile-lg": true, "tile-sm": true, "tile-xl": true,
	"toast": true, "toast-close": true, "toast-container": true, "toast-error": true, "toast-info": true, "toast-progress": true, "toast-removing": true, "toast-success": true, "toast-warning": true, "toggle": true, "toggle-help": true, "toggle-label": true, "toggle-lg": true, "toggle-sm": true, "toggle-thumb": true, "toggle-track": true, "topbar": true, "truncate": true,
	"preview": true,
	"mt-0":    true, "mt-1": true, "mt-2": true, "mt-3": true, "mt-4": true, "mt-6": true, "mt-8": true, "print-include": true, "btn--block": true,
}

func TestEmbeddedProjectCSSConformance(t *testing.T) {
	for _, name := range []string{"css/common.css", "css/components.css", "css/public.css", "css/admin.css"} {
		data, err := fs.ReadFile(swaggerStaticRoot, name)
		if err != nil {
			t.Fatalf("read embedded stylesheet %s: %v", name, err)
		}
		if err := checkProjectStylesheet(name, data); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func checkProjectStylesheet(name string, data []byte) error {
	if name == "css/common.css" && !strings.HasPrefix(strings.TrimSpace(string(data)), "@layer reset, tokens, base, components, pages, utilities;") {
		return fmt.Errorf("does not declare the canonical cascade order first")
	}
	p := css.NewParser(parse.NewInput(bytes.NewReader(data)), false)
	var layerStack []string
	var selectors [][]byte
	for {
		grammar, _, chunk := p.Next()
		if grammar == css.ErrorGrammar {
			break
		}
		switch grammar {
		case css.BeginAtRuleGrammar:
			atRule := strings.TrimSpace(string(chunk) + cssValues(p.Values()))
			layerStack = append(layerStack, atRule)
		case css.EndAtRuleGrammar:
			if len(layerStack) > 0 {
				layerStack = layerStack[:len(layerStack)-1]
			}
		case css.BeginRulesetGrammar:
			if !containsLayer(layerStack) {
				return fmt.Errorf("contains an unlayered ruleset")
			}
			if !validStylesheetLayer(name, layerStack) {
				return fmt.Errorf("ruleset is outside this file's assigned cascade layer")
			}
			selectors = append(selectors, append([]byte(nil), chunk...))
		case css.DeclarationGrammar, css.CustomPropertyGrammar:
			value := cssValues(p.Values())
			property := strings.ToLower(strings.TrimSpace(string(chunk)))
			if (name == "css/public.css" || name == "css/admin.css") && !allowedPageProperty(property) {
				return fmt.Errorf("page stylesheet uses non-layout property %s", chunk)
			}
			if grammar == css.DeclarationGrammar {
				if cssTokenProperty[strings.ToLower(strings.TrimSpace(string(chunk)))] && !containsLayerNamed(layerStack, "tokens") {
					if !allowedTokenValue(value) {
						return fmt.Errorf("contains a literal token-bound value: %s: %s", chunk, value)
					}
				}
				if forbiddenLogicalProperty(string(chunk)) {
					return fmt.Errorf("uses physical property %s", chunk)
				}
				if forbiddenLogicalSizeProperty(property) {
					return fmt.Errorf("uses logical sizing property %s", chunk)
				}
				if (property == "float" && (value == "left" || value == "right")) || (property == "text-align" && (value == "left" || value == "right")) {
					return fmt.Errorf("uses physical value %s: %s", property, value)
				}
			}
		}
	}
	if err := p.Err(); err != nil && err != io.EOF {
		return fmt.Errorf("parse stylesheet: %w", err)
	}
	if err := checkImportantDeclarations(data); err != nil {
		return err
	}
	for _, selector := range selectors {
		if cssIDSelector.Match(selector) {
			return fmt.Errorf("contains an ID selector in %s", strings.TrimSpace(string(selector)))
		}
		if err := checkCatalogSelector(name, selector); err != nil {
			return err
		}
	}
	if strings.HasSuffix(name, "components.css") {
		if err := checkComponentSpecificity(selectors); err != nil {
			return err
		}
		if err := checkComponentDescendants(selectors); err != nil {
			return err
		}
	}
	if strings.HasSuffix(name, "public.css") || strings.HasSuffix(name, "admin.css") {
		for _, selector := range selectors {
			for _, class := range cssClassSelector.FindAllSubmatch(selector, -1) {
				if strings.HasPrefix(string(class[1]), "page-") {
					continue
				}
				return fmt.Errorf("page stylesheet contains non-page class .%s", class[1])
			}
		}
	}
	return nil
}

func allowedPageProperty(property string) bool {
	switch property {
	case "--stack-gap", "--cluster-gap", "--grid-min", "grid-area", "grid-template-areas":
		return true
	default:
		return false
	}
}

func validStylesheetLayer(name string, stack []string) bool {
	allowed := map[string][]string{
		"css/common.css":     {"reset", "tokens", "base", "utilities"},
		"css/components.css": {"components"},
		"css/public.css":     {"pages"},
		"css/admin.css":      {"pages"},
	}[name]
	for _, layer := range stack {
		for _, name := range allowed {
			if strings.HasPrefix(layer, "@layer "+name) {
				return true
			}
		}
	}
	return false
}

func checkCatalogSelector(name string, group []byte) error {
	for _, raw := range strings.Split(string(group), ",") {
		selector := strings.TrimSpace(raw)
		for _, match := range cssClassSelector.FindAllStringSubmatch(selector, -1) {
			class := match[1]
			if strings.HasPrefix(selector, ".swagger-ui") || strings.HasPrefix(selector, ".swagger-ui ") {
				continue
			}
			if strings.HasPrefix(name, "css/public.css") || strings.HasPrefix(name, "css/admin.css") {
				if !strings.HasPrefix(class, "page-") {
					return fmt.Errorf("page stylesheet contains non-page class .%s", class)
				}
				continue
			}
			if !cssCatalogClasses[class] {
				return fmt.Errorf("selector uses class outside the component, utility, and page-hook catalog: .%s", class)
			}
		}
	}
	return nil
}

func checkComponentDescendants(selectors [][]byte) error {
	for _, group := range selectors {
		for _, raw := range strings.Split(string(group), ",") {
			selector := strings.TrimSpace(raw)
			subject := cssBareElementSubject.FindStringSubmatchIndex(selector)
			if subject == nil {
				continue
			}
			element := strings.ToLower(selector[subject[2]:subject[3]])
			parent := strings.TrimSpace(selector[:subject[0]])
			classes := cssClassSelector.FindAllStringSubmatch(parent, -1)
			if len(classes) == 0 {
				continue
			}
			block := strings.TrimPrefix(classes[len(classes)-1][1], "-")
			if !cssAllowedOwnedElements[block][element] {
				return fmt.Errorf("bare %s selector is used under a non-owning component: %s", element, selector)
			}
		}
	}
	return nil
}

func cssValues(values []css.Token) string {
	var value strings.Builder
	for _, token := range values {
		value.Write(token.Data)
	}
	return value.String()
}

func allowedTokenValue(value string) bool {
	value = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(strings.TrimSuffix(value, "!important")), ";"))
	if value == "transparent" || value == "auto" || value == "none" || value == "normal" || value == "inherit" || strings.Contains(value, "var(") || strings.Contains(value, "env(safe-area-inset-") {
		return true
	}
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return false
	}
	for _, field := range fields {
		if field != "0" {
			return false
		}
	}
	return true
}

func containsLayerNamed(layers []string, name string) bool {
	for _, layer := range layers {
		if strings.HasPrefix(layer, "@layer "+name) {
			return true
		}
	}
	return false
}

func checkImportantDeclarations(data []byte) error {
	var pending strings.Builder
	var exceptionStack []bool
	quote := byte(0)
	for i := 0; i < len(data); i++ {
		if quote != 0 {
			if data[i] == '\\' {
				i++
				continue
			}
			if data[i] == quote {
				quote = 0
			}
			continue
		}
		if data[i] == '/' && i+1 < len(data) && data[i+1] == '*' {
			end := strings.Index(string(data[i+2:]), "*/")
			if end < 0 {
				return fmt.Errorf("contains an unterminated CSS comment")
			}
			i += end + 3
			continue
		}
		if data[i] == '\'' || data[i] == '"' {
			quote = data[i]
			continue
		}
		if i+10 <= len(data) && string(data[i:i+10]) == "!important" {
			allowed := false
			for _, exception := range exceptionStack {
				allowed = allowed || exception
			}
			if !allowed {
				return fmt.Errorf("contains !important outside an allowed exception")
			}
		}
		switch data[i] {
		case '{':
			context := pending.String()
			exception := strings.Contains(context, "@media print") || strings.Contains(context, "@media (prefers-reduced-motion: reduce)")
			exceptionStack = append(exceptionStack, exception)
			pending.Reset()
		case '}':
			if len(exceptionStack) > 0 {
				exceptionStack = exceptionStack[:len(exceptionStack)-1]
			}
			pending.Reset()
		case ';':
			pending.Reset()
		default:
			pending.WriteByte(data[i])
		}
	}
	return nil
}

func forbiddenLogicalProperty(property string) bool {
	property = strings.ToLower(strings.TrimSpace(property))
	if property == "left" || property == "right" || property == "top" || property == "bottom" {
		return true
	}
	for _, prefix := range []string{"margin", "padding", "inset", "border"} {
		for _, side := range []string{"left", "right", "top", "bottom"} {
			if property == prefix+"-"+side {
				return true
			}
		}
	}
	return false
}

func forbiddenLogicalSizeProperty(property string) bool {
	switch strings.ToLower(strings.TrimSpace(property)) {
	case "inline-size", "block-size", "min-inline-size", "max-inline-size", "min-block-size", "max-block-size":
		return true
	default:
		return false
	}
}

func TestCSSSizingUsesPhysicalAxes(t *testing.T) {
	for _, property := range []string{"inline-size", "block-size", "min-inline-size", "max-inline-size", "min-block-size", "max-block-size"} {
		if !forbiddenLogicalSizeProperty(property) {
			t.Errorf("logical sizing property %q was not rejected", property)
		}
	}
	for _, property := range []string{"width", "height", "min-width", "max-width", "min-height", "max-height", "margin-inline", "padding-block"} {
		if forbiddenLogicalSizeProperty(property) {
			t.Errorf("physical or direction-dependent property %q was rejected", property)
		}
	}
}

func containsLayer(layers []string) bool {
	for _, layer := range layers {
		if strings.HasPrefix(layer, "@layer") {
			return true
		}
	}
	return false
}

func checkComponentSpecificity(selectors [][]byte) error {
	for _, group := range selectors {
		for _, raw := range strings.Split(string(group), ",") {
			selector := strings.TrimSpace(raw)
			ids := strings.Count(selector, "#")
			classes := strings.Count(selector, ".") + strings.Count(selector, "[") + strings.Count(selector, ":")
			types := regexp.MustCompile(`(^|[\s>+~])([a-zA-Z][a-zA-Z0-9-]*)`).FindAllStringSubmatch(selector, -1)
			if ids > 0 || classes > 4 || len(types) > 1 {
				return fmt.Errorf("component selector exceeds specificity (0,4,1): %s", selector)
			}
		}
	}
	return nil
}
