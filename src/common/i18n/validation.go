package i18n

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"
)

var (
	placeholderPattern = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)\}`)
	formatVerbPattern  = regexp.MustCompile(`%[sd]`)
	positionPattern    = regexp.MustCompile(`\{[0-9]+\}`)
)

type parsedCatalog struct {
	meta     metadata
	messages map[string]string
	plurals  map[string]map[string]string
}

// ValidateLocales checks registry/file parity, metadata, messages, placeholders, and plurals.
func ValidateLocales() error {
	files, err := fs.Glob(localeFS, "locales/*.json")
	if err != nil {
		return fmt.Errorf("list embedded locale files: %w", err)
	}
	if len(files) != len(languageRegistry) {
		return fmt.Errorf("embedded locale count is %d; registry count is %d", len(files), len(languageRegistry))
	}
	allowedFiles := make(map[string]bool, len(languageRegistry))
	catalogs := make(map[string]parsedCatalog, len(languageRegistry))
	for _, language := range languageRegistry {
		filename := "locales/" + language.Code + ".json"
		allowedFiles[filename] = true
		data, err := localeFS.ReadFile(filename)
		if err != nil {
			return fmt.Errorf("read locale %s: %w", language.Code, err)
		}
		catalog, err := parseCatalog(data)
		if err != nil {
			return fmt.Errorf("parse locale %s: %w", language.Code, err)
		}
		if catalog.meta.Language != language.Code || catalog.meta.Name != language.Name || catalog.meta.NativeName != language.NativeName || catalog.meta.Direction != language.Direction {
			return fmt.Errorf("locale %s metadata does not match registry", language.Code)
		}
		if catalog.meta.Version == "" {
			return fmt.Errorf("locale %s has no metadata version", language.Code)
		}
		catalogs[language.Code] = catalog
	}
	for _, filename := range files {
		if !allowedFiles[filename] {
			return fmt.Errorf("embedded locale file %s has no registry entry", filename)
		}
	}
	english := catalogs["en"]
	for _, language := range languageRegistry {
		catalog := catalogs[language.Code]
		if err := equalKeySets(english.messages, catalog.messages, "message", language.Code); err != nil {
			return err
		}
		if err := equalKeySets(english.plurals, catalog.plurals, "plural message", language.Code); err != nil {
			return err
		}
		if err := validateMessages(catalog, language.Code); err != nil {
			return err
		}
		if err := validatePlaceholderParity(english, catalog, language.Code); err != nil {
			return err
		}
		if err := validatePluralParity(catalog, language); err != nil {
			return err
		}
	}
	return nil
}

func parseCatalog(data []byte) (parsedCatalog, error) {
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		return parsedCatalog{}, err
	}
	metaMap, ok := document["meta"].(map[string]any)
	if !ok {
		return parsedCatalog{}, fmt.Errorf("metadata object is missing")
	}
	metadataJSON, err := json.Marshal(metaMap)
	if err != nil {
		return parsedCatalog{}, err
	}
	var meta metadata
	if err := json.Unmarshal(metadataJSON, &meta); err != nil {
		return parsedCatalog{}, err
	}
	result := parsedCatalog{meta: meta, messages: make(map[string]string), plurals: make(map[string]map[string]string)}
	for section, value := range document {
		if section == "meta" {
			continue
		}
		if section == "plurals" {
			if err := flattenCatalogPlurals("plurals", value, result.plurals); err != nil {
				return parsedCatalog{}, err
			}
			continue
		}
		if err := flattenCatalogMessages(section, value, result.messages); err != nil {
			return parsedCatalog{}, err
		}
	}
	return result, nil
}

func flattenCatalogMessages(prefix string, value any, target map[string]string) error {
	switch node := value.(type) {
	case map[string]any:
		for key, child := range node {
			if err := flattenCatalogMessages(prefix+"."+key, child, target); err != nil {
				return err
			}
		}
	case string:
		target[prefix] = node
	default:
		return fmt.Errorf("%s must contain only strings or nested objects", prefix)
	}
	return nil
}

func flattenCatalogPlurals(prefix string, value any, target map[string]map[string]string) error {
	objects, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("%s must be an object", prefix)
	}
	for key, child := range objects {
		messageKey := prefix + "." + key
		categories, ok := child.(map[string]any)
		if !ok {
			return fmt.Errorf("%s must contain plural categories", messageKey)
		}
		message := make(map[string]string, len(categories))
		for category, text := range categories {
			value, ok := text.(string)
			if !ok {
				return fmt.Errorf("%s.%s must be a string", messageKey, category)
			}
			message[category] = value
		}
		target[messageKey] = message
	}
	return nil
}

func equalKeySets[A any, B any](expected map[string]A, actual map[string]B, description, lang string) error {
	if len(expected) != len(actual) {
		return fmt.Errorf("locale %s has %d %s keys; English has %d", lang, len(actual), description, len(expected))
	}
	for key := range expected {
		if _, ok := actual[key]; !ok {
			return fmt.Errorf("locale %s is missing %s key %s", lang, description, key)
		}
	}
	return nil
}

func validateMessages(catalog parsedCatalog, lang string) error {
	for key, message := range catalog.messages {
		if strings.TrimSpace(message) == "" {
			return fmt.Errorf("locale %s has an empty message at %s", lang, key)
		}
		if err := validateTextValue(message); err != nil {
			return fmt.Errorf("locale %s message %s: %w", lang, key, err)
		}
	}
	for key, message := range catalog.plurals {
		for category, value := range message {
			if strings.TrimSpace(value) == "" {
				return fmt.Errorf("locale %s has an empty plural message at %s.%s", lang, key, category)
			}
			if err := validateTextValue(value); err != nil {
				return fmt.Errorf("locale %s plural message %s.%s: %w", lang, key, category, err)
			}
		}
	}
	return nil
}

func validateTextValue(value string) error {
	if formatVerbPattern.MatchString(value) {
		return fmt.Errorf("printf verbs are forbidden")
	}
	if positionPattern.MatchString(value) {
		return fmt.Errorf("positional placeholders are forbidden")
	}
	return nil
}

func validatePlaceholderParity(english, translated parsedCatalog, lang string) error {
	for key, source := range english.messages {
		if !sameStrings(placeholders(source), placeholders(translated.messages[key])) {
			return fmt.Errorf("locale %s message %s has different interpolation variables from English", lang, key)
		}
	}
	for key, source := range english.plurals {
		translatedPlural := translated.plurals[key]
		expected := make(map[string]bool)
		for _, sourceText := range source {
			for _, placeholder := range placeholders(sourceText) {
				if placeholder != "count" {
					expected[placeholder] = true
				}
			}
		}
		for category, text := range translatedPlural {
			for _, placeholder := range placeholders(text) {
				if placeholder == "count" {
					continue
				}
				if !expected[placeholder] {
					return fmt.Errorf("locale %s plural %s.%s has unexpected placeholder {%s}", lang, key, category, placeholder)
				}
			}
			for placeholder := range expected {
				if !contains(placeholders(text), placeholder) {
					return fmt.Errorf("locale %s plural %s.%s is missing placeholder {%s}", lang, key, category, placeholder)
				}
			}
		}
	}
	return nil
}

func validatePluralParity(catalog parsedCatalog, language Language) error {
	required := make(map[string]bool, len(language.PluralCategories))
	for _, category := range language.PluralCategories {
		required[category] = true
	}
	for key, message := range catalog.plurals {
		if _, ok := message["other"]; !ok {
			return fmt.Errorf("locale %s plural %s has no other category", language.Code, key)
		}
		for category := range required {
			if _, ok := message[category]; !ok {
				return fmt.Errorf("locale %s plural %s is missing required category %s", language.Code, key, category)
			}
		}
		for category := range message {
			if category == "zero" && !required[category] {
				continue
			}
			if !required[category] {
				return fmt.Errorf("locale %s plural %s has unsupported category %s", language.Code, key, category)
			}
		}
	}
	return nil
}

func placeholders(value string) []string {
	matches := placeholderPattern.FindAllStringSubmatch(value, -1)
	result := make([]string, 0, len(matches))
	for _, match := range matches {
		result = append(result, match[1])
	}
	sort.Strings(result)
	return result
}

func sameStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func contains(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}
