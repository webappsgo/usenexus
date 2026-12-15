package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed locales/*.json
var localeFS embed.FS

type locale struct {
	Messages map[string]string
	Plurals  map[string]map[string]string
	Metadata metadata
}

type metadata struct {
	Language   string `json:"language"`
	Name       string `json:"name"`
	NativeName string `json:"native_name"`
	Direction  string `json:"direction"`
	Version    string `json:"version"`
}

var locales = loadLocales()

func loadLocales() map[string]locale {
	result := make(map[string]locale, len(languageRegistry))
	for _, language := range languageRegistry {
		data, err := localeFS.ReadFile("locales/" + language.Code + ".json")
		if err != nil {
			panic(fmt.Sprintf("i18n: read embedded locale %s: %v", language.Code, err))
		}
		var document map[string]json.RawMessage
		if err := json.Unmarshal(data, &document); err != nil {
			panic(fmt.Sprintf("i18n: parse embedded locale %s: %v", language.Code, err))
		}
		var meta metadata
		if err := json.Unmarshal(document["meta"], &meta); err != nil {
			panic(fmt.Sprintf("i18n: parse metadata for locale %s: %v", language.Code, err))
		}
		current := locale{Messages: make(map[string]string), Plurals: make(map[string]map[string]string), Metadata: meta}
		for section, raw := range document {
			if section == "meta" {
				continue
			}
			var value any
			if err := json.Unmarshal(raw, &value); err != nil {
				panic(fmt.Sprintf("i18n: parse %s section in locale %s: %v", section, language.Code, err))
			}
			if section == "plurals" {
				flattenPluralMessages("plurals", value, current.Plurals)
				continue
			}
			flattenMessages(section, value, current.Messages)
		}
		result[language.Code] = current
	}
	return result
}

func flattenMessages(prefix string, value any, target map[string]string) {
	switch node := value.(type) {
	case map[string]any:
		for key, child := range node {
			childPrefix := key
			if prefix != "" {
				childPrefix = prefix + "." + key
			}
			flattenMessages(childPrefix, child, target)
		}
	case string:
		target[prefix] = node
	}
}

func flattenPluralMessages(prefix string, value any, target map[string]map[string]string) {
	nodes, ok := value.(map[string]any)
	if !ok {
		return
	}
	for key, child := range nodes {
		childPrefix := prefix + "." + key
		categories, categoryMap := child.(map[string]any)
		if !categoryMap {
			flattenPluralMessages(childPrefix, child, target)
			continue
		}
		messages := make(map[string]string, len(categories))
		for category, text := range categories {
			if value, isText := text.(string); isText {
				messages[category] = value
			}
		}
		if len(messages) > 0 {
			target[childPrefix] = messages
		}
	}
}

// Translate returns a message, falling back to English and then the key.
func Translate(lang, key string) string {
	lang = NormalizeLanguage(lang)
	if value, ok := locales[lang].Messages[key]; ok {
		return value
	}
	if value, ok := locales[lang].Plurals[key]; ok {
		return value["other"]
	}
	if value, ok := locales["en"].Messages[key]; ok {
		return value
	}
	if value, ok := locales["en"].Plurals[key]; ok {
		return value["other"]
	}
	return key
}

// TranslateFormat substitutes named tokens literally. Missing values stay visible.
func TranslateFormat(lang, key string, args map[string]string) string {
	result := Translate(lang, key)
	return placeholderPattern.ReplaceAllStringFunc(result, func(token string) string {
		name := strings.TrimSuffix(strings.TrimPrefix(token, "{"), "}")
		if value, ok := args[name]; ok {
			return value
		}
		return token
	})
}

// TranslatePlural selects a CLDR category and renders a plural message.
func TranslatePlural(lang, key string, count int) string {
	lang = NormalizeLanguage(lang)
	message, ok := locales[lang].Plurals[key]
	if !ok {
		message, ok = locales["en"].Plurals[key]
	}
	if !ok {
		return key
	}
	if count == 0 {
		if value, exists := message["zero"]; exists {
			return strings.ReplaceAll(value, "{count}", "0")
		}
	}
	category := pluralCategory(lang, count)
	if value, exists := message[category]; exists {
		return strings.ReplaceAll(value, "{count}", fmt.Sprint(count))
	}
	if value, exists := message["other"]; exists {
		return strings.ReplaceAll(value, "{count}", fmt.Sprint(count))
	}
	return key
}

// LocaleJSON returns an embedded locale document for the browser translation loader.
func LocaleJSON(lang string) ([]byte, error) {
	language, ok := languageFor(lang)
	if !ok {
		return nil, fs.ErrNotExist
	}
	return localeFS.ReadFile("locales/" + language.Code + ".json")
}

// LocaleHandler serves the embedded JSON locale without filesystem access.
func LocaleHandler(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/locales/"), ".json")
	data, err := LocaleJSON(code)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	_, _ = w.Write(data)
}
