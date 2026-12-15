package config

import (
	"errors"
	"fmt"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

// LoadAnnouncementSettings reads announcements from their canonical web.yml area file.
func LoadAnnouncementSettings(configPath string) (WebAnnouncementsConfig, error) {
	settings, _, err := loadAnnouncementSettings(configPath)
	return settings, err
}

func loadAnnouncementSettings(configPath string) (WebAnnouncementsConfig, bool, error) {
	defaults := WebAnnouncementsConfig{Enabled: true}
	if strings.TrimSpace(configPath) == "" {
		return defaults, false, errors.New("configuration path is required")
	}
	_, document, err := readAreaDocument(configPath, "web.yml")
	if err != nil {
		return defaults, false, err
	}
	if err := rejectDuplicateYAMLKeys(document); err != nil {
		return defaults, false, fmt.Errorf("parse web announcement settings: %w", err)
	}
	root := document.Content[0]
	web := yamlMapNode(root, "web")
	if web == nil {
		return defaults, false, nil
	}
	if web.Kind != yaml.MappingNode {
		return defaults, false, errors.New("web in web.yml must be a mapping")
	}
	announcements := yamlMapNode(web, "announcements")
	if announcements == nil {
		return defaults, false, nil
	}
	if err := validateAnnouncementYAMLKeys(announcements, reflect.TypeOf(WebAnnouncementsConfig{}), "web.announcements"); err != nil {
		return defaults, true, err
	}
	settings := defaults
	if err := announcements.Decode(&settings); err != nil {
		return defaults, true, fmt.Errorf("decode web announcement settings: %w", err)
	}
	if err := ValidateAnnouncements(settings); err != nil {
		return defaults, true, err
	}
	return settings, true, nil
}

func validateAnnouncementYAMLKeys(node *yaml.Node, valueType reflect.Type, path string) error {
	for valueType.Kind() == reflect.Pointer {
		valueType = valueType.Elem()
	}
	switch valueType.Kind() {
	case reflect.Struct:
		if node.Kind != yaml.MappingNode {
			return fmt.Errorf("%s must be a mapping", path)
		}
		fields := make(map[string]reflect.Type, valueType.NumField())
		for index := 0; index < valueType.NumField(); index++ {
			field := valueType.Field(index)
			name := strings.Split(field.Tag.Get("yaml"), ",")[0]
			fields[name] = field.Type
		}
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			fieldType, ok := fields[key.Value]
			if !ok {
				return fmt.Errorf("%s.%s is not a supported announcement setting", path, key.Value)
			}
			if err := validateAnnouncementYAMLKeys(value, fieldType, path+"."+key.Value); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		if node.Kind != yaml.SequenceNode {
			return fmt.Errorf("%s must be a sequence", path)
		}
		for index, child := range node.Content {
			if err := validateAnnouncementYAMLKeys(child, valueType.Elem(), fmt.Sprintf("%s[%d]", path, index)); err != nil {
				return err
			}
		}
	case reflect.String:
		if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
			return fmt.Errorf("%s must be a string", path)
		}
	case reflect.Bool:
		if node.Kind != yaml.ScalarNode || node.Tag != "!!bool" || (node.Value != "true" && node.Value != "false") {
			return fmt.Errorf("%s must be a boolean", path)
		}
	}
	return nil
}

// SaveAnnouncementSettings validates and atomically writes web.announcements to server.d/web.yml.
func SaveAnnouncementSettings(configPath string, settings WebAnnouncementsConfig) error {
	if strings.TrimSpace(configPath) == "" {
		return errors.New("configuration path is required")
	}
	if err := ValidateAnnouncements(settings); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "web.yml")
	if err != nil {
		return err
	}
	if err := rejectDuplicateYAMLKeys(document); err != nil {
		return fmt.Errorf("read web announcement settings: %w", err)
	}
	web := ensureYAMLMapValue(document.Content[0], "web")
	announcements := ensureYAMLMapValue(web, "announcements")
	setYAMLScalar(announcements, "enabled", fmt.Sprint(settings.Enabled), "!!bool")
	messages := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, message := range settings.Messages {
		item := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setYAMLScalar(item, "id", message.ID, "!!str")
		setYAMLScalar(item, "type", message.Type, "!!str")
		setYAMLScalar(item, "title", message.Title, "!!str")
		setYAMLScalar(item, "message", message.Message, "!!str")
		setYAMLScalar(item, "start", message.Start, "!!str")
		setYAMLScalar(item, "end", message.End, "!!str")
		setYAMLScalar(item, "dismissible", fmt.Sprint(message.Dismissible), "!!bool")
		messages.Content = append(messages.Content, item)
	}
	setYAMLNode(announcements, "messages", messages)
	return saveAreaDocument(configPath, "web.yml", document)
}
