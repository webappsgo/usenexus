package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

func migrateLegacyBrandingPageContent(configPath string, merged []byte, configuration *Config) error {
	legacy := configuration.Server.Pages.Content
	var mergedDocument yaml.Node
	if err := yaml.Unmarshal(merged, &mergedDocument); err != nil {
		return fmt.Errorf("parse configuration while migrating page content: %w", err)
	}
	if len(mergedDocument.Content) > 0 {
		server := yamlMapNode(mergedDocument.Content[0], "server")
		pages := yamlMapNode(server, "pages")
		legacyContent := yamlMapNode(pages, "content")
		if legacy.About == "" {
			legacy.About = legacyPageContentValue(legacyContent, pages, "about")
		}
		if legacy.Privacy == "" {
			legacy.Privacy = legacyPageContentValue(legacyContent, pages, "privacy")
		}
		if legacy.Terms == "" {
			legacy.Terms = legacyPageContentValue(legacyContent, pages, "terms")
		}
	}
	entries := []struct {
		name    string
		content string
		current *BrandingPageContentConfig
	}{{"about", legacy.About, &configuration.Server.Branding.Content.About}, {"privacy", legacy.Privacy, &configuration.Server.Branding.Content.Privacy}, {"terms", legacy.Terms, &configuration.Server.Branding.Content.Terms}}
	type pendingEntry struct {
		name    string
		content BrandingPageContentConfig
	}
	var pending []pendingEntry
	var migrated []string
	for _, entry := range entries {
		if entry.content == "" {
			continue
		}
		if brandingPageContentIsSetInDropIns(configPath, entry.name) {
			continue
		}
		if len(entry.current.Body) == 0 {
			pending = append(pending, pendingEntry{entry.name, BrandingPageContentConfig{Format: "md", Body: map[string]string{"default": entry.content}}})
		}
		migrated = append(migrated, entry.name)
	}
	if len(migrated) == 0 {
		return nil
	}
	paths := []string{configPath, filepath.Join(filepath.Dir(configPath), "server.d", "pages.yml")}
	for _, path := range paths {
		containsLegacy, err := hasLegacyPageContent(path, migrated)
		if err != nil {
			return err
		}
		if !containsLegacy {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read legacy page configuration %s: %w", filepath.Base(path), err)
		}
		if err := ensureMigrationBackup(path, data); err != nil {
			return err
		}
	}
	for _, entry := range pending {
		if err := SaveBrandingPageContent(configPath, entry.name, entry.content); err != nil {
			return fmt.Errorf("migrate server.pages.content.%s to server.branding.content.%s: %w", entry.name, entry.name, err)
		}
		for _, current := range entries {
			if current.name == entry.name {
				*current.current = entry.content
				break
			}
		}
	}
	for _, path := range paths {
		if err := removeMigratedPageContent(path, migrated); err != nil {
			return err
		}
	}
	return nil
}

func legacyPageContentValue(content, pages *yaml.Node, name string) string {
	if node := yamlMapNode(content, name); node != nil {
		var value string
		if node.Decode(&value) == nil {
			return value
		}
	}
	if page := yamlMapNode(pages, name); page != nil {
		if node := yamlMapNode(page, "content"); node != nil {
			var value string
			if node.Decode(&value) == nil {
				return value
			}
		}
	}
	return ""
}

func brandingPageContentIsSetInDropIns(configPath, name string) bool {
	directory := filepath.Join(filepath.Dir(configPath), "server.d")
	entries, err := os.ReadDir(directory)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if entry.IsDir() || (!strings.HasSuffix(entry.Name(), ".yml") && !strings.HasSuffix(entry.Name(), ".yaml")) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(directory, entry.Name()))
		if err != nil {
			continue
		}
		var document yaml.Node
		if yaml.Unmarshal(data, &document) != nil || len(document.Content) == 0 {
			continue
		}
		branding := yamlMapNode(document.Content[0], "branding")
		if branding == nil {
			server := yamlMapNode(document.Content[0], "server")
			branding = yamlMapNode(server, "branding")
		}
		content := yamlMapNode(branding, "content")
		if yamlMapNode(content, name) != nil {
			return true
		}
	}
	return false
}

func hasLegacyPageContent(path string, pages []string) (bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read legacy page configuration %s: %w", filepath.Base(path), err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) == 0 {
		if err == nil {
			err = errors.New("configuration is empty")
		}
		return false, fmt.Errorf("parse legacy page configuration %s: %w", filepath.Base(path), err)
	}
	server := yamlMapNode(document.Content[0], "server")
	pageSettings := yamlMapNode(server, "pages")
	legacyContent := yamlMapNode(pageSettings, "content")
	for _, page := range pages {
		if yamlMapNode(legacyContent, page) != nil {
			return true, nil
		}
		legacyPage := yamlMapNode(pageSettings, page)
		if yamlMapNode(legacyPage, "content") != nil {
			return true, nil
		}
	}
	return false, nil
}

func removeMigratedPageContent(path string, pages []string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read legacy page configuration %s: %w", filepath.Base(path), err)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("legacy page configuration %s is not a regular file", filepath.Base(path))
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("parse legacy page configuration %s: %w", filepath.Base(path), err)
	}
	if len(document.Content) == 0 {
		return nil
	}
	server := yamlMapNode(document.Content[0], "server")
	pageSettings := yamlMapNode(server, "pages")
	legacyContent := yamlMapNode(pageSettings, "content")
	removed := false
	for _, page := range pages {
		if legacyContent != nil {
			before := len(legacyContent.Content)
			removeYAMLMapValue(legacyContent, page)
			removed = removed || len(legacyContent.Content) != before
		}
		if legacyPage := yamlMapNode(pageSettings, page); legacyPage != nil {
			before := len(legacyPage.Content)
			removeYAMLMapValue(legacyPage, "content")
			if len(legacyPage.Content) != before {
				removed = true
				if len(legacyPage.Content) == 0 {
					removeYAMLMapValue(pageSettings, page)
				}
			}
		}
	}
	if !removed {
		return nil
	}
	if legacyContent != nil && len(legacyContent.Content) == 0 {
		removeYAMLMapValue(pageSettings, "content")
	}
	if pageSettings != nil && len(pageSettings.Content) == 0 {
		removeYAMLMapValue(server, "pages")
	}
	if err := ensureMigrationBackup(path, data); err != nil {
		return err
	}
	if err := saveYAMLConfig(path, &document); err != nil {
		return fmt.Errorf("remove migrated page content from %s: %w", filepath.Base(path), err)
	}
	return nil
}

func ensureMigrationBackup(path string, source []byte) (resultErr error) {
	backup := path + ".bak"
	file, err := os.CreateTemp(filepath.Dir(backup), ".migration-backup-*")
	if err != nil {
		return fmt.Errorf("create migration backup %s: %w", filepath.Base(backup), err)
	}
	tempPath := file.Name()
	defer func() {
		if err := os.Remove(tempPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove temporary migration backup: %w", err))
		}
	}()
	if err := file.Chmod(0600); err != nil {
		return errors.Join(fmt.Errorf("protect migration backup %s: %w", filepath.Base(backup), err), file.Close())
	}
	if _, err := file.Write(source); err != nil {
		return errors.Join(fmt.Errorf("write migration backup %s: %w", filepath.Base(backup), err), file.Close())
	}
	if err := file.Sync(); err != nil {
		return errors.Join(fmt.Errorf("sync migration backup %s: %w", filepath.Base(backup), err), file.Close())
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close migration backup %s: %w", filepath.Base(backup), err)
	}
	if err := os.Link(tempPath, backup); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		return fmt.Errorf("preserve migration backup %s: %w", filepath.Base(backup), err)
	}
	return nil
}
