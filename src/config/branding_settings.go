package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

var brandingMetaName = regexp.MustCompile(`^[a-z0-9:_.-]+$`)
var verificationMetaAttribute = regexp.MustCompile(`^[A-Za-z0-9_:-]+$`)
var verificationProviderPatterns = map[string]*regexp.Regexp{
	"Google":    regexp.MustCompile(`^[A-Za-z0-9_-]{1,43}$`),
	"Bing":      regexp.MustCompile(`^[A-F0-9]{1,32}$`),
	"Yandex":    regexp.MustCompile(`^[a-f0-9]{1,32}$`),
	"Baidu":     regexp.MustCompile(`^[A-Za-z0-9]{1,32}$`),
	"Pinterest": regexp.MustCompile(`^[a-f0-9]{1,32}$`),
	"Facebook":  regexp.MustCompile(`^[a-z0-9]{1,64}$`),
}

var ErrBrandingImageTooLarge = errors.New("branding data URI exceeds 256 KiB decoded")

// ValidateBrandingSettings checks the branding and SEO fields defined by the admin contract.
func ValidateBrandingSettings(branding BrandingConfig, seo SEOConfig, ui WebUIConfig) error {
	for _, entry := range []struct {
		name  string
		value BrandingPageContentConfig
	}{{"header", branding.Content.Header}, {"about", branding.Content.About}, {"privacy", branding.Content.Privacy}, {"footer", branding.Content.Footer}, {"terms", branding.Content.Terms}} {
		if entry.value.Format == "" && len(entry.value.Body) == 0 {
			continue
		}
		if err := ValidateBrandingPageContent(entry.name, entry.value); err != nil {
			return err
		}
	}
	if ui.Theme != "dark" && ui.Theme != "light" && ui.Theme != "auto" {
		return errors.New("theme must be dark, light, or auto")
	}
	if ui.Accent != "" && !regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`).MatchString(ui.Accent) {
		return errors.New("accent color must be a six-digit #RRGGBB value")
	}
	if len(seo.TitleSeparator) > 8 {
		return errors.New("title separator must be at most 8 characters")
	}
	if seo.Sitemap.MaxURLs < 1 || seo.Sitemap.MaxURLs > 50000 {
		return errors.New("sitemap max_urls must be between 1 and 50000")
	}
	if seo.Canonical != "" {
		parsed, err := url.Parse(seo.Canonical)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
			return errors.New("canonical URL must be an absolute HTTPS URL")
		}
	}
	if seo.OpenGraph.Type != "" && !regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`).MatchString(seo.OpenGraph.Type) {
		return errors.New("OpenGraph type is invalid")
	}
	if seo.Twitter.Card != "" && seo.Twitter.Card != "summary" && seo.Twitter.Card != "summary_large_image" {
		return errors.New("the Twitter card must be summary or summary_large_image")
	}
	if len(seo.MetaTags) > 20 {
		return errors.New("at most 20 custom meta tags are allowed")
	}
	if err := ValidateSiteVerificationConfig(seo.Verification); err != nil {
		return err
	}
	for name := range seo.MetaTags {
		if !brandingMetaName.MatchString(name) {
			return fmt.Errorf("custom meta tag name %q is invalid", name)
		}
	}
	for name, value := range map[string]string{"logo": branding.Logo, "favicon": branding.Favicon, "seo.og_image": seo.OGImage} {
		if err := validateBrandingImage(name, value); err != nil {
			return err
		}
	}
	return nil
}

// ValidateSiteVerificationConfig validates provider codes and custom verification tags.
func ValidateSiteVerificationConfig(verification VerificationConfig) error {
	providers := []struct {
		name, value string
	}{
		{"Google", verification.Google}, {"Bing", verification.Bing},
		{"Yandex", verification.Yandex}, {"Baidu", verification.Baidu},
		{"Pinterest", verification.Pinterest}, {"Facebook", verification.Facebook},
	}
	for _, provider := range providers {
		if provider.value != "" && !verificationProviderPatterns[provider.name].MatchString(provider.value) {
			return fmt.Errorf("%s site verification code has an invalid format", provider.name)
		}
	}
	for index, tag := range verification.Custom {
		if (tag.Name == "") == (tag.Property == "") {
			return fmt.Errorf("custom verification tag %d must set exactly one of name or property", index+1)
		}
		attribute := tag.Name
		if attribute == "" {
			attribute = tag.Property
		}
		if !verificationMetaAttribute.MatchString(attribute) {
			return fmt.Errorf("custom verification tag %d has an invalid name or property", index+1)
		}
		if strings.TrimSpace(tag.Content) == "" || utf8.RuneCountInString(tag.Content) > 256 {
			return fmt.Errorf("custom verification tag %d content must contain 1 to 256 characters", index+1)
		}
	}
	return nil
}

func validateBrandingImage(name, value string) error {
	if value == "" {
		return nil
	}
	if strings.HasPrefix(value, "https://") {
		parsed, err := url.Parse(value)
		if err == nil && parsed.Host != "" {
			return nil
		}
		return fmt.Errorf("%s must be an absolute HTTPS URL", name)
	}
	if strings.HasPrefix(value, "data:") {
		mediaType, data, err := DecodeBrandingDataURI(value)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		for _, allowed := range []string{"image/png", "image/jpeg", "image/webp", "image/x-icon", "image/svg+xml"} {
			if mediaType == allowed {
				if len(data) == 0 {
					return fmt.Errorf("%s data URI is empty", name)
				}
				return nil
			}
		}
		return fmt.Errorf("%s data URI has an unsupported image type", name)
	}
	if filepath.Base(value) != value || strings.ContainsAny(value, "\\\x00\r\n") {
		return fmt.Errorf("%s must be a URL, data URI, or asset file name", name)
	}
	switch strings.ToLower(filepath.Ext(value)) {
	case ".svg", ".png", ".ico", ".webp", ".jpg":
		return nil
	}
	return fmt.Errorf("%s asset file extension is unsupported", name)
}

// DecodeBrandingDataURI parses an image data URI and enforces its decoded byte limit.
func DecodeBrandingDataURI(value string) (string, []byte, error) {
	metadata, encoded, found := strings.Cut(strings.TrimPrefix(value, "data:"), ",")
	if !strings.HasPrefix(value, "data:") || !found {
		return "", nil, errors.New("data URI is malformed")
	}
	mediaType, parameters, _ := strings.Cut(metadata, ";")
	if mediaType == "" {
		return "", nil, ErrBrandingImageTooLarge
	}
	isBase64 := false
	for _, parameter := range strings.Split(parameters, ";") {
		if parameter == "base64" {
			isBase64 = true
		}
	}
	maxEncoded := 3 * (256 << 10)
	if isBase64 {
		maxEncoded = 4*((256<<10+2)/3) + 4
	}
	if len(encoded) > maxEncoded {
		return "", nil, ErrBrandingImageTooLarge
	}
	var data []byte
	var err error
	if isBase64 {
		data, err = base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			data, err = base64.RawStdEncoding.DecodeString(encoded)
		}
	} else {
		var decoded string
		decoded, err = url.PathUnescape(encoded)
		data = []byte(decoded)
	}
	if err != nil {
		return "", nil, errors.New("data URI is malformed")
	}
	if len(data) > 256<<10 {
		return "", nil, ErrBrandingImageTooLarge
	}
	return mediaType, data, nil
}

// SaveBrandingSettings writes branding, SEO, and web.ui to their dedicated branding area file.
func SaveBrandingSettings(configPath string, branding BrandingConfig, seo SEOConfig, ui WebUIConfig) error {
	if configPath == "" {
		return errors.New("configuration path is required")
	}
	if err := ValidateBrandingSettings(branding, seo, ui); err != nil {
		return err
	}
	for _, value := range []string{branding.Logo, branding.Favicon, seo.OGImage} {
		if value == "" || strings.HasPrefix(value, "https://") || strings.HasPrefix(value, "data:") {
			continue
		}
		assetPath := filepath.Join(filepath.Dir(configPath), "assets", value)
		info, err := os.Lstat(assetPath)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 2<<20 {
			return fmt.Errorf("branding asset %q must be a regular file of at most 2 MiB in assets", value)
		}
	}
	_, document, err := readAreaDocumentForSave(configPath, "branding.yml")
	if err != nil {
		return err
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	brandNode := ensureYAMLMapValue(server, "branding")
	setYAMLScalar(brandNode, "title", branding.Title, "!!str")
	setYAMLScalar(brandNode, "tagline", branding.Tagline, "!!str")
	setYAMLScalar(brandNode, "description", branding.Description, "!!str")
	setYAMLScalar(brandNode, "favicon", branding.Favicon, "!!str")
	setYAMLScalar(brandNode, "logo", branding.Logo, "!!str")
	seoNode := ensureYAMLMapValue(server, "seo")
	setYAMLSequence(seoNode, "keywords", seo.Keywords)
	setYAMLScalar(seoNode, "author", seo.Author, "!!str")
	setYAMLScalar(seoNode, "og_image", seo.OGImage, "!!str")
	setYAMLScalar(seoNode, "twitter_handle", seo.TwitterHandle, "!!str")
	setYAMLScalar(seoNode, "title_separator", seo.TitleSeparator, "!!str")
	setYAMLScalar(seoNode, "canonical", seo.Canonical, "!!str")
	setYAMLScalar(seoNode, "noindex", fmt.Sprint(seo.NoIndex), "!!bool")
	verification := ensureYAMLMapValue(seoNode, "verification")
	for _, item := range []struct{ key, value string }{
		{"google", seo.Verification.Google}, {"bing", seo.Verification.Bing},
		{"yandex", seo.Verification.Yandex}, {"baidu", seo.Verification.Baidu},
		{"pinterest", seo.Verification.Pinterest}, {"facebook", seo.Verification.Facebook},
	} {
		setYAMLScalar(verification, item.key, item.value, "!!str")
	}
	customVerification := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, tag := range seo.Verification.Custom {
		entry := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		if tag.Name != "" {
			entry.Content = append(entry.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "name"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: tag.Name})
		}
		if tag.Property != "" {
			entry.Content = append(entry.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "property"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: tag.Property})
		}
		entry.Content = append(entry.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "content"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: tag.Content})
		customVerification.Content = append(customVerification.Content, entry)
	}
	setYAMLNode(verification, "custom", customVerification)
	sitemap := ensureYAMLMapValue(seoNode, "sitemap")
	setYAMLScalar(sitemap, "max_urls", fmt.Sprint(seo.Sitemap.MaxURLs), "!!int")
	setYAMLScalar(sitemap, "include_images", fmt.Sprint(seo.Sitemap.IncludeImages), "!!bool")
	meta := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for name, value := range seo.MetaTags {
		meta.Content = append(meta.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: name}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value})
	}
	setYAMLNode(seoNode, "meta_tags", meta)
	openGraph := ensureYAMLMapValue(seoNode, "opengraph")
	setYAMLScalar(openGraph, "enabled", fmt.Sprint(seo.OpenGraph.Enabled), "!!bool")
	setYAMLScalar(openGraph, "type", seo.OpenGraph.Type, "!!str")
	setYAMLScalar(openGraph, "site_name", seo.OpenGraph.SiteName, "!!str")
	twitter := ensureYAMLMapValue(seoNode, "twitter")
	setYAMLScalar(twitter, "enabled", fmt.Sprint(seo.Twitter.Enabled), "!!bool")
	setYAMLScalar(twitter, "card", seo.Twitter.Card, "!!str")
	setYAMLScalar(twitter, "creator", seo.Twitter.Creator, "!!str")
	web := ensureYAMLMapValue(document.Content[0], "web")
	uiNode := ensureYAMLMapValue(web, "ui")
	setYAMLScalar(uiNode, "theme", ui.Theme, "!!str")
	setYAMLScalar(uiNode, "accent", ui.Accent, "!!str")
	return saveAreaDocument(configPath, "branding.yml", document)
}
