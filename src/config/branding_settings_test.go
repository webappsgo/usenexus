package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestDecodeBrandingDataURIUsesDecodedByteLimit(t *testing.T) {
	for _, size := range []int{256 << 10, (256 << 10) + 1} {
		uri := "data:image/png;base64," + base64.StdEncoding.EncodeToString(make([]byte, size))
		mediaType, decoded, err := DecodeBrandingDataURI(uri)
		if size <= 256<<10 {
			if err != nil || mediaType != "image/png" || len(decoded) != size {
				t.Fatalf("decode %d bytes = %q, %d bytes, %v", size, mediaType, len(decoded), err)
			}
		} else if err != ErrBrandingImageTooLarge {
			t.Fatalf("oversized data URI returned %v", err)
		}
	}
}

func TestSiteVerificationValidationAndPersistence(t *testing.T) {
	verification := VerificationConfig{
		Google: "abc_123-XYZ", Bing: "ABCDEF0123456789ABCDEF0123456789",
		Yandex: "abcdef0123456789abcdef0123456789", Baidu: "siteCode123",
		Pinterest: "abcdef0123456789abcdef0123456789", Facebook: "domain123",
		Custom: []VerificationMetaTag{{Name: "norton-safeweb-site-verification", Content: "token"}, {Property: "fb:app_id", Content: "123456789"}},
	}
	branding, seo, ui := Default().Server.Branding, Default().Server.SEO, Default().Web.UI
	seo.Sitemap.MaxURLs = 23
	seo.Sitemap.IncludeImages = true
	seo.Verification = verification
	if err := ValidateBrandingSettings(branding, seo, ui); err != nil {
		t.Fatalf("valid verification settings rejected: %v", err)
	}
	for _, invalid := range []VerificationConfig{
		{Google: "contains spaces"},
		{Bing: "abcdef0123456789abcdef0123456789"},
		{Yandex: "ABCDEF0123456789"},
		{Custom: []VerificationMetaTag{{Name: "bad\" name", Content: "value"}}},
		{Custom: []VerificationMetaTag{{Name: "custom", Property: "custom", Content: "value"}}},
		{Custom: []VerificationMetaTag{{Name: "custom", Content: strings.Repeat("x", 257)}}},
	} {
		if err := ValidateSiteVerificationConfig(invalid); err == nil {
			t.Errorf("invalid verification settings were accepted: %+v", invalid)
		}
	}
	invalidSEO := seo
	invalidSEO.Sitemap.MaxURLs = 50001
	if err := ValidateBrandingSettings(branding, invalidSEO, ui); err == nil {
		t.Fatal("sitemap max_urls above the protocol limit was accepted")
	}

	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveBrandingSettings(configPath, branding, seo, ui); err != nil {
		t.Fatalf("save verification settings: %v", err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var saved struct {
		Server struct {
			SEO SEOConfig `yaml:"seo"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(data, &saved); err != nil {
		t.Fatalf("decode saved branding settings: %v", err)
	}
	if got := saved.Server.SEO.Verification; len(got.Custom) != 2 || got.Google != verification.Google || got.Custom[1].Property != "fb:app_id" {
		t.Fatalf("verification settings did not round-trip: %+v", got)
	}
	if got := saved.Server.SEO.Sitemap; got.MaxURLs != 23 || !got.IncludeImages {
		t.Fatalf("sitemap settings did not round-trip: %+v", got)
	}
}

func TestBrandingDataURILimitAppliesToConfigValidation(t *testing.T) {
	branding := Default().Server.Branding
	seo := Default().Server.SEO
	ui := Default().Web.UI
	branding.Logo = "data:image/png;base64," + base64.StdEncoding.EncodeToString(make([]byte, (256<<10)+1))
	if err := ValidateBrandingSettings(branding, seo, ui); err == nil || !strings.Contains(err.Error(), "256 KiB decoded") {
		t.Fatalf("oversized configured data URI error = %v", err)
	}
}
