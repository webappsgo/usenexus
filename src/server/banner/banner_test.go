package banner

import (
	"strings"
	"testing"
)

func TestRenderBuildsOrderedServerBannerAndFirstRunLines(t *testing.T) {
	banner := Render(ServerBannerInfo{
		AppName: "usenexus", Version: "1.2.3", AppMode: "development [debugging]",
		StartupDatetime: "December 05, 2026 at 10:30:00 EST",
		URLs:            []string{"https://news.example.test"}, OnionURL: "http://example.onion",
		I2PURL: "http://example.b32.i2p", SMTPAddress: "mail.example.test:2525",
		AdminToken: "adm_once", SetupURL: "https://news.example.test/server/administration/setup", Lang: "en",
	})
	if got := strings.Join(banner.After, "\n"); got != "Admin token (shown once): adm_once\nSetup URL: https://news.example.test/server/administration/setup" {
		t.Fatalf("post-banner disclosures = %q", got)
	}
	if len(banner.Groups) != 4 {
		t.Fatalf("groups = %d, want header, mode, endpoints, and listener details", len(banner.Groups))
	}
	var lines []string
	for _, group := range banner.Groups {
		for _, line := range group {
			lines = append(lines, line.Plain)
		}
	}
	want := []string{
		"usenexus · 1.2.3", "Running in mode: development [debugging]",
		"Tor: http://example.onion", "I2P: http://example.b32.i2p",
		"SMTP: mail.example.test:2525", "Listening on https://news.example.test",
		"Server started on December 05, 2026 at 10:30:00 EST",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("banner lines = %#v, want %#v", lines, want)
	}
	if banner.Micro != "usenexus https://news.example.test" {
		t.Fatalf("small layout line = %q", banner.Micro)
	}
}

func TestRenderOmitsOptionalStartupLines(t *testing.T) {
	banner := Render(ServerBannerInfo{AppName: "usenexus", AppMode: "production", StartupDatetime: "now", Lang: "en"})
	if len(banner.After) != 0 || len(banner.Groups) != 3 {
		t.Fatalf("default banner has unexpected groups or disclosures: %#v", banner)
	}
	for _, group := range banner.Groups {
		for _, line := range group {
			if strings.Contains(line.Plain, "Tor:") || strings.Contains(line.Plain, "I2P:") || strings.Contains(line.Plain, "SMTP:") {
				t.Fatalf("optional service line rendered while inactive: %q", line.Plain)
			}
		}
	}
}
