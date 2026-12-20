package banner

import (
	"strings"
	"testing"
)

func TestRenderBuildsOrderedServerBannerAndFirstRunLines(t *testing.T) {
	banner := Render(ServerBannerInfo{
		AppName: "usenexus", Version: "1.2.3", AppMode: "development [debugging]",
		StartupDatetime: "December 05, 2026 at 10:30:00 EST",
		RunningAs:       "usenexus usenexus", ListenerAddresses: []string{"203.0.113.10:443"},
		URLs: []string{"https://news.example.test"}, OnionURL: "http://example.onion",
		I2PURL: "http://example.b32.i2p", SMTPAddresses: []string{"mail.example.test:2525"},
		AdminToken: "adm_once", SetupURL: "https://news.example.test/server/administration/setup", Lang: "en",
	})
	if got := strings.Join(banner.After, "\n"); got != "Setup URL: https://news.example.test/server/administration/setup" {
		t.Fatalf("post-banner disclosures = %q", got)
	}
	if len(banner.Groups) != 1 {
		t.Fatalf("groups = %d, want one ordered group", len(banner.Groups))
	}
	var lines []string
	for _, group := range banner.Groups {
		for _, line := range group {
			lines = append(lines, line.Plain)
		}
	}
	want := []string{
		"usenexus: 1.2.3", "mode: development [debugging]", "running as: usenexus usenexus",
		"listening on: 203.0.113.10:443",
		"http://example.onion", "http://example.b32.i2p",
		"smtp: mail.example.test:2525", "https://news.example.test",
		"token: adm_once (shown once)", "started on December 05, 2026 at 10:30:00 EST",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("banner lines = %#v, want %#v", lines, want)
	}
	if banner.MicroName != "usenexus" || banner.MicroURL != "https://news.example.test" || banner.MicroToken != "adm_once" {
		t.Fatalf("small layout values = %#v %q %q", banner.MicroName, banner.MicroURL, banner.MicroToken)
	}
}

func TestRenderOmitsOptionalStartupLines(t *testing.T) {
	banner := Render(ServerBannerInfo{AppName: "usenexus", AppMode: "production", StartupDatetime: "now", Lang: "en"})
	if len(banner.After) != 0 || len(banner.Groups) != 1 {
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
