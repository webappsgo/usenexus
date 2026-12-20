package banner

import (
	"strings"

	common "github.com/webappsgo/usenexus/src/common/banner"
	"github.com/webappsgo/usenexus/src/common/i18n"
)

// ServerBannerInfo contains the resolved values rendered after server startup.
type ServerBannerInfo struct {
	AppName           string
	Version           string
	AppMode           string
	StartupDatetime   string
	RunningAs         string
	ListenerAddresses []string
	URLs              []string
	OnionURL          string
	I2PURL            string
	SMTPAddresses     []string
	AdminToken        string
	SetupURL          string
	Lang              string
}

// Render maps server startup details to the shared responsive banner.
func Render(info ServerBannerInfo) common.Banner {
	translate := func(key string) string { return i18n.Translate(info.Lang, key) }
	appName := strings.TrimSpace(info.AppName)
	if appName == "" {
		appName = "usenexus"
	}
	version := strings.TrimSpace(info.Version)
	if version == "" {
		version = "devel"
	}
	modeIcon := "🔒"
	if strings.HasPrefix(info.AppMode, "development") {
		modeIcon = "🔧"
	}
	lines := []common.Line{
		{Plain: appName + ": " + version, Fancy: "🚀 " + appName + " · 📦 " + version},
		{Icon: modeIcon, Plain: translate("cli.running_in_mode_label") + ": " + info.AppMode},
		{Icon: "👤", Plain: translate("cli.banner_running_as_label") + ": " + info.RunningAs},
	}
	banner := common.Banner{
		MicroName: appName, MicroURL: first(info.URLs), MicroToken: info.AdminToken,
	}
	for _, address := range info.ListenerAddresses {
		lines = append(lines, common.Line{Icon: "📡", Plain: translate("cli.banner_listening_label") + ": " + address})
	}
	if info.OnionURL != "" {
		lines = append(lines, common.Line{Icon: "🧅", Plain: info.OnionURL})
	}
	if info.I2PURL != "" {
		lines = append(lines, common.Line{Icon: "🔗", Plain: info.I2PURL})
	}
	for _, address := range info.SMTPAddresses {
		if address != "" {
			lines = append(lines, common.Line{Icon: "📧", Plain: translate("cli.banner_smtp_label") + ": " + address})
		}
	}
	for _, endpoint := range info.URLs {
		lines = append(lines, common.Line{Icon: "🌐", Plain: endpoint})
	}
	if info.AdminToken != "" {
		lines = append(lines, common.Line{Icon: "🔑", Plain: translate("cli.banner_admin_token_label") + ": " + info.AdminToken + " (" + translate("cli.banner_shown_once") + ")"})
	}
	lines = append(lines, common.Line{Icon: "✅", Plain: translate("cli.banner_started_label") + " " + info.StartupDatetime})
	banner.Groups = [][]common.Line{lines}
	if info.SetupURL != "" {
		banner.After = append(banner.After, translate("cli.banner_setup_url_label")+": "+info.SetupURL)
	}
	return banner
}

func first(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}
