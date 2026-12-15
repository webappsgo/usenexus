package banner

import (
	"fmt"
	"strings"

	common "github.com/webappsgo/usenexus/src/common/banner"
	"github.com/webappsgo/usenexus/src/common/i18n"
)

// ServerBannerInfo contains the resolved values rendered after server startup.
type ServerBannerInfo struct {
	AppName         string
	Version         string
	AppMode         string
	StartupDatetime string
	URLs            []string
	OnionURL        string
	I2PURL          string
	SMTPAddress     string
	AdminToken      string
	SetupURL        string
	Lang            string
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
	if strings.HasPrefix(info.AppMode, "debug") {
		modeIcon = "🐛"
	} else if strings.HasPrefix(info.AppMode, "development") {
		modeIcon = "🔧"
	}
	banner := common.Banner{
		Micro: strings.TrimSpace(fmt.Sprintf("%s %s", appName, first(info.URLs))),
		Groups: [][]common.Line{
			{{Plain: appName + " · " + version, Fancy: "🚀 " + appName + " · 📦 " + version}},
			{{Icon: modeIcon, Plain: translate("cli.running_in_mode_label") + ": " + info.AppMode}},
		},
	}
	var endpoints []common.Line
	if info.OnionURL != "" {
		endpoints = append(endpoints, common.Line{Icon: "🧅", Plain: translate("cli.banner_onion_label") + ": " + info.OnionURL})
	}
	if info.I2PURL != "" {
		endpoints = append(endpoints, common.Line{Icon: "🔗", Plain: translate("cli.banner_i2p_label") + ": " + info.I2PURL})
	}
	if info.SMTPAddress != "" {
		endpoints = append(endpoints, common.Line{Icon: "📧", Plain: translate("cli.banner_smtp_label") + ": " + info.SMTPAddress})
	}
	if len(endpoints) > 0 {
		banner.Groups = append(banner.Groups, endpoints)
	}
	var listening []common.Line
	for _, endpoint := range info.URLs {
		listening = append(listening, common.Line{Icon: "📡", Plain: translate("cli.banner_listening_label") + " " + endpoint})
	}
	listening = append(listening, common.Line{Icon: "✅", Plain: translate("cli.banner_started_label") + " " + info.StartupDatetime})
	banner.Groups = append(banner.Groups, listening)
	if info.AdminToken != "" {
		banner.After = append(banner.After, translate("cli.banner_admin_token_label")+": "+info.AdminToken)
	}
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
