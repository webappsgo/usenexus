package banner

import (
	"strings"

	common "github.com/webappsgo/usenexus/src/common/banner"
)

// Build creates the shared responsive banner for an interactive client session.
func Build(binaryName, version, serverURL, username string, emoji, colorOverride, configuredColor *bool) common.Banner {
	binaryName = strings.TrimSpace(binaryName)
	if binaryName == "" {
		binaryName = "usenexus-cli"
	}
	version = strings.TrimSpace(version)
	if version == "" {
		version = "devel"
	}
	serverURL = strings.TrimRight(strings.TrimSpace(serverURL), "/")
	serverLines := []common.Line{{Icon: "📡", Plain: "Server: " + serverURL}}
	if username != "" {
		serverLines = append(serverLines, common.Line{Icon: "👤", Plain: "Signed in as: " + username})
	}
	banner := common.Banner{
		Micro: binaryName + " " + serverURL,
		Groups: [][]common.Line{
			{{Plain: binaryName + " · " + version, Fancy: "🚀 " + binaryName + " · 📦 " + version}},
			serverLines,
		},
	}
	banner.ConfiguredEmoji = emoji
	banner.ColorOverride = colorOverride
	banner.ConfiguredColor = configuredColor
	return banner
}
