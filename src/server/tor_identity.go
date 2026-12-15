package server

import (
	"net/http"
	"strings"

	"github.com/webappsgo/usenexus/src/server/overlay"
)

func (a *App) torOnionAddress() string {
	if a.overlayManager == nil {
		return ""
	}
	tor, _ := a.overlayManager.Snapshot()
	if !tor.Running || tor.Hostname == "" {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(tor.Hostname)), ".")
}

func (a *App) i2pAddress() string {
	if a.overlayManager == nil {
		return ""
	}
	_, i2p := a.overlayManager.Snapshot()
	if !i2p.Enabled || i2p.Hostname == "" {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(i2p.Hostname)), ".")
}

func (a *App) isTorRequest(request *http.Request) bool {
	address := a.torOnionAddress()
	if address == "" || request == nil {
		return false
	}
	return torHostMatches(request.Host, address)
}

func torHostMatches(requestHost, onionAddress string) bool {
	host, _ := requestHostValue(requestHost)
	return strings.EqualFold(strings.TrimSuffix(host, "."), strings.TrimSuffix(strings.ToLower(strings.TrimSpace(onionAddress)), "."))
}

func (a *App) torClientIdentity(request *http.Request) string {
	if circuitID, ok := overlay.TorCircuitIDFromContext(request.Context()); ok {
		return "tor:" + circuitID
	}
	return "tor"
}

func (a *App) isI2PRequest(request *http.Request) bool {
	address := a.i2pAddress()
	if address == "" || request == nil {
		return false
	}
	if torHostMatches(request.Host, address) {
		return true
	}
	return overlay.IsI2PConnection(request.Context()) && strings.HasSuffix(requestHostName(request.Host), ".i2p")
}

func requestHostName(requestHost string) string {
	host, _ := requestHostValue(requestHost)
	return strings.TrimSuffix(strings.ToLower(host), ".")
}
