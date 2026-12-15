package server

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

func (a *App) refreshTrustedProxyNetworks(parent context.Context) {
	a.refreshTrustedProxyNetworksFor(parent, a.configSnapshot().Server.TrustedProxies.Additional)
}

func (a *App) refreshTrustedProxyNetworksFor(parent context.Context, configuredValues []string) {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	networks := privateProxyNetworks()
	for _, configured := range configuredValues {
		value := strings.TrimSpace(configured)
		if value == "" {
			continue
		}
		if _, network, err := net.ParseCIDR(value); err == nil {
			networks = append(networks, network)
			continue
		}
		if ip, ok := normalizeClientAddress(value); ok {
			networks = append(networks, exactIPNetwork(net.IP(ip.AsSlice())))
			continue
		}
		addresses, err := net.DefaultResolver.LookupIP(ctx, "ip", strings.TrimSuffix(value, "."))
		if err != nil {
			continue
		}
		for _, address := range addresses {
			networks = append(networks, exactIPNetwork(address))
		}
	}
	a.trustedProxyMu.Lock()
	a.trustedProxyNetworks = networks
	a.trustedProxyMu.Unlock()
}

func (a *App) RefreshTrustedProxyNetworks(ctx context.Context) {
	a.refreshTrustedProxyNetworks(ctx)
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.refreshTrustedProxyNetworks(ctx)
		}
	}
}

func (a *App) isTrustedPeer(request *http.Request) bool {
	ip, ok := normalizeClientAddress(request.RemoteAddr)
	if !ok {
		return false
	}
	return a.isTrustedAddress(ip)
}

func (a *App) clientIP(request *http.Request) string {
	if a.isTorRequest(request) {
		return a.torClientIdentity(request)
	}
	if a.isI2PRequest(request) {
		return "i2p"
	}
	peer, ok := normalizeClientAddress(request.RemoteAddr)
	if !ok {
		return request.RemoteAddr
	}
	if !a.isTrustedAddress(peer) {
		return peer.String()
	}
	for _, header := range a.clientIPHeaderCandidates() {
		values := request.Header.Values(header)
		if len(values) == 0 {
			continue
		}
		if strings.EqualFold(header, "X-Forwarded-For") {
			hops := make([]string, 0)
			for _, value := range values {
				hops = append(hops, strings.Split(value, ",")...)
			}
			if resolved, valid := a.walkProxyChain(peer, hops); valid {
				return resolved
			}
			continue
		}
		if strings.EqualFold(header, "Forwarded") {
			hops := forwardedClientHops(values)
			if resolved, valid := a.walkProxyChain(peer, hops); valid {
				return resolved
			}
			continue
		}
		if address, valid := normalizeClientAddress(values[0]); valid {
			return address.String()
		}
	}
	return peer.String()
}

func (a *App) clientIPHeaderCandidates() []string {
	configured := strings.ToLower(strings.TrimSpace(a.configSnapshot().Server.TrustedProxies.ClientIPHeader))
	if configured != "" && configured != "auto" {
		return []string{http.CanonicalHeaderKey(configured)}
	}
	return []string{"X-Forwarded-For", "Forwarded", "CF-Connecting-IP", "True-Client-IP", "X-Real-IP", "X-Client-IP"}
}

func (a *App) walkProxyChain(peer netip.Addr, hops []string) (string, bool) {
	if len(hops) == 0 {
		return "", false
	}
	if len(hops) > 32 {
		hops = hops[len(hops)-32:]
	}
	nearest := peer
	leftmost := peer
	for index := len(hops) - 1; index >= 0; index-- {
		address, valid := normalizeClientAddress(hops[index])
		if !valid {
			return nearest.String(), true
		}
		nearest = address
		leftmost = address
		if a.isTrustedAddress(address) {
			continue
		}
		return address.String(), true
	}
	return leftmost.String(), true
}

func (a *App) isTrustedAddress(address netip.Addr) bool {
	if address.IsLoopback() || address.IsPrivate() || address.IsLinkLocalUnicast() {
		return true
	}
	a.trustedProxyMu.RLock()
	defer a.trustedProxyMu.RUnlock()
	for _, network := range a.trustedProxyNetworks {
		if network.Contains(net.IP(address.AsSlice())) {
			return true
		}
	}
	return false
}

func normalizeClientAddress(value string) (netip.Addr, bool) {
	value = strings.TrimSpace(strings.Trim(value, `"`))
	if value == "" || strings.EqualFold(value, "unknown") || strings.HasPrefix(value, "_") {
		return netip.Addr{}, false
	}
	if strings.HasPrefix(value, "[") {
		if host, _, err := net.SplitHostPort(value); err == nil {
			value = host
		} else {
			value = strings.Trim(value, "[]")
		}
	} else if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	address, err := netip.ParseAddr(strings.Trim(value, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return address.WithZone("").Unmap(), true
}

func forwardedClientHops(values []string) []string {
	hops := make([]string, 0)
	for _, value := range values {
		for _, element := range splitForwardedElements(value) {
			for _, parameter := range strings.Split(element, ";") {
				name, address, found := strings.Cut(strings.TrimSpace(parameter), "=")
				if found && strings.EqualFold(strings.TrimSpace(name), "for") {
					hops = append(hops, strings.TrimSpace(address))
					break
				}
			}
		}
	}
	return hops
}

func splitForwardedElements(value string) []string {
	var elements []string
	start := 0
	quoted, escaped := false, false
	for index, char := range value {
		if escaped {
			escaped = false
			continue
		}
		if quoted && char == '\\' {
			escaped = true
			continue
		}
		if char == '"' {
			quoted = !quoted
			continue
		}
		if char == ',' && !quoted {
			elements = append(elements, value[start:index])
			start = index + 1
		}
	}
	elements = append(elements, value[start:])
	return elements
}

func privateProxyNetworks() []*net.IPNet {
	values := []string{
		"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		"fc00::/7", "169.254.0.0/16", "fe80::/10",
	}
	networks := make([]*net.IPNet, 0, len(values))
	for _, value := range values {
		_, network, _ := net.ParseCIDR(value)
		networks = append(networks, network)
	}
	return networks
}

func exactIPNetwork(ip net.IP) *net.IPNet {
	if ipv4 := ip.To4(); ipv4 != nil {
		mask := net.CIDRMask(32, 32)
		return &net.IPNet{IP: ipv4.Mask(mask), Mask: mask}
	}
	mask := net.CIDRMask(128, 128)
	return &net.IPNet{IP: ip.Mask(mask), Mask: mask}
}
