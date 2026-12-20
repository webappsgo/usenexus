package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

type publicIPInfo struct {
	IPv4        string    `json:"ipv4,omitempty"`
	IPv6        string    `json:"ipv6,omitempty"`
	LastChecked time.Time `json:"last_checked,omitempty"`
}

func (a *App) publicIPFallback() string {
	if a == nil {
		return ""
	}
	a.publicIPMu.RLock()
	ips := a.publicIPs
	a.publicIPMu.RUnlock()
	if ip := net.ParseIP(ips.IPv6); isPublicRoutableIP(ip) && ip.To4() == nil {
		return ip.String()
	}
	if ip := net.ParseIP(ips.IPv4); isPublicRoutableIP(ip) && ip.To4() != nil {
		return ip.String()
	}
	return ""
}

// PublicIPAddresses returns the currently discovered public addresses in stable family order.
func (a *App) PublicIPAddresses() []string {
	if a == nil {
		return nil
	}
	a.publicIPMu.RLock()
	ips := a.publicIPs
	a.publicIPMu.RUnlock()
	addresses := make([]string, 0, 2)
	if ip := net.ParseIP(ips.IPv4); isPublicRoutableIP(ip) && ip.To4() != nil {
		addresses = append(addresses, ip.String())
	}
	if ip := net.ParseIP(ips.IPv6); isPublicRoutableIP(ip) && ip.To4() == nil {
		addresses = append(addresses, ip.String())
	}
	return addresses
}

// Plain HTTP is safe here because responses supply display-only IP hints, never credentials.
var ipLookupServices = []string{
	"http://ifcfg.us",
	"http://ifconfig.co",
	"http://ifconfig.me/ip",
	"http://api.ipify.org",
	"http://icanhazip.com",
	"http://checkip.amazonaws.com",
}

func (a *App) RefreshPublicIPs(ctx context.Context) {
	refresh := func() {
		_ = a.refreshPublicIPs(ctx)
	}
	refresh()
	ticker := time.NewTicker(12 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refresh()
		}
	}
}

func (a *App) refreshPublicIPs(ctx context.Context) error {
	lookupCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ips := discoverPublicIPs(lookupCtx)
	ips.LastChecked = time.Now().UTC()
	a.publicIPMu.Lock()
	a.publicIPs = ips
	a.publicIPMu.Unlock()
	return lookupCtx.Err()
}

func discoverPublicIPs(ctx context.Context) publicIPInfo {
	clients := map[string]*http.Client{
		"tcp4": newPublicIPHTTPClient("tcp4"),
		"tcp6": newPublicIPHTTPClient("tcp6"),
	}
	defer clients["tcp4"].CloseIdleConnections()
	defer clients["tcp6"].CloseIdleConnections()
	return discoverPublicIPsWith(ctx, func(ctx context.Context, endpoint, network string) net.IP {
		return fetchIP(ctx, clients[network], endpoint)
	}, getLocalGlobalIPv6)
}

func discoverPublicIPsWith(ctx context.Context, lookup func(context.Context, string, string) net.IP, localIPv6 func() net.IP) publicIPInfo {
	var result publicIPInfo
	for _, addressFamily := range []struct {
		network string
		ipv4    bool
	}{{network: "tcp4", ipv4: true}, {network: "tcp6"}} {
		for _, endpoint := range ipLookupServices {
			ip := lookup(ctx, endpoint, addressFamily.network)
			if !isPublicRoutableIP(ip) || (ip.To4() != nil) != addressFamily.ipv4 {
				continue
			}
			if addressFamily.ipv4 {
				result.IPv4 = ip.String()
			} else {
				result.IPv6 = ip.String()
			}
			break
		}
	}
	if result.IPv6 == "" {
		ipv6 := localIPv6()
		if isPublicRoutableIP(ipv6) && ipv6.To4() == nil {
			result.IPv6 = ipv6.String()
		}
	}
	return result
}

func newPublicIPHTTPClient(network string) *http.Client {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	return &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		}},
	}
}

func fetchIP(ctx context.Context, client *http.Client, endpoint string) net.IP {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil
	}
	if requestID := RequestIDFromContext(ctx); requestID != "" {
		request.Header.Set("X-Request-ID", requestID)
	}
	response, err := client.Do(request)
	if err != nil {
		return nil
	}
	if response.StatusCode != http.StatusOK {
		if err := response.Body.Close(); err != nil {
			return nil
		}
		return nil
	}
	data, readErr := io.ReadAll(io.LimitReader(response.Body, 64))
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil {
		return nil
	}
	ip := net.ParseIP(strings.TrimSpace(string(data)))
	if !isPublicRoutableIP(ip) {
		return nil
	}
	return ip
}

func isPublicRoutableIP(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	if ipv4 := ip.To4(); ipv4 != nil {
		return ipv4[0] != 100 || ipv4[1]&0xc0 != 64
	}
	return !isUniqueLocalIPv6(ip)
}

func getLocalGlobalIPv6() net.IP {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, networkInterface := range interfaces {
		if networkInterface.Flags&net.FlagLoopback != 0 || networkInterface.Flags&net.FlagUp == 0 {
			continue
		}
		addresses, err := networkInterface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			var ip net.IP
			switch value := address.(type) {
			case *net.IPNet:
				ip = value.IP
			case *net.IPAddr:
				ip = value.IP
			}
			if ip != nil && ip.To4() == nil && ip.IsGlobalUnicast() && !isUniqueLocalIPv6(ip) {
				return ip
			}
		}
	}
	return nil
}

func isUniqueLocalIPv6(ip net.IP) bool {
	return len(ip) == net.IPv6len && ip[0]&0xfe == 0xfc
}
