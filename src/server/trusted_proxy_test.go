package server

import (
	"context"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestNormalizeClientAddressVectors(t *testing.T) {
	for input, want := range map[string]string{
		"192.0.2.1":         "192.0.2.1",
		"192.0.2.1:8080":    "192.0.2.1",
		"::ffff:192.0.2.1":  "192.0.2.1",
		"[2001:DB8::1]:443": "2001:db8::1",
		"[2001:db8::1]":     "2001:db8::1",
		"2001:0db8:0000:0000:0000:0000:0000:0001": "2001:db8::1",
		"fe80::1%eth0":             "fe80::1",
		"[2001:db8:cafe::17]:4711": "2001:db8:cafe::17",
	} {
		address, valid := normalizeClientAddress(input)
		if !valid || address.String() != want {
			t.Errorf("normalizeClientAddress(%q) = %q, %t; want %q", input, address, valid, want)
		}
	}
	for _, input := range []string{"", "unknown", "_hidden", "not-an-ip"} {
		if _, valid := normalizeClientAddress(input); valid {
			t.Errorf("normalizeClientAddress(%q) accepted an invalid value", input)
		}
	}
}

func TestClientIPResolvesOnlyTrustedProxyHeaders(t *testing.T) {
	cases := []struct {
		name       string
		peer       string
		forwarding string
		forwarded  string
		config     config.TrustedProxiesConfig
		want       string
	}{
		{name: "untrusted peer ignores forwarding", peer: "203.0.113.8:443", forwarding: "198.51.100.9", want: "203.0.113.8"},
		{name: "walks XFF from right through proxies", peer: "10.0.0.1:443", forwarding: "203.0.113.9, 10.0.0.2", want: "203.0.113.9"},
		{name: "all trusted hops use leftmost", peer: "10.0.0.1:443", forwarding: "10.0.0.3, 10.0.0.4", want: "10.0.0.3"},
		{name: "invalid rightmost hop falls back to peer", peer: "10.0.0.1:443", forwarding: "203.0.113.9, unknown", want: "10.0.0.1"},
		{name: "mapped IPv4 is unmapped", peer: "10.0.0.1:443", forwarding: "::ffff:192.0.2.1", want: "192.0.2.1"},
		{name: "Forwarded parses bracketed IPv6 ports", peer: "10.0.0.1:443", forwarded: `for=198.51.100.23;proto=http, for="[2001:db8:cafe::17]:4711"`, config: config.TrustedProxiesConfig{Additional: []string{"2001:db8:cafe::17"}}, want: "198.51.100.23"},
		{name: "pinned header ignores other headers", peer: "10.0.0.1:443", forwarding: "203.0.113.9", config: config.TrustedProxiesConfig{ClientIPHeader: "cf-connecting-ip"}, want: "10.0.0.1"},
		{name: "pinned single value", peer: "10.0.0.1:443", forwarding: "203.0.113.9", config: config.TrustedProxiesConfig{ClientIPHeader: "cf-connecting-ip"}, want: "198.51.100.77", forwarded: "198.51.100.77"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.Server.TrustedProxies = test.config
			app := &App{Config: cfg}
			app.refreshTrustedProxyNetworks(context.Background())
			request := negotiatedTestRequest("GET", "http://example.test/", nil)
			request.RemoteAddr = test.peer
			if test.forwarding != "" {
				request.Header.Set("X-Forwarded-For", test.forwarding)
			}
			if test.forwarded != "" {
				if test.config.ClientIPHeader == "cf-connecting-ip" {
					request.Header.Set("CF-Connecting-IP", test.forwarded)
				} else {
					request.Header.Set("Forwarded", test.forwarded)
				}
			}
			if got := app.clientIP(request); got != test.want {
				t.Fatalf("resolved client IP = %q; want %q", got, test.want)
			}
		})
	}
}

func TestClientIPUsesConfiguredCIDRHeaderFallbackAndCapsChains(t *testing.T) {
	cfg := config.Default()
	cfg.Server.TrustedProxies.Additional = []string{"203.0.113.0/24"}
	app := &App{Config: cfg}
	app.refreshTrustedProxyNetworks(context.Background())
	request := negotiatedTestRequest("GET", "http://example.test/", nil)
	request.RemoteAddr = "203.0.113.55:443"
	request.Header.Set("CF-Connecting-IP", "not-an-ip")
	request.Header.Set("True-Client-IP", "[2001:DB8::1]:443")
	if got := app.clientIP(request); got != "2001:db8::1" {
		t.Fatalf("auto header fallback resolved %q", got)
	}

	cfg.Server.TrustedProxies.ClientIPHeader = "x-forwarded-for"
	app.Config = cfg
	hops := make([]string, 40)
	for index := range hops {
		hops[index] = "10.0.0.2"
	}
	hops[0] = "198.51.100.99"
	request.Header = make(map[string][]string)
	request.Header.Set("CF-Connecting-IP", "198.51.100.77")
	request.Header.Set("X-Forwarded-For", strings.Join(hops, ", "))
	if got := app.clientIP(request); got != "10.0.0.2" {
		t.Fatalf("bounded all-trusted chain resolved %q", got)
	}
}
