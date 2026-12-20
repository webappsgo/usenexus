package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestIPLookupServicesUseRequiredHTTPOrder(t *testing.T) {
	want := []string{
		"http://ifcfg.us",
		"http://ifconfig.co",
		"http://ifconfig.me/ip",
		"http://api.ipify.org",
		"http://icanhazip.com",
		"http://checkip.amazonaws.com",
	}
	if !reflect.DeepEqual(ipLookupServices, want) {
		t.Fatalf("IP lookup services = %#v, want %#v", ipLookupServices, want)
	}
}

func TestIsPublicRoutableIPRejectsSpecialUseRanges(t *testing.T) {
	for _, value := range []string{
		"10.1.2.3", "172.16.1.2", "192.168.1.2", "127.0.0.1", "169.254.1.2",
		"100.64.0.1", "0.0.0.0", "224.0.0.1", "::", "::1", "fe80::1", "fc00::1", "ff02::1",
	} {
		if isPublicRoutableIP(net.ParseIP(value)) {
			t.Errorf("isPublicRoutableIP(%q) = true, want false", value)
		}
	}
	for _, value := range []string{"8.8.8.8", "2001:4860:4860::8888"} {
		if !isPublicRoutableIP(net.ParseIP(value)) {
			t.Errorf("isPublicRoutableIP(%q) = false, want true", value)
		}
	}
	if isPublicRoutableIP(nil) {
		t.Fatal("nil address was considered publicly routable")
	}
}

func TestPublicIPFallbackPrefersIPv6ThenUsesIPv4(t *testing.T) {
	app := &App{publicIPs: publicIPInfo{IPv4: "8.8.8.8", IPv6: "2001:4860:4860::8888"}}
	if got := app.publicIPFallback(); got != "2001:4860:4860::8888" {
		t.Fatalf("public IP fallback = %q, want IPv6 before IPv4", got)
	}
	app.publicIPs.IPv6 = ""
	if got := app.publicIPFallback(); got != "8.8.8.8" {
		t.Fatalf("public IP fallback = %q, want IPv4 when IPv6 is unavailable", got)
	}
	app.publicIPs.IPv4 = "10.0.0.1"
	if got := app.publicIPFallback(); got != "" {
		t.Fatalf("public IP fallback = %q, want empty for a non-public address", got)
	}
}

func TestPublicIPAddressesReturnsOnlyValidatedAddressesInFamilyOrder(t *testing.T) {
	app := &App{publicIPs: publicIPInfo{IPv4: "8.8.8.8", IPv6: "2001:4860:4860::8888"}}
	got := app.PublicIPAddresses()
	want := []string{"8.8.8.8", "2001:4860:4860::8888"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("public addresses = %#v, want %#v", got, want)
	}
	app.publicIPs.IPv4 = "127.0.0.1"
	if got := strings.Join(app.PublicIPAddresses(), ","); got != want[1] {
		t.Fatalf("invalid public address was retained: %q", got)
	}
}

func TestDiscoverPublicIPsRequestsFamiliesInOrderAndStopsAtFirstAnswer(t *testing.T) {
	var calls []string
	result := discoverPublicIPsWith(context.Background(), func(_ context.Context, endpoint, network string) net.IP {
		calls = append(calls, network+" "+endpoint)
		return net.ParseIP(map[string]string{"tcp4": "8.8.8.8", "tcp6": "2001:4860:4860::8888"}[network])
	}, func() net.IP {
		t.Fatal("local IPv6 fallback ran despite external IPv6 answer")
		return nil
	})
	wantCalls := []string{"tcp4 http://ifcfg.us", "tcp6 http://ifcfg.us"}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("lookup calls = %#v, want %#v", calls, wantCalls)
	}
	if result.IPv4 != "8.8.8.8" || result.IPv6 != "2001:4860:4860::8888" {
		t.Fatalf("discovered addresses = %+v", result)
	}
}

func TestDiscoverPublicIPsSkipsWrongFamilyAndNonPublicAnswers(t *testing.T) {
	var calls []string
	answers := map[string]net.IP{
		"tcp4 http://ifcfg.us":       net.ParseIP("2001:4860:4860::8888"),
		"tcp4 http://ifconfig.co":    net.ParseIP("192.168.1.4"),
		"tcp4 http://ifconfig.me/ip": net.ParseIP("8.8.8.8"),
		"tcp6 http://ifcfg.us":       net.ParseIP("8.8.4.4"),
		"tcp6 http://ifconfig.co":    net.ParseIP("2001:4860:4860::8844"),
	}
	result := discoverPublicIPsWith(context.Background(), func(_ context.Context, endpoint, network string) net.IP {
		key := network + " " + endpoint
		calls = append(calls, key)
		return answers[key]
	}, func() net.IP {
		t.Fatal("local IPv6 fallback ran despite external IPv6 answer")
		return nil
	})
	wantCalls := []string{
		"tcp4 http://ifcfg.us",
		"tcp4 http://ifconfig.co",
		"tcp4 http://ifconfig.me/ip",
		"tcp6 http://ifcfg.us",
		"tcp6 http://ifconfig.co",
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("lookup calls = %#v, want %#v", calls, wantCalls)
	}
	if result.IPv4 != "8.8.8.8" || result.IPv6 != "2001:4860:4860::8844" {
		t.Fatalf("discovered addresses = %+v", result)
	}
}

func TestFetchIPRequiresHTTP200AndBarePublicAddress(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{name: "bare public address with service newline", status: http.StatusOK, body: "8.8.8.8\n", want: "8.8.8.8"},
		{name: "created response is not success", status: http.StatusCreated, body: "8.8.8.8\n"},
		{name: "forbidden response is skipped", status: http.StatusForbidden, body: "8.8.8.8\n"},
		{name: "server error response is skipped", status: http.StatusServiceUnavailable, body: "8.8.8.8\n"},
		{name: "address embedded in prose is not bare", status: http.StatusOK, body: "client address: 8.8.8.8"},
		{name: "address with prefix is not bare", status: http.StatusOK, body: "8.8.8.8/32"},
		{name: "private IPv4 is rejected", status: http.StatusOK, body: "192.168.1.4"},
		{name: "loopback IPv4 is rejected", status: http.StatusOK, body: "127.0.0.1"},
		{name: "malformed address is rejected", status: http.StatusOK, body: "not-an-ip"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			requests := 0
			client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
				requests++
				if request.URL.String() != "http://ifcfg.us" {
					t.Fatalf("request URL = %q, want http://ifcfg.us", request.URL)
				}
				return &http.Response{
					StatusCode: test.status,
					Body:       io.NopCloser(strings.NewReader(test.body)),
					Header:     make(http.Header),
				}, nil
			})}
			got := fetchIP(context.Background(), client, "http://ifcfg.us")
			if requests != 1 {
				t.Fatalf("requests = %d, want one request", requests)
			}
			if (got == nil && test.want != "") || (got != nil && got.String() != test.want) {
				t.Fatalf("fetchIP() = %v, want %q", got, test.want)
			}
		})
	}
}

func TestDiscoverPublicIPsContinuesAfterNon200Responses(t *testing.T) {
	statuses := map[string]int{
		"http://ifcfg.us":    http.StatusCreated,
		"http://ifconfig.co": http.StatusForbidden,
	}
	var calls []string
	clients := map[string]*http.Client{}
	for _, family := range []string{"tcp4", "tcp6"} {
		family := family
		clients[family] = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			status := statuses[request.URL.String()]
			body := "8.8.8.8\n"
			if family == "tcp6" {
				body = "2001:4860:4860::8888\n"
			}
			if request.URL.String() == "http://ifconfig.me/ip" {
				status = http.StatusOK
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		})}
	}
	result := discoverPublicIPsWith(context.Background(), func(ctx context.Context, endpoint, network string) net.IP {
		calls = append(calls, network+" "+endpoint)
		return fetchIP(ctx, clients[network], endpoint)
	}, func() net.IP {
		t.Fatal("local IPv6 fallback ran despite external IPv6 answer")
		return nil
	})
	wantCalls := []string{
		"tcp4 http://ifcfg.us", "tcp4 http://ifconfig.co", "tcp4 http://ifconfig.me/ip",
		"tcp6 http://ifcfg.us", "tcp6 http://ifconfig.co", "tcp6 http://ifconfig.me/ip",
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("lookup calls = %#v, want %#v", calls, wantCalls)
	}
	if result.IPv4 != "8.8.8.8" || result.IPv6 != "2001:4860:4860::8888" {
		t.Fatalf("discovered addresses = %+v", result)
	}
}

func TestDiscoverPublicIPsUsesLocalIPv6OnlyAfterExternalIPv6Miss(t *testing.T) {
	var calls []string
	localCalls := 0
	result := discoverPublicIPsWith(context.Background(), func(_ context.Context, endpoint, network string) net.IP {
		calls = append(calls, network+" "+endpoint)
		if network == "tcp4" && endpoint == "http://ifcfg.us" {
			return net.ParseIP("8.8.8.8")
		}
		return nil
	}, func() net.IP {
		localCalls++
		return net.ParseIP("2001:4860:4860::8888")
	})
	if result.IPv4 != "8.8.8.8" || result.IPv6 != "2001:4860:4860::8888" {
		t.Fatalf("discovered addresses = %+v", result)
	}
	if localCalls != 1 {
		t.Fatalf("local IPv6 fallback calls = %d, want one", localCalls)
	}
	wantCalls := []string{
		"tcp4 http://ifcfg.us",
		"tcp6 http://ifcfg.us",
		"tcp6 http://ifconfig.co",
		"tcp6 http://ifconfig.me/ip",
		"tcp6 http://api.ipify.org",
		"tcp6 http://icanhazip.com",
		"tcp6 http://checkip.amazonaws.com",
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("lookup calls = %#v, want %#v", calls, wantCalls)
	}
}

func TestDiscoverPublicIPsDoesNotDeriveIPv4FromLocalIPv6Fallback(t *testing.T) {
	localCalls := 0
	result := discoverPublicIPsWith(context.Background(), func(context.Context, string, string) net.IP {
		return nil
	}, func() net.IP {
		localCalls++
		return net.ParseIP("2001:4860:4860::8888")
	})
	if result.IPv4 != "" || result.IPv6 != "2001:4860:4860::8888" {
		t.Fatalf("discovered addresses = %+v", result)
	}
	if localCalls != 1 {
		t.Fatalf("local fallback calls = %d, want exactly one IPv6-only fallback", localCalls)
	}
}
