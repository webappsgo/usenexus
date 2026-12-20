package server

import (
	"bytes"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestServerCertificateDomainsResolveConfiguredAndEnvironmentValues(t *testing.T) {
	t.Setenv("DOMAIN", "www.example.com,EXAMPLE.com,invalid host")
	cases := []struct {
		name string
		cfg  config.ServerConfig
		want []string
	}{
		{
			name: "empty list uses fqdn and valid DOMAIN values",
			cfg:  config.ServerConfig{FQDN: "example.test"},
			want: []string{"www.example.com", "example.com"},
		},
		{
			name: "configured list takes precedence and deduplicates",
			cfg: config.ServerConfig{
				FQDN: "ignored.example.test",
				SSL:  config.SSLConfig{LetsEncrypt: config.LetsEncryptConfig{Domains: []string{"primary.example.com", "www.example.com", "primary.example.com", "dev.example.test"}}},
			},
			want: []string{"primary.example.com", "www.example.com"},
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := serverCertificateDomains(test.cfg); !reflect.DeepEqual(got, test.want) {
				t.Fatalf("serverCertificateDomains() = %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestInvalidServerCertificateDomainsAreSkippedAndWarned(t *testing.T) {
	t.Setenv("DOMAIN", "")
	var logs bytes.Buffer
	app := &App{Logger: slog.New(slog.NewTextHandler(&logs, nil))}
	cfg := config.ServerConfig{
		FQDN: "usenexus.example.test",
		SSL: config.SSLConfig{LetsEncrypt: config.LetsEncryptConfig{Domains: []string{
			"router.onion", "news.example.test", "news.example.com",
		}}},
	}
	if got, want := serverCertificateDomains(cfg), []string{"news.example.com"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("valid certificate domains = %#v, want %#v", got, want)
	}
	app.warnInvalidServerCertificateDomains(cfg)
	if got := strings.Count(logs.String(), "skipping Let's Encrypt certificate request"); got != 2 {
		t.Fatalf("invalid certificate host warning count = %d, want 2: %s", got, logs.String())
	}
}
