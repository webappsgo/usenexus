package server

import (
	"reflect"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestServerCertificateDomainsResolveConfiguredAndEnvironmentValues(t *testing.T) {
	t.Setenv("DOMAIN", "www.example.test,EXAMPLE.test,invalid host")
	cases := []struct {
		name string
		cfg  config.ServerConfig
		want []string
	}{
		{
			name: "empty list uses fqdn and valid DOMAIN values",
			cfg:  config.ServerConfig{FQDN: "example.test"},
			want: []string{"example.test", "www.example.test"},
		},
		{
			name: "configured list takes precedence and deduplicates",
			cfg: config.ServerConfig{
				FQDN: "ignored.example.test",
				SSL:  config.SSLConfig{LetsEncrypt: config.LetsEncryptConfig{Domains: []string{"primary.example.test", "www.example.test", "primary.example.test"}}},
			},
			want: []string{"primary.example.test", "www.example.test"},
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
