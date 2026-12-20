package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveExternalAuthSettingsEncryptsProviderSecrets(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	settings := ExternalAuthConfig{OIDC: OIDCConfig{Enabled: true, Providers: []OIDCProvider{{Name: "corp", Enabled: true, Issuer: "https://id.example.test", ClientID: "client", ClientSecret: "provider-secret", PKCE: true, UseState: true, UseNonce: true}}}}
	security := SecurityConfig{EncryptionKey: key, Password: PasswordPolicyConfig{MinLength: 8}}
	if err := SaveExternalAuthSettings(configPath, settings, security); err != nil {
		t.Fatal(err)
	}
	authData, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	secretData, err := os.ReadFile(filepath.Join(filepath.Dir(configPath), "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(authData), "provider-secret") {
		t.Fatal("provider secret was written in plaintext to auth.yml")
	}
	if strings.Contains(string(secretData), "provider-secret") || !strings.Contains(string(secretData), "enc:v1:") {
		t.Fatal("provider secret was not encrypted in secrets.yml")
	}
}

func TestSaveExternalAuthSettingsUsesCurrentEncryptionKey(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	currentKey := make([]byte, 32)
	currentKey[0] = 1
	staleKey := make([]byte, 32)
	staleKey[0] = 2
	secrets := "security:\n  encryption_key: " + base64.StdEncoding.EncodeToString(currentKey) + "\n"
	if err := os.WriteFile(filepath.Join(directory, "secrets.yml"), []byte(secrets), 0600); err != nil {
		t.Fatal(err)
	}
	settings := ExternalAuthConfig{OIDC: OIDCConfig{Enabled: true, Providers: []OIDCProvider{{Name: "corp", Enabled: true, Issuer: "https://id.example.test", ClientID: "client", ClientSecret: "provider-secret", PKCE: true, UseState: true, UseNonce: true}}}}
	security := SecurityConfig{EncryptionKey: base64.StdEncoding.EncodeToString(staleKey), Password: PasswordPolicyConfig{MinLength: 8}}
	if err := SaveExternalAuthSettings(configPath, settings, security); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Server.Auth.OIDC.Providers[0].ClientSecret; got != "provider-secret" {
		t.Fatalf("loaded provider secret = %q, want original secret", got)
	}
}

func TestValidateExternalAuthRejectsInsecureRemoteLDAP(t *testing.T) {
	security := SecurityConfig{Password: PasswordPolicyConfig{MinLength: 8}}
	settings := ExternalAuthConfig{LDAP: LDAPConfig{Providers: []LDAPProvider{{Name: "directory", Server: "ldap://ldap.example.test:389", BindDN: "cn=svc,dc=example,dc=test", BaseDN: "dc=example,dc=test", UserFilter: "(uid={username})", TLSMode: "none", TLSVerify: true}}}}
	if err := ValidateExternalAuth(settings, security); err == nil {
		t.Fatal("remote plaintext LDAP was accepted")
	}
}

func TestLoadDefaultsExternalProviderEnabledOnlyWhenUnset(t *testing.T) {
	tests := []struct {
		name           string
		family         string
		providerConfig string
		config         string
		want           bool
	}{
		{name: "oidc omitted", family: "oidc", providerConfig: "issuer: https://id.example.test\nclient_id: client\npkce: true\nuse_state: true\nuse_nonce: true\n", want: true},
		{name: "oidc null", family: "oidc", providerConfig: "issuer: https://id.example.test\nclient_id: client\npkce: true\nuse_state: true\nuse_nonce: true\n", config: "enabled: null\n", want: true},
		{name: "oidc explicit false", family: "oidc", providerConfig: "issuer: https://id.example.test\nclient_id: client\npkce: true\nuse_state: true\nuse_nonce: true\n", config: "enabled: false\n", want: false},
		{name: "ldap omitted", family: "ldap", providerConfig: "server: ldap://ldap.example.test:389\nbind_dn: cn=svc,dc=example,dc=test\nbase_dn: dc=example,dc=test\nuser_filter: (uid={username})\ntls_mode: starttls\ntls_verify: true\n", want: true},
		{name: "ldap null", family: "ldap", providerConfig: "server: ldap://ldap.example.test:389\nbind_dn: cn=svc,dc=example,dc=test\nbase_dn: dc=example,dc=test\nuser_filter: (uid={username})\ntls_mode: starttls\ntls_verify: true\n", config: "enabled: null\n", want: true},
		{name: "ldap explicit false", family: "ldap", providerConfig: "server: ldap://ldap.example.test:389\nbind_dn: cn=svc,dc=example,dc=test\nbase_dn: dc=example,dc=test\nuser_filter: (uid={username})\ntls_mode: starttls\ntls_verify: true\n", config: "enabled: false\n", want: false},
		{name: "saml omitted", family: "saml", providerConfig: "idp_metadata_url: https://id.example.test/metadata\nsp_entity_id: https://usenexus.example.test/entity\nacs_url: https://usenexus.example.test/acs\n", want: true},
		{name: "saml null", family: "saml", providerConfig: "idp_metadata_url: https://id.example.test/metadata\nsp_entity_id: https://usenexus.example.test/entity\nacs_url: https://usenexus.example.test/acs\n", config: "enabled: null\n", want: true},
		{name: "saml explicit false", family: "saml", providerConfig: "idp_metadata_url: https://id.example.test/metadata\nsp_entity_id: https://usenexus.example.test/entity\nacs_url: https://usenexus.example.test/acs\n", config: "enabled: false\n", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "server.yml")
			contents := "server:\n  auth:\n    " + test.family + ":\n      providers:\n        - name: example\n"
			for _, field := range strings.Split(strings.TrimSpace(test.providerConfig), "\n") {
				contents += "          " + field + "\n"
			}
			if test.config != "" {
				for _, field := range strings.Split(strings.TrimSpace(test.config), "\n") {
					contents += "          " + field + "\n"
				}
			}
			if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
			if test.family == "oidc" {
				secrets := "auth:\n  oidc:\n    providers:\n      - name: example\n        client_secret: test-secret\n"
				if err := os.WriteFile(filepath.Join(filepath.Dir(configPath), "secrets.yml"), []byte(secrets), 0600); err != nil {
					t.Fatal(err)
				}
			}
			loaded, err := Load(configPath)
			if err != nil {
				t.Fatal(err)
			}
			for _, warning := range loaded.Warnings {
				if strings.Contains(warning, "unknown configuration key") && strings.Contains(warning, "client_secret") {
					t.Fatalf("valid OIDC secret key was reported as unknown: %s", warning)
				}
			}
			var got bool
			switch test.family {
			case "oidc":
				got = loaded.Server.Auth.OIDC.Providers[0].Enabled
			case "ldap":
				got = loaded.Server.Auth.LDAP.Providers[0].Enabled
			case "saml":
				got = loaded.Server.Auth.SAML.Providers[0].Enabled
			}
			if got != test.want {
				t.Fatalf("provider enabled = %v, want %v", got, test.want)
			}
		})
	}
}
