package config

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

type PasswordPolicyConfig struct {
	MinLength        int  `yaml:"min_length" json:"min_length"`
	RequireUppercase bool `yaml:"require_uppercase" json:"require_uppercase"`
	RequireLowercase bool `yaml:"require_lowercase" json:"require_lowercase"`
	RequireNumber    bool `yaml:"require_number" json:"require_number"`
	RequireSpecial   bool `yaml:"require_special" json:"require_special"`
	MaxAgeDays       int  `yaml:"max_age_days" json:"max_age_days"`
	HistoryCount     int  `yaml:"history_count" json:"history_count"`
}

type MFAConfig struct {
	Enabled bool     `yaml:"enabled" json:"enabled"`
	Methods []string `yaml:"methods" json:"methods"`
}

type ExternalAuthConfig struct {
	OIDC OIDCConfig `yaml:"oidc" json:"oidc"`
	LDAP LDAPConfig `yaml:"ldap" json:"ldap"`
	SAML SAMLConfig `yaml:"saml" json:"saml"`
}

type OIDCConfig struct {
	Enabled   bool           `yaml:"enabled" json:"enabled"`
	Providers []OIDCProvider `yaml:"providers" json:"providers"`
}
type OIDCProvider struct {
	Name                   string                   `yaml:"name" json:"name"`
	DisplayName            string                   `yaml:"display_name" json:"display_name"`
	Enabled                bool                     `yaml:"enabled" json:"enabled"`
	Issuer                 string                   `yaml:"issuer" json:"issuer"`
	ClientID               string                   `yaml:"client_id" json:"client_id"`
	ClientSecret           string                   `yaml:"-" json:"client_secret"`
	Scopes                 []string                 `yaml:"scopes" json:"scopes"`
	AutoRegister           bool                     `yaml:"auto_register" json:"auto_register"`
	ClaimsMapping          map[string]string        `yaml:"claims_mapping" json:"claims_mapping"`
	UsernameResolution     UsernameResolutionConfig `yaml:"username_resolution" json:"username_resolution"`
	AdminGroups            []string                 `yaml:"admin_groups" json:"admin_groups"`
	RoleMapping            map[string][]string      `yaml:"role_mapping" json:"role_mapping"`
	PKCE                   bool                     `yaml:"pkce" json:"pkce"`
	UseState               bool                     `yaml:"use_state" json:"use_state"`
	UseNonce               bool                     `yaml:"use_nonce" json:"use_nonce"`
	DiscoveryCacheTTL      string                   `yaml:"discovery_cache_ttl" json:"discovery_cache_ttl"`
	ClockSkew              string                   `yaml:"clock_skew" json:"clock_skew"`
	TokenRefreshInterval   string                   `yaml:"token_refresh_interval" json:"token_refresh_interval"`
	RPInitiatedLogout      bool                     `yaml:"rp_initiated_logout" json:"rp_initiated_logout"`
	BackchannelLogout      bool                     `yaml:"backchannel_logout" json:"backchannel_logout"`
	RevokeSessionsOnDelete bool                     `yaml:"revoke_sessions_on_delete" json:"revoke_sessions_on_delete"`
}

type LDAPConfig struct {
	Enabled   bool           `yaml:"enabled" json:"enabled"`
	Providers []LDAPProvider `yaml:"providers" json:"providers"`
}
type LDAPProvider struct {
	Name               string                   `yaml:"name" json:"name"`
	DisplayName        string                   `yaml:"display_name" json:"display_name"`
	Enabled            bool                     `yaml:"enabled" json:"enabled"`
	Server             string                   `yaml:"server" json:"server"`
	BindDN             string                   `yaml:"bind_dn" json:"bind_dn"`
	BindPassword       string                   `yaml:"-" json:"bind_password"`
	BaseDN             string                   `yaml:"base_dn" json:"base_dn"`
	UserFilter         string                   `yaml:"user_filter" json:"user_filter"`
	AutoRegister       bool                     `yaml:"auto_register" json:"auto_register"`
	Attributes         map[string]string        `yaml:"attributes" json:"attributes"`
	UsernameResolution UsernameResolutionConfig `yaml:"username_resolution" json:"username_resolution"`
	AdminGroups        []string                 `yaml:"admin_groups" json:"admin_groups"`
	RoleMapping        map[string][]string      `yaml:"role_mapping" json:"role_mapping"`
	TLSMode            string                   `yaml:"tls_mode" json:"tls_mode"`
	TLSVerify          bool                     `yaml:"tls_verify" json:"tls_verify"`
	ConnectTimeout     string                   `yaml:"connect_timeout" json:"connect_timeout"`
	RequestTimeout     string                   `yaml:"request_timeout" json:"request_timeout"`
	Pool               LDAPPoolConfig           `yaml:"pool" json:"pool"`
	FailoverServers    []string                 `yaml:"failover_servers" json:"failover_servers"`
	FollowReferrals    bool                     `yaml:"follow_referrals" json:"follow_referrals"`
	PageSize           int                      `yaml:"page_size" json:"page_size"`
	NestedGroups       bool                     `yaml:"nested_groups" json:"nested_groups"`
	BindFailureBackoff string                   `yaml:"bind_failure_backoff" json:"bind_failure_backoff"`
}
type LDAPPoolConfig struct {
	MaxConns  int  `yaml:"max_conns" json:"max_conns"`
	MaxIdle   int  `yaml:"max_idle" json:"max_idle"`
	Reconnect bool `yaml:"reconnect" json:"reconnect"`
}

type SAMLConfig struct {
	Enabled   bool           `yaml:"enabled" json:"enabled"`
	Providers []SAMLProvider `yaml:"providers" json:"providers"`
}
type SAMLProvider struct {
	Name               string                   `yaml:"name" json:"name"`
	DisplayName        string                   `yaml:"display_name" json:"display_name"`
	Enabled            bool                     `yaml:"enabled" json:"enabled"`
	IDPMetadataURL     string                   `yaml:"idp_metadata_url" json:"idp_metadata_url"`
	IDPMetadataXML     string                   `yaml:"idp_metadata_xml,omitempty" json:"idp_metadata_xml,omitempty"`
	SPEntityID         string                   `yaml:"sp_entity_id" json:"sp_entity_id"`
	ACSURL             string                   `yaml:"acs_url" json:"acs_url"`
	SignRequests       bool                     `yaml:"sign_requests" json:"sign_requests"`
	ClockSkew          string                   `yaml:"clock_skew" json:"clock_skew"`
	AutoRegister       bool                     `yaml:"auto_register" json:"auto_register"`
	AttributeMapping   map[string]string        `yaml:"attribute_mapping" json:"attribute_mapping"`
	UsernameResolution UsernameResolutionConfig `yaml:"username_resolution" json:"username_resolution"`
	AdminGroups        []string                 `yaml:"admin_groups" json:"admin_groups"`
	RoleMapping        map[string][]string      `yaml:"role_mapping" json:"role_mapping"`
	NameIDFormat       string                   `yaml:"nameid_format" json:"nameid_format"`
	AutoGenerateCert   bool                     `yaml:"auto_generate_cert" json:"auto_generate_cert"`
	SPCertPath         string                   `yaml:"sp_cert_path" json:"sp_cert_path"`
	SPKeyPath          string                   `yaml:"sp_key_path" json:"sp_key_path"`
	SPPrivateKeyPEM    string                   `yaml:"-" json:"sp_private_key_pem"`
	SPCertificatePEM   string                   `yaml:"sp_certificate_pem,omitempty" json:"sp_certificate_pem,omitempty"`
	CertExpiryDays     int                      `yaml:"cert_expiry_days" json:"cert_expiry_days"`
	SLOEnabled         bool                     `yaml:"slo_enabled" json:"slo_enabled"`
	IDPSLOURL          string                   `yaml:"idp_slo_url" json:"idp_slo_url"`
	AllowIDPInitiated  bool                     `yaml:"allow_idp_initiated" json:"allow_idp_initiated"`
}
type UsernameResolutionConfig struct {
	Mode                    string `yaml:"mode" json:"mode"`
	AllowCustomOnFirstLogin bool   `yaml:"allow_custom_on_first_login" json:"allow_custom_on_first_login"`
}

var authProviderNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func ValidateExternalAuth(settings ExternalAuthConfig, security SecurityConfig) error {
	if security.Password.MinLength < 8 || security.Password.MinLength > 256 || security.Password.MaxAgeDays < 0 || security.Password.MaxAgeDays > 36500 || security.Password.HistoryCount < 0 || security.Password.HistoryCount > 1000 {
		return errors.New("password policy values are outside their allowed ranges")
	}
	for _, method := range security.MFA.Methods {
		if method != "totp" && method != "passkey" {
			return fmt.Errorf("unsupported MFA method %q", method)
		}
	}
	if security.MFA.Enabled && len(security.MFA.Methods) == 0 {
		return errors.New("at least one MFA method is required when MFA is enabled")
	}
	if err := validateProviderNames("OIDC", len(settings.OIDC.Providers), func(i int) string { return settings.OIDC.Providers[i].Name }); err != nil {
		return err
	}
	for _, p := range settings.OIDC.Providers {
		if err := validateProviderName(p.Name); err != nil {
			return err
		}
		u, err := url.Parse(p.Issuer)
		if err != nil || u.Scheme != "https" || u.Host == "" || p.ClientID == "" || strings.TrimSpace(p.ClientSecret) == "" {
			return fmt.Errorf("OIDC provider %s requires an HTTPS issuer, client ID, and client secret", p.Name)
		}
		if !p.PKCE || !p.UseState || !p.UseNonce {
			return fmt.Errorf("OIDC provider %s must enable PKCE, state, and nonce validation", p.Name)
		}
		if p.DiscoveryCacheTTL != "" {
			if _, err := time.ParseDuration(p.DiscoveryCacheTTL); err != nil {
				return fmt.Errorf("OIDC provider %s has invalid discovery_cache_ttl", p.Name)
			}
		}
		if p.ClockSkew != "" {
			if _, err := time.ParseDuration(p.ClockSkew); err != nil {
				return fmt.Errorf("OIDC provider %s has invalid clock_skew", p.Name)
			}
		}
		if p.UsernameResolution.Mode != "" && p.UsernameResolution.Mode != "prompt_on_first_login" && p.UsernameResolution.Mode != "reject_if_conflict" {
			return fmt.Errorf("OIDC provider %s has invalid username resolution mode", p.Name)
		}
	}
	if err := validateProviderNames("LDAP", len(settings.LDAP.Providers), func(i int) string { return settings.LDAP.Providers[i].Name }); err != nil {
		return err
	}
	for _, p := range settings.LDAP.Providers {
		if err := validateProviderName(p.Name); err != nil {
			return err
		}
		u, err := url.Parse(p.Server)
		if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Host == "" || p.BaseDN == "" || p.BindDN == "" {
			return fmt.Errorf("LDAP provider %s requires an ldap/ldaps server, base DN, and bind DN", p.Name)
		}
		if p.TLSMode != "ldaps" && p.TLSMode != "starttls" && p.TLSMode != "none" {
			return fmt.Errorf("LDAP provider %s has invalid tls_mode", p.Name)
		}
		if p.TLSMode == "ldaps" && u.Scheme != "ldaps" || p.TLSMode != "ldaps" && u.Scheme != "ldap" {
			return fmt.Errorf("LDAP provider %s server URL scheme must match tls_mode", p.Name)
		}
		if p.TLSMode == "none" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" {
			return fmt.Errorf("LDAP provider %s cannot disable TLS for a remote host", p.Name)
		}
		if !p.TLSVerify && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" {
			return fmt.Errorf("LDAP provider %s cannot disable certificate verification for a remote host", p.Name)
		}
		for _, v := range []string{p.ConnectTimeout, p.RequestTimeout, p.BindFailureBackoff} {
			if v != "" {
				if _, err := time.ParseDuration(v); err != nil {
					return fmt.Errorf("LDAP provider %s has an invalid timeout", p.Name)
				}
			}
		}
		if strings.TrimSpace(p.UserFilter) == "" || !strings.Contains(p.UserFilter, "{username}") {
			return fmt.Errorf("LDAP provider %s user_filter must include {username}", p.Name)
		}
	}
	if err := validateProviderNames("SAML", len(settings.SAML.Providers), func(i int) string { return settings.SAML.Providers[i].Name }); err != nil {
		return err
	}
	for _, p := range settings.SAML.Providers {
		if err := validateProviderName(p.Name); err != nil {
			return err
		}
		if p.IDPMetadataURL != "" {
			u, err := url.Parse(p.IDPMetadataURL)
			if err != nil || u.Scheme != "https" || u.Host == "" {
				return fmt.Errorf("SAML provider %s metadata URL must be HTTPS", p.Name)
			}
		} else if strings.TrimSpace(p.IDPMetadataXML) == "" {
			return fmt.Errorf("SAML provider %s requires IdP metadata URL or XML", p.Name)
		}
		for _, v := range []string{p.SPEntityID, p.ACSURL} {
			u, err := url.Parse(v)
			if err != nil || u.Scheme != "https" || u.Host == "" {
				return fmt.Errorf("SAML provider %s requires HTTPS SP entity and ACS URLs", p.Name)
			}
		}
		if (p.SPCertPath == "") != (p.SPKeyPath == "") {
			return fmt.Errorf("SAML provider %s requires both SP certificate and key paths", p.Name)
		}
	}
	return nil
}

func validateProviderNames(kind string, count int, name func(int) string) error {
	seen := make(map[string]struct{}, count)
	for i := 0; i < count; i++ {
		value := name(i)
		if err := validateProviderName(value); err != nil {
			return fmt.Errorf("%s provider %d: %w", kind, i+1, err)
		}
		if _, exists := seen[value]; exists {
			return fmt.Errorf("duplicate %s provider %q", kind, value)
		}
		seen[value] = struct{}{}
	}
	return nil
}
func validateProviderName(value string) error {
	if !authProviderNamePattern.MatchString(value) {
		return fmt.Errorf("provider name %q must use lowercase letters, digits, underscore, or hyphen", value)
	}
	return nil
}
