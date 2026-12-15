package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestCacheSettingsPageNeverRendersSavedCredentials(t *testing.T) {
	settings := config.CacheConfig{
		Type: "redis", URL: "rediss://cache-user:private-url-secret@cache.example.test:6379/2",
		Password: "private-password-secret", Host: "cache.example.test", Port: 6379,
	}
	var output strings.Builder
	if err := cacheSettingsPageTemplate.Execute(&output, cacheSettingsPageDataFromConfig(settings)); err != nil {
		t.Fatal(err)
	}
	rendered := output.String()
	for _, secret := range []string{"private-url-secret", "private-password-secret", "cache-user:private-url-secret"} {
		if strings.Contains(rendered, secret) {
			t.Fatalf("cache settings page exposed a saved credential")
		}
	}
	if !strings.Contains(rendered, "A URL is currently saved; its value is hidden.") || !strings.Contains(rendered, "A password is currently saved; leave blank to keep it.") {
		t.Fatal("cache settings page does not report saved credential state")
	}
	if !strings.Contains(rendered, `method="post"`) || strings.Contains(rendered, "<script") {
		t.Fatal("cache settings page must use a no-JavaScript POST form")
	}
}

func TestParseCacheSettingsFormPreservesBlankCredentials(t *testing.T) {
	current := config.CacheConfig{
		Type: "redis", URL: "rediss://cache-user:private-url-secret@cache.example.test:6379/2",
		Password: "private-password-secret", Host: "cache.example.test", Port: 6379,
	}
	form := url.Values{
		"type": {"valkey"}, "url": {""}, "host": {"valkey.example.test"}, "port": {"6380"},
		"db": {"3"}, "username": {"operator"}, "password": {""}, "tls": {"true"},
		"tls_skip_verify": {"false"}, "tls_ca": {"ca.pem"}, "tls_cert": {"client.pem"},
		"tls_key": {"client-key.pem"}, "pool_size": {"20"}, "min_idle": {"4"},
		"timeout": {"2s"}, "prefix": {"usenexus-test:"}, "ttl": {"10m"},
		"cluster": {"1"}, "cluster_nodes": {"node1.example.test:6379\nnode2.example.test:6379"},
	}
	request := httptest.NewRequest("POST", "/", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	settings, err := parseCacheSettingsForm(request, current)
	if err != nil {
		t.Fatal(err)
	}
	if settings.URL != current.URL || settings.Password != current.Password {
		t.Fatal("blank credential fields should preserve the existing saved credentials")
	}
	if settings.Type != "valkey" || settings.Host != "valkey.example.test" || settings.Port != 6380 || settings.DB != 3 || settings.Username != "operator" {
		t.Fatalf("connection settings were not parsed: %+v", settings)
	}
	if settings.TLS == nil || !*settings.TLS || settings.TLSSkipVerify == nil || *settings.TLSSkipVerify {
		t.Fatal("TLS choices were not parsed")
	}
	if len(settings.ClusterNodes) != 2 || settings.ClusterNodes[1] != "node2.example.test:6379" {
		t.Fatalf("cluster seed nodes were not parsed: %#v", settings.ClusterNodes)
	}
}

func TestAdminCacheSettingsPageRequiresSessionCSRFAndPersists(t *testing.T) {
	t.Setenv("CACHE_URL", "")
	t.Setenv("CACHE_PASSWORD", "")
	app, database, configPath, sessionToken, csrfToken, _ := newRateLimitAdminApp(t)
	defer func() {
		if err := database.Close(); err != nil {
			t.Errorf("close cache settings database: %v", err)
		}
	}()
	app.ConfigPath = configPath
	get := httptest.NewRequest("GET", "/server/administration/settings/cache", nil)
	get.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	get.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	getResponse := httptest.NewRecorder()
	app.adminCacheSettingsPage(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), "Cache backend") || !strings.Contains(getResponse.Body.String(), `action="/server/administration/settings/cache"`) {
		t.Fatalf("cache settings GET returned %d: %s", getResponse.Code, getResponse.Body.String())
	}
	if strings.Contains(getResponse.Body.String(), "<script") || !strings.Contains(getResponse.Body.String(), "require a restart") {
		t.Fatal("cache settings page must work without JavaScript and explain restart behavior")
	}

	form := url.Values{
		"csrf_token": {csrfToken}, "type": {"memory"}, "url": {""}, "host": {"localhost"},
		"port": {"6379"}, "db": {"0"}, "username": {""}, "password": {""}, "tls": {"unset"},
		"tls_skip_verify": {"unset"}, "tls_ca": {""}, "tls_cert": {""}, "tls_key": {""},
		"pool_size": {"10"}, "min_idle": {"2"}, "timeout": {"5s"}, "prefix": {"usenexus:"},
		"ttl": {"1h"}, "cluster_nodes": {""},
	}
	post := httptest.NewRequest("POST", "/server/administration/settings/cache", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	post.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	postResponse := httptest.NewRecorder()
	app.adminCacheSettingsPage(postResponse, post)
	if postResponse.Code != http.StatusSeeOther {
		t.Fatalf("cache settings POST returned %d: %s", postResponse.Code, postResponse.Body.String())
	}
	if app.configSnapshot().Server.Cache.Type != "memory" {
		t.Fatalf("pending cache type = %q, want memory", app.configSnapshot().Server.Cache.Type)
	}
	loaded, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Cache.Type != "memory" {
		t.Fatalf("persisted cache type = %q, want memory", loaded.Server.Cache.Type)
	}
}
