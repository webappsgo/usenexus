package server

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

var domainLabelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func (a *App) cachedCustomDomain(ctx context.Context, host string) (store.CustomDomain, error) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	a.domainCacheMu.RLock()
	entry, ok := a.domainCache[host]
	a.domainCacheMu.RUnlock()
	if ok && time.Now().Before(entry.expiresAt) {
		if a.metricsState != nil {
			a.metricsState.recordDomainCache(true)
		}
		return entry.domain, entry.err
	}
	if a.metricsState != nil {
		a.metricsState.recordDomainCache(false)
	}
	domain, err := a.Store.CustomDomainByName(ctx, host)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return store.CustomDomain{}, err
	}
	a.domainCacheMu.Lock()
	if a.domainCache == nil {
		a.domainCache = make(map[string]domainCacheEntry)
	}
	a.domainCache[host] = domainCacheEntry{domain: domain, err: err, expiresAt: time.Now().Add(time.Minute)}
	a.domainCacheMu.Unlock()
	a.updateDomainCacheMetrics()
	return domain, err
}

func (a *App) invalidateCustomDomainCache() {
	a.domainCacheMu.Lock()
	if a.metricsState != nil {
		a.metricsState.cacheEvictions.WithLabelValues("custom_domains").Add(float64(len(a.domainCache)))
	}
	a.domainCache = make(map[string]domainCacheEntry)
	a.domainCacheMu.Unlock()
	a.updateDomainCacheMetrics()
}

func (a *App) allowCustomDomainOperation(ownerID string) bool {
	now := time.Now()
	cutoff := now.Add(-time.Minute)
	key := ownerID
	if key == "" {
		key = "anonymous"
	}
	a.domainOperationMu.Lock()
	defer a.domainOperationMu.Unlock()
	if a.domainOperations == nil {
		a.domainOperations = make(map[string][]time.Time)
	}
	previous := a.domainOperations[key]
	active := previous[:0]
	for _, attempt := range previous {
		if attempt.After(cutoff) {
			active = append(active, attempt)
		}
	}
	if len(active) >= 10 {
		a.domainOperations[key] = active
		return false
	}
	a.domainOperations[key] = append(active, now)
	return true
}

func (a *App) domainRateLimit(w http.ResponseWriter, r *http.Request, ownerID string) bool {
	if a.allowCustomDomainOperation(ownerID) {
		return true
	}
	w.Header().Set("Retry-After", "60")
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeAPIError(w, http.StatusTooManyRequests, "RATE_LIMITED", "Too many custom domain operations. Try again in one minute.")
	} else {
		http.Error(w, "Too many custom domain operations. Try again in one minute.", http.StatusTooManyRequests)
	}
	return false
}

func (a *App) customDomainRoutingInstructions() map[string]any {
	a.publicIPMu.RLock()
	ips := a.publicIPs
	a.publicIPMu.RUnlock()
	targetIPs := make([]string, 0, 2)
	if ips.IPv4 != "" {
		targetIPs = append(targetIPs, ips.IPv4)
	}
	if ips.IPv6 != "" {
		targetIPs = append(targetIPs, ips.IPv6)
	}
	return map[string]any{"target": a.configSnapshot().Server.FQDN, "target_ips": targetIPs, "instructions": "Use a CNAME for a subdomain or A/AAAA records for an apex domain."}
}

func normalizeCustomDomain(cfg storeDomainConfig, candidate string) (string, bool, bool, error) {
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(candidate), "."))
	wildcard := strings.HasPrefix(domain, "*.")
	base := strings.TrimPrefix(domain, "*.")
	if wildcard && !cfg.allowWildcard {
		return "", false, false, errors.New("DOMAIN_INVALID")
	}
	if strings.ContainsAny(base, "/:@[]\\ ") || len(base) > 253 || net.ParseIP(base) != nil {
		return "", false, false, errors.New("DOMAIN_INVALID")
	}
	labels := strings.Split(base, ".")
	if len(labels) < 2 || len(labels[len(labels)-1]) < 2 {
		return "", false, false, errors.New("DOMAIN_INVALID")
	}
	for _, label := range labels {
		if len(label) > 63 || !domainLabelPattern.MatchString(label) {
			return "", false, false, errors.New("DOMAIN_INVALID")
		}
	}
	apex := len(labels) == 2
	if apex && !cfg.allowApex || !apex && !cfg.allowSubdomain {
		return "", false, false, errors.New("DOMAIN_INVALID")
	}
	for _, reserved := range cfg.reserved {
		pattern := strings.ToLower(strings.TrimSpace(reserved))
		if match, _ := path.Match(pattern, base); match || strings.HasPrefix(pattern, "*.") && strings.HasSuffix(base, strings.TrimPrefix(pattern, "*")) {
			return "", false, false, errors.New("DOMAIN_RESERVED")
		}
	}
	for _, expression := range cfg.blockedPatterns {
		compiled, err := regexp.Compile(expression)
		if err != nil {
			return "", false, false, errors.New("DOMAIN_INVALID")
		}
		if compiled.MatchString(base) {
			return "", false, false, errors.New("DOMAIN_RESERVED")
		}
	}
	if wildcard {
		return "*." + base, false, true, nil
	}
	return base, apex, false, nil
}

type storeDomainConfig struct {
	allowApex, allowSubdomain, allowWildcard bool
	reserved, blockedPatterns                []string
}

func (a *App) customDomainConfig() storeDomainConfig {
	cfg := a.configSnapshot().Server.Features.CustomDomains
	return storeDomainConfig{allowApex: cfg.AllowApex, allowSubdomain: cfg.AllowSubdomain, allowWildcard: cfg.AllowWildcard, reserved: cfg.Reserved, blockedPatterns: cfg.BlockedPatterns}
}

func (a *App) domainOwner(r *http.Request, ownerType string) (string, string, error) {
	if ownerType == "user" {
		_, user, ok := a.currentUser(r)
		if !ok {
			return "", "", errors.New("UNAUTHORIZED")
		}
		return user.ID, user.Username, nil
	}
	_, user, ok := a.currentUser(r)
	if !ok {
		return "", "", errors.New("UNAUTHORIZED")
	}
	org, err := a.Store.OrganizationBySlug(r.Context(), chi.URLParam(r, "slug"), user.ID, false)
	if err != nil {
		return "", "", errors.New("NOT_FOUND")
	}
	if org.YourRole != "owner" && org.YourRole != "admin" {
		return "", "", errors.New("FORBIDDEN")
	}
	return org.ID, org.Slug, nil
}

func (a *App) domainActor(r *http.Request) (string, string) {
	if _, user, ok := a.currentUser(r); ok {
		return "user", user.ID
	}
	return "system", ""
}

func (a *App) userDomainsPage(w http.ResponseWriter, r *http.Request) {
	a.customDomainsPage(w, r, "user")
}

func (a *App) orgDomainsPage(w http.ResponseWriter, r *http.Request) {
	a.customDomainsPage(w, r, "org")
}

func (a *App) customDomainsPage(w http.ResponseWriter, r *http.Request, ownerType string) {
	ownerID, ownerSlug, err := a.domainOwner(r, ownerType)
	if err != nil {
		if err.Error() == "UNAUTHORIZED" {
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}
		if err.Error() == "FORBIDDEN" {
			http.Error(w, "Organization owner or admin access is required.", http.StatusForbidden)
			return
		}
		http.NotFound(w, r)
		return
	}
	base := "/users/domains"
	if ownerType == "org" {
		base = "/orgs/" + ownerSlug + "/domains"
	}
	if strings.HasSuffix(r.URL.Path, "/add") {
		fields := []userField{{Name: "domain", Label: "Domain name", Type: "text", Attrs: `required maxlength=253 autocomplete=url`}}
		if r.Method == http.MethodGet {
			a.newUserForm(w, r, "Add a custom domain", base+"/add", fields, "", http.StatusOK)
			return
		}
		if err := parseLimitedForm(w, r, 4096); err != nil || !a.userPostCSRF(r) {
			a.newUserForm(w, r, "Add a custom domain", base+"/add", fields, "The form expired.", http.StatusForbidden)
			return
		}
		if !a.domainRateLimit(w, r, ownerID) {
			return
		}
		actorType, actorID := a.domainActor(r)
		created, err := a.createCustomDomain(r.Context(), ownerType, ownerID, r.FormValue("domain"), actorType, actorID)
		if err != nil {
			a.newUserForm(w, r, "Add a custom domain", base+"/add", fields, "The domain is invalid, reserved, or unavailable.", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, base+"/"+pathEscapeDomain(created.Domain), http.StatusSeeOther)
		return
	}
	domains, err := a.Store.ListCustomDomains(r.Context(), ownerType, ownerID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var body strings.Builder
	body.WriteString(`<p><a href="` + template.HTMLEscapeString(base) + `/add">Add a custom domain</a></p><div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">Domain</th><th scope="col">Status</th><th scope="col">TLS</th></tr></thead><tbody>`)
	for _, domain := range domains {
		fmt.Fprintf(&body, `<tr><td><a href="%s/%s">%s</a></td><td>%s</td><td>%s</td></tr>`, template.HTMLEscapeString(base), template.HTMLEscapeString(pathEscapeDomain(domain.Domain)), template.HTMLEscapeString(domain.Domain), template.HTMLEscapeString(domain.Status), template.HTMLEscapeString(domain.SSLStatus))
	}
	body.WriteString(`</tbody></table></div>`)
	a.userForm(w, r, userPageData{Title: "Custom domains", Body: template.HTML(body.String())}, http.StatusOK)
}

func pathEscapeDomain(domain string) string {
	return strings.ReplaceAll(domain, "*", "%2A")
}

func (a *App) userDomainDetailPage(w http.ResponseWriter, r *http.Request) {
	a.customDomainDetailPage(w, r, "user")
}

func (a *App) orgDomainDetailPage(w http.ResponseWriter, r *http.Request) {
	a.customDomainDetailPage(w, r, "org")
}

func (a *App) customDomainDetailPage(w http.ResponseWriter, r *http.Request, ownerType string) {
	ownerID, ownerSlug, err := a.domainOwner(r, ownerType)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	domain, err := a.Store.CustomDomainByOwner(r.Context(), ownerType, ownerID, chi.URLParam(r, "domain"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	base := "/users/domains"
	if ownerType == "org" {
		base = "/orgs/" + ownerSlug + "/domains"
	}
	csrf := userCSRF(r)
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/delete") {
		csrf, err := a.userFormCSRFToken(w, r)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		field := userField{Name: "confirm", Label: "Type " + domain.Domain + " to permanently delete this domain", Type: "text", Attrs: "required autocomplete=off"}
		a.userForm(w, r, userPageData{Title: "Delete custom domain", Action: r.URL.Path, CSRF: csrf, Form: true, Fields: []userField{field}, Submit: "Delete domain"}, http.StatusOK)
		return
	}
	var body strings.Builder
	fmt.Fprintf(&body, `<p>Verification: %s</p><p>TLS: %s</p><p>Domain status: %s</p><h2>DNS ownership record</h2><dl><dt>Type</dt><dd>TXT</dd><dt>Name</dt><dd>_verify.%s</dd><dt>Value</dt><dd>%s</dd></dl>`, template.HTMLEscapeString(domain.VerificationStatus), template.HTMLEscapeString(domain.SSLStatus), template.HTMLEscapeString(domain.Status), template.HTMLEscapeString(strings.TrimPrefix(domain.Domain, "*.")), template.HTMLEscapeString(domain.VerificationToken))
	fmt.Fprintf(&body, `<form method="post" action="%s/%s/verify"><input type="hidden" name="csrf_token" value="%s"><button>Check DNS verification</button></form><p><a href="%s/%s/delete">Delete domain</a></p>`, template.HTMLEscapeString(base), template.HTMLEscapeString(pathEscapeDomain(domain.Domain)), template.HTMLEscapeString(csrf), template.HTMLEscapeString(base), template.HTMLEscapeString(pathEscapeDomain(domain.Domain)))
	if domain.VerificationStatus == "verified" && domain.Status == "active" {
		fmt.Fprintf(&body, `<h2>SSL certificate</h2><p>Status: %s</p><form method="post" action="%s/%s/ssl"><input type="hidden" name="csrf_token" value="%s"><label>Challenge <select name="challenge"><option value="auto">Automatic HTTP/TLS challenge</option><option value="dns-01">DNS-01 (Cloudflare)</option></select></label><label>Cloudflare API token for DNS-01 <input type="password" name="api_token" autocomplete="new-password"></label><button>Issue or renew certificate</button></form>`, template.HTMLEscapeString(domain.SSLStatus), template.HTMLEscapeString(base), template.HTMLEscapeString(pathEscapeDomain(domain.Domain)), template.HTMLEscapeString(csrf))
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 2048); err != nil || !a.userPostCSRF(r) {
			http.Error(w, "The form expired.", http.StatusForbidden)
			return
		}
		if !a.domainRateLimit(w, r, ownerID) {
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/verify"):
			actorType, actorID := a.domainActor(r)
			if err := a.verifyCustomDomain(r.Context(), domain, actorType, actorID); err != nil {
				a.userForm(w, r, userPageData{Title: "Domain verification", Message: "DNS verification could not confirm the TXT record.", Body: template.HTML(body.String())}, http.StatusBadRequest)
				return
			}
		case strings.HasSuffix(r.URL.Path, "/delete"):
			if r.PostFormValue("confirm") != domain.Domain {
				http.Error(w, "domain confirmation did not match", http.StatusBadRequest)
				return
			}
			for key := range r.PostForm {
				if key != "csrf_token" && key != "confirm" {
					http.Error(w, "unexpected form field", http.StatusBadRequest)
					return
				}
			}
			actorType, actorID := a.domainActor(r)
			if err := a.Store.DeleteCustomDomain(r.Context(), domain.ID, ownerType, ownerID, actorType, actorID, false); err != nil {
				a.internalError(w, r, err)
				return
			}
			a.invalidateCustomDomainCache()
			http.Redirect(w, r, base, http.StatusSeeOther)
			return
		case strings.HasSuffix(r.URL.Path, "/ssl"):
			challenge := r.FormValue("challenge")
			if challenge == "" {
				challenge = "auto"
			}
			var sslErr error
			if challenge == "dns-01" {
				sslErr = a.configureCustomDomainDNS01(r.Context(), domain, "cloudflare", r.FormValue("api_token"))
			} else {
				sslErr = a.enableCustomDomainSSL(r.Context(), domain, challenge)
			}
			if sslErr != nil {
				a.userForm(w, r, userPageData{Title: "SSL configuration", Message: "Certificate issuance failed. Check that the domain points to this server and try again.", Body: template.HTML(body.String())}, http.StatusBadGateway)
				return
			}
			http.Redirect(w, r, base+"/"+pathEscapeDomain(domain.Domain)+"/ssl", http.StatusSeeOther)
			return
		default:
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, base+"/"+pathEscapeDomain(domain.Domain), http.StatusSeeOther)
		return
	}
	a.userForm(w, r, userPageData{Title: "Custom domain " + domain.Domain, Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) createCustomDomain(ctx context.Context, ownerType, ownerID, candidate, actorType, actorID string) (store.CustomDomain, error) {
	domainName, apex, wildcard, err := normalizeCustomDomain(a.customDomainConfig(), candidate)
	if err != nil {
		return store.CustomDomain{}, err
	}
	limit := a.configSnapshot().Server.Features.CustomDomains.MaxDomainsPerUser
	if ownerType == "org" {
		limit = a.configSnapshot().Server.Features.CustomDomains.MaxDomainsPerOrg
	}
	count, err := a.Store.CountCustomDomains(ctx, ownerType, ownerID)
	if err != nil {
		return store.CustomDomain{}, err
	}
	if limit != 0 && count >= limit {
		return store.CustomDomain{}, errors.New("DOMAIN_LIMIT")
	}
	token, err := service.NewSecret(32)
	if err != nil {
		return store.CustomDomain{}, err
	}
	created, err := a.Store.CreateCustomDomain(ctx, store.CustomDomain{OwnerType: ownerType, OwnerID: ownerID, Domain: domainName, IsApex: apex, IsWildcard: wildcard, VerificationToken: token}, actorType, actorID)
	if err == nil {
		a.invalidateCustomDomainCache()
	}
	return created, err
}

func (a *App) verifyCustomDomain(ctx context.Context, domain store.CustomDomain, actors ...string) error {
	lookupName := "_verify." + strings.TrimPrefix(domain.Domain, "*.")
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	lookup := a.domainTXTLookup
	if lookup == nil {
		lookup = net.DefaultResolver.LookupTXT
	}
	values, err := lookup(lookupCtx, lookupName)
	if err != nil {
		_ = a.Store.RecordCustomDomainCheck(ctx, domain.ID, false, actors...)
		return fmt.Errorf("DNS_LOOKUP_FAILED: %w", err)
	}
	matched := false
	for _, value := range values {
		if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(value)), []byte(domain.VerificationToken)) == 1 {
			matched = true
			break
		}
	}
	if err := a.Store.RecordCustomDomainCheck(ctx, domain.ID, matched, actors...); err != nil {
		return err
	}
	a.invalidateCustomDomainCache()
	if !matched {
		return errors.New("TXT_RECORD_MISSING")
	}
	return nil
}

func (a *App) userDomainsAPI(w http.ResponseWriter, r *http.Request) {
	a.customDomainsAPI(w, r, "user")
}

func (a *App) orgDomainsAPI(w http.ResponseWriter, r *http.Request) {
	a.customDomainsAPI(w, r, "org")
}

func (a *App) customDomainsAPI(w http.ResponseWriter, r *http.Request, ownerType string) {
	ownerID, ownerSlug, err := a.domainOwner(r, ownerType)
	if err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error(), "Custom domain access is unavailable.")
		return
	}
	if r.Method == http.MethodGet {
		domains, err := a.Store.ListCustomDomains(r.Context(), ownerType, ownerID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": domains, "count": len(domains)})
		return
	}
	if !a.domainRateLimit(w, r, ownerID) {
		return
	}
	var input struct {
		Domain string `json:"domain"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	decoder := newRequestJSONDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A domain name is required.")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid domain request.")
		return
	}
	actorType, actorID := a.domainActor(r)
	domain, err := a.createCustomDomain(r.Context(), ownerType, ownerID, input.Domain, actorType, actorID)
	if err != nil {
		status := http.StatusBadRequest
		code := err.Error()
		if code == "DOMAIN_EXISTS" {
			status = http.StatusConflict
		} else if code != "DOMAIN_INVALID" && code != "DOMAIN_RESERVED" && code != "DOMAIN_LIMIT" {
			code = "DOMAIN_EXISTS"
			status = http.StatusConflict
		}
		writeAPIError(w, status, code, "The domain is invalid, reserved, unavailable, or over the account limit.")
		return
	}
	base := "/api/" + a.configSnapshot().Server.APIVersion + "/users/domains"
	if ownerType == "org" {
		base = "/api/" + a.configSnapshot().Server.APIVersion + "/orgs/" + ownerSlug + "/domains"
	}
	w.Header().Set("Location", base+"/"+pathEscapeDomain(domain.Domain))
	w.Header().Set("X-DNS-Verification-Name", "_verify."+strings.TrimPrefix(domain.Domain, "*."))
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": domain, "dns_instructions": map[string]any{"verification": map[string]string{"type": "TXT", "name": "_verify." + strings.TrimPrefix(domain.Domain, "*."), "value": domain.VerificationToken}, "routing": a.customDomainRoutingInstructions()}})
}

func (a *App) userDomainAPI(w http.ResponseWriter, r *http.Request) {
	a.customDomainAPI(w, r, "user")
}

func (a *App) orgDomainAPI(w http.ResponseWriter, r *http.Request) {
	a.customDomainAPI(w, r, "org")
}

func (a *App) customDomainAPI(w http.ResponseWriter, r *http.Request, ownerType string) {
	ownerID, _, err := a.domainOwner(r, ownerType)
	if err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error(), "Custom domain access is unavailable.")
		return
	}
	domain, err := a.Store.CustomDomainByOwner(r.Context(), ownerType, ownerID, chi.URLParam(r, "domain"))
	if err != nil {
		writeAPIError(w, http.StatusNotFound, "DOMAIN_NOT_FOUND", "Custom domain was not found.")
		return
	}
	if r.Method == http.MethodDelete {
		if !a.domainRateLimit(w, r, ownerID) {
			return
		}
		actorType, actorID := a.domainActor(r)
		if err := a.Store.DeleteCustomDomain(r.Context(), domain.ID, ownerType, ownerID, actorType, actorID, false); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.invalidateCustomDomainCache()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"status": "deleted"}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": domain})
}

func (a *App) userDomainVerifyAPI(w http.ResponseWriter, r *http.Request) {
	a.customDomainVerifyAPI(w, r, "user")
}

func (a *App) orgDomainVerifyAPI(w http.ResponseWriter, r *http.Request) {
	a.customDomainVerifyAPI(w, r, "org")
}

func (a *App) customDomainVerifyAPI(w http.ResponseWriter, r *http.Request, ownerType string) {
	ownerID, _, err := a.domainOwner(r, ownerType)
	if err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error(), "Custom domain access is unavailable.")
		return
	}
	if !a.domainRateLimit(w, r, ownerID) {
		return
	}
	domain, err := a.Store.CustomDomainByOwner(r.Context(), ownerType, ownerID, chi.URLParam(r, "domain"))
	if err != nil {
		writeAPIError(w, http.StatusNotFound, "DOMAIN_NOT_FOUND", "Custom domain was not found.")
		return
	}
	actorType, actorID := a.domainActor(r)
	if err := a.verifyCustomDomain(r.Context(), domain, actorType, actorID); err != nil {
		code := "TXT_RECORD_MISSING"
		if strings.HasPrefix(err.Error(), "DNS_LOOKUP_FAILED") {
			code = "DNS_LOOKUP_FAILED"
		}
		writeAPIError(w, http.StatusBadRequest, code, "The domain ownership TXT record could not be confirmed.")
		return
	}
	domain, err = a.Store.CustomDomainByID(r.Context(), domain.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": domain})
}

func (a *App) userDomainDNSAPI(w http.ResponseWriter, r *http.Request) {
	a.customDomainDNSAPI(w, r, "user")
}

func (a *App) orgDomainDNSAPI(w http.ResponseWriter, r *http.Request) {
	a.customDomainDNSAPI(w, r, "org")
}

func (a *App) customDomainDNSAPI(w http.ResponseWriter, r *http.Request, ownerType string) {
	ownerID, _, err := a.domainOwner(r, ownerType)
	if err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error(), "Custom domain access is unavailable.")
		return
	}
	domain, err := a.Store.CustomDomainByOwner(r.Context(), ownerType, ownerID, chi.URLParam(r, "domain"))
	if err != nil {
		writeAPIError(w, http.StatusNotFound, "DOMAIN_NOT_FOUND", "Custom domain was not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"verification": map[string]string{"type": "TXT", "name": "_verify." + strings.TrimPrefix(domain.Domain, "*."), "value": domain.VerificationToken}, "routing": a.customDomainRoutingInstructions()}})
}

func (a *App) userDomainSSLAPI(w http.ResponseWriter, r *http.Request) {
	a.customDomainSSLAPI(w, r, "user")
}
func (a *App) orgDomainSSLAPI(w http.ResponseWriter, r *http.Request) {
	a.customDomainSSLAPI(w, r, "org")
}

func (a *App) customDomainSSLAPI(w http.ResponseWriter, r *http.Request, ownerType string) {
	ownerID, _, err := a.domainOwner(r, ownerType)
	if err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error(), "Custom domain access is unavailable.")
		return
	}
	domain, err := a.Store.CustomDomainByOwner(r.Context(), ownerType, ownerID, chi.URLParam(r, "domain"))
	if err != nil {
		writeAPIError(w, http.StatusNotFound, "DOMAIN_NOT_FOUND", "Custom domain was not found.")
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"domain": domain.Domain, "ssl_enabled": domain.SSLEnabled, "ssl_status": domain.SSLStatus, "ssl_challenge": domain.SSLChallenge, "ssl_issued_at": domain.SSLIssuedAt, "ssl_expires_at": domain.SSLExpiresAt, "ssl_last_error": domain.SSLError}})
		return
	}
	if !a.domainRateLimit(w, r, ownerID) {
		return
	}
	var input struct {
		Challenge   string `json:"challenge"`
		Provider    string `json:"provider"`
		Credentials struct {
			APIToken string `json:"api_token"`
		} `json:"credentials"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	decoder := newRequestJSONDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil && !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid SSL configuration request.")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid SSL configuration request.")
		return
	}
	if input.Challenge == "" {
		input.Challenge = "auto"
	}
	if input.Challenge == "auto" && domain.IsWildcard {
		writeAPIError(w, http.StatusBadRequest, "SSL_PROVIDER_INVALID", "Wildcard certificates require DNS-01 provider configuration.")
		return
	}
	var issueErr error
	if input.Challenge == "dns-01" {
		if input.Provider == "" {
			input.Provider = "cloudflare"
		}
		issueErr = a.configureCustomDomainDNS01(r.Context(), domain, input.Provider, input.Credentials.APIToken)
	} else {
		issueErr = a.enableCustomDomainSSL(r.Context(), domain, input.Challenge)
	}
	if issueErr != nil {
		code := "SSL_ISSUANCE_FAILED"
		if strings.Contains(issueErr.Error(), "SSL_PROVIDER") {
			code = "SSL_PROVIDER_INVALID"
		} else if strings.Contains(issueErr.Error(), "SSL_CREDENTIALS") {
			code = "SSL_CREDENTIALS_INVALID"
		} else if strings.Contains(issueErr.Error(), "challenge") || strings.Contains(issueErr.Error(), "authorization") {
			code = "SSL_CHALLENGE_FAILED"
		}
		status := http.StatusBadGateway
		if code == "SSL_PROVIDER_INVALID" || code == "SSL_CREDENTIALS_INVALID" {
			status = http.StatusBadRequest
		}
		writeAPIError(w, status, code, "The certificate authority could not issue a certificate for this domain.")
		return
	}
	updated, err := a.Store.CustomDomainByID(r.Context(), domain.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": updated})
}

func (a *App) enableCustomDomainSSL(ctx context.Context, domain store.CustomDomain, challenge string) error {
	if domain.VerificationStatus != "verified" || domain.Status != "active" {
		return errors.New("DOMAIN_NOT_VERIFIED")
	}
	if challenge == "dns-01" {
		if a.issueDNSDomainCert == nil {
			return errors.New("SSL_ISSUANCE_FAILED: DNS-01 ACME is unavailable")
		}
		if domain.SSLChallenge != "dns-01" || domain.SSLCredentials == "" {
			return errors.New("SSL_CREDENTIALS_INVALID")
		}
		issueCtx, cancel := context.WithTimeout(ctx, 4*time.Minute)
		defer cancel()
		if err := a.issueDNSDomainCert(issueCtx, domain); err != nil {
			_ = a.Store.SetCustomDomainSSLError(ctx, domain.ID, err.Error())
			return fmt.Errorf("SSL_ISSUANCE_FAILED: %w", err)
		}
		a.invalidateCustomDomainCache()
		return nil
	}
	if a.issueDomainCert == nil {
		return errors.New("SSL_ISSUANCE_FAILED: ACME is unavailable")
	}
	if err := a.Store.ConfigureCustomDomainSSL(ctx, domain.ID, challenge); err != nil {
		return err
	}
	issueCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := a.issueDomainCert(issueCtx, domain.Domain); err != nil {
		_ = a.Store.SetCustomDomainSSLError(ctx, domain.ID, err.Error())
		return fmt.Errorf("SSL_ISSUANCE_FAILED: %w", err)
	}
	a.invalidateCustomDomainCache()
	return nil
}

func (a *App) configureCustomDomainDNS01(ctx context.Context, domain store.CustomDomain, provider, token string) error {
	if provider != "cloudflare" {
		return errors.New("SSL_PROVIDER_INVALID")
	}
	if strings.TrimSpace(token) == "" {
		return errors.New("SSL_CREDENTIALS_INVALID")
	}
	if a.issueDNSDomainCert == nil {
		return errors.New("SSL_ISSUANCE_FAILED: DNS-01 ACME is unavailable")
	}
	validateCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := a.validateCloudflareToken(validateCtx, strings.TrimSpace(token)); err != nil {
		return fmt.Errorf("SSL_CREDENTIALS_INVALID: %w", err)
	}
	credentials, err := json.Marshal(map[string]string{"api_token": strings.TrimSpace(token)})
	if err != nil {
		return err
	}
	ciphertext, err := service.EncryptSecret(a.installationSecret(), credentials)
	if err != nil {
		return fmt.Errorf("encrypt DNS provider credentials: %w", err)
	}
	if err := a.Store.ConfigureCustomDomainDNS01(ctx, domain.ID, provider, encodeCredentialCiphertext(ciphertext)); err != nil {
		return err
	}
	domain.SSLChallenge = "dns-01"
	domain.SSLProvider = provider
	domain.SSLCredentials = encodeCredentialCiphertext(ciphertext)
	issueCtx, issueCancel := context.WithTimeout(ctx, 4*time.Minute)
	defer issueCancel()
	if err := a.issueDNSDomainCert(issueCtx, domain); err != nil {
		_ = a.Store.SetCustomDomainSSLError(ctx, domain.ID, err.Error())
		return fmt.Errorf("SSL_ISSUANCE_FAILED: %w", err)
	}
	a.invalidateCustomDomainCache()
	return nil
}
