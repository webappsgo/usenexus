//go:build e2e

package e2e

import (
	"context"
	_ "embed"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

var browserEndpoint = strings.TrimSpace(os.Getenv("E2E_CHROME_WS"))

// axe-core v4.14.1 is unmodified from the official npm distribution; SHA-256: 29348999450cdf2849a8e70b7912fc2da85a849da39c0d0d5394f51d4a9ed95c.
//
//go:embed vendor/axe.min.js
var axeSource string

func captureFailure(t *testing.T, ctx context.Context, name string) {
	t.Helper()
	directory := strings.TrimSpace(os.Getenv("E2E_ARTIFACT_DIR"))
	if directory == "" {
		return
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Logf("create artifact directory: %v", err)
		return
	}
	var page string
	if err := chromedp.Run(ctx, chromedp.OuterHTML("html", &page, chromedp.ByQuery)); err == nil {
		if err := os.WriteFile(filepath.Join(directory, name+".html"), []byte(page), 0o600); err != nil {
			t.Logf("save page artifact: %v", err)
		}
	}
	var screenshot []byte
	if err := chromedp.Run(ctx, chromedp.FullScreenshot(&screenshot, 90)); err == nil {
		if err := os.WriteFile(filepath.Join(directory, name+".png"), screenshot, 0o600); err != nil {
			t.Logf("save screenshot artifact: %v", err)
		}
	}
}

func browserContext(t *testing.T, noJavaScript bool) context.Context {
	return browserContextWithTimeout(t, noJavaScript, 45*time.Second)
}

func browserContextWithTimeout(t *testing.T, noJavaScript bool, timeout time.Duration) context.Context {
	t.Helper()
	if browserEndpoint == "" {
		t.Fatal("E2E_CHROME_WS is required")
	}
	allocator, cancelAllocator := chromedp.NewRemoteAllocator(context.Background(), browserEndpoint)
	browser, cancelBrowser := chromedp.NewContext(allocator, chromedp.WithNewBrowserContext())
	t.Cleanup(cancelBrowser)
	t.Cleanup(cancelAllocator)
	deadline, cancelDeadline := context.WithTimeout(browser, timeout)
	t.Cleanup(cancelDeadline)
	if noJavaScript {
		if err := chromedp.Run(deadline, emulation.SetScriptExecutionDisabled(true)); err != nil {
			t.Fatalf("disable browser JavaScript: %v", err)
		}
	}
	return deadline
}

func browserLogin(ctx context.Context, loginURL, username, password string) error {
	loginContext, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var location string
	if err := chromedp.Run(loginContext, chromedp.Navigate(loginURL), chromedp.Location(&location)); err != nil {
		return err
	}
	if !strings.Contains(location, "/server/auth/login") {
		var authenticated bool
		if err := chromedp.Run(loginContext, chromedp.Evaluate(`document.body.innerText.includes("Signed in as")`, &authenticated)); err != nil {
			return err
		}
		if authenticated {
			return nil
		}
		return fmt.Errorf("login redirected before the sign-in form appeared")
	}
	var cookiePromptVisible bool
	if err := chromedp.Run(loginContext, chromedp.Evaluate(`document.querySelector("#cookie-consent") !== null`, &cookiePromptVisible)); err != nil {
		return err
	}
	if cookiePromptVisible {
		if err := chromedp.Run(loginContext,
			chromedp.Click(`#cookie-consent form button.btn-decline`, chromedp.ByQuery),
			chromedp.WaitNotPresent(`#cookie-consent`, chromedp.ByQuery),
		); err != nil {
			return fmt.Errorf("dismiss cookie consent prompt: %w", err)
		}
	}
	if err := chromedp.Run(loginContext,
		chromedp.SendKeys(`input[name="username"]`, username, chromedp.ByQuery),
		chromedp.SendKeys(`input[name="password"]`, password, chromedp.ByQuery),
		chromedp.Click(`main form button[type="submit"]`, chromedp.ByQuery),
	); err != nil {
		return err
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	var lastErr error
	for {
		if err := chromedp.Run(loginContext, chromedp.Location(&location)); err == nil {
			if !strings.Contains(location, "/server/auth/login") {
				return nil
			}
		} else {
			lastErr = err
		}
		select {
		case <-loginContext.Done():
			if lastErr != nil {
				return fmt.Errorf("wait for sign-in redirect: %w", lastErr)
			}
			return fmt.Errorf("wait for sign-in redirect: %w", loginContext.Err())
		case <-ticker.C:
		}
	}
}

func requiredAdminPageRoutes() ([]string, error) {
	data, err := os.ReadFile(filepath.Join("..", "..", "AI.md"))
	if err != nil {
		return nil, fmt.Errorf("read authoritative admin page registry: %w", err)
	}
	content := string(data)
	start := strings.Index(content, "### Required Admin Pages")
	if start < 0 {
		return nil, fmt.Errorf("AI.md has no Required Admin Pages registry")
	}
	end := strings.Index(content[start:], "**Page registry and HTML action registry")
	if end < 0 {
		return nil, fmt.Errorf("AI.md admin page registry has no terminating contract")
	}
	content = content[start : start+end]
	var routes []string
	for _, line := range strings.Split(content, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "|") {
			continue
		}
		columns := strings.Split(line, "|")
		if len(columns) < 5 || strings.TrimSpace(columns[2]) != "GET" {
			continue
		}
		path := strings.Trim(strings.TrimSpace(columns[1]), "`")
		if !strings.HasPrefix(path, "/server/{admin_path}") {
			continue
		}
		path = strings.ReplaceAll(path, "{admin_path}", suite.adminPath)
		path = strings.ReplaceAll(path, "{admin_username}", adminUsername)
		routes = append(routes, path)
	}
	if len(routes) == 0 {
		return nil, fmt.Errorf("AI.md Required Admin Pages registry contained no routes")
	}
	return routes, nil
}

func discoverBrowserPages(ctx context.Context, seeds []string, limit int) ([]string, error) {
	queue := append([]string(nil), seeds...)
	visited := make(map[string]bool)
	htmlPages := make(map[string]bool)
	for len(queue) > 0 && len(visited) < limit {
		path := queue[0]
		queue = queue[1:]
		parsed, err := url.Parse(path)
		if err != nil {
			return nil, fmt.Errorf("parse server page path %q: %w", path, err)
		}
		if parsed.IsAbs() || parsed.Host != "" || parsed.Path == "" || !strings.HasPrefix(parsed.Path, "/") {
			continue
		}
		path = parsed.Path
		if visited[path] || strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/static/") || strings.HasSuffix(path, "/download") || strings.HasSuffix(path, "/export") || strings.HasSuffix(path, ".xml") || strings.HasSuffix(path, ".json") || strings.HasSuffix(path, ".pdf") || strings.HasSuffix(path, ".svg") || strings.HasSuffix(path, ".png") || strings.HasSuffix(path, ".jpg") || strings.HasSuffix(path, ".zip") {
			continue
		}
		visited[path] = true
		if err := chromedp.Run(ctx, chromedp.Navigate(suite.browserBaseURL+path)); err != nil {
			if !strings.Contains(err.Error(), "net::ERR_ABORTED") {
				return nil, fmt.Errorf("navigate discovered page %s: %w", path, err)
			}
			if retryErr := chromedp.Run(ctx, chromedp.Navigate(suite.browserBaseURL+path)); retryErr != nil {
				return nil, fmt.Errorf("retry navigation to discovered page %s: %w", path, retryErr)
			}
		}
		var page struct {
			HTML  bool     `json:"html"`
			Links []string `json:"links"`
		}
		if err := chromedp.Run(ctx, chromedp.Evaluate(`({html: document.contentType === "text/html", links: Array.from(document.querySelectorAll('a[href]')).map(a => a.getAttribute('href'))})`, &page)); err != nil {
			return nil, fmt.Errorf("inspect discovered page %s: %w", path, err)
		}
		if !page.HTML {
			continue
		}
		htmlPages[path] = true
		for _, link := range page.Links {
			candidate, err := url.Parse(strings.TrimSpace(link))
			if err != nil || candidate.IsAbs() || candidate.Host != "" || candidate.Path == "" {
				continue
			}
			if strings.HasPrefix(candidate.Path, "/") {
				queue = append(queue, candidate.Path)
			}
		}
	}
	if len(queue) > 0 {
		return nil, fmt.Errorf("authenticated page discovery exceeded its %d-page bound", limit)
	}
	routes := make([]string, 0, len(htmlPages))
	for path := range htmlPages {
		routes = append(routes, path)
	}
	return routes, nil
}

func TestTier2NoJavaScriptPublicGroupAndAdminLogin(t *testing.T) {
	ctx := browserContext(t, true)
	var body, location string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(suite.browserBaseURL+"/groups"),
		chromedp.Text("main", &body, chromedp.ByQuery),
	); err != nil {
		captureFailure(t, ctx, "nojs-groups")
		t.Fatal(err)
	}
	if !strings.Contains(body, fixtureGroup) {
		t.Fatalf("no-JS group listing omitted seeded group %q", fixtureGroup)
	}
	if err := chromedp.Run(ctx,
		chromedp.Navigate(suite.browserBaseURL+"/groups/"+fixtureGroup),
		chromedp.Text("main", &body, chromedp.ByQuery),
	); err != nil {
		captureFailure(t, ctx, "nojs-group")
		t.Fatal(err)
	}
	if !strings.Contains(body, "E2E fixture group") || !strings.Contains(body, "Browse archive") {
		t.Fatalf("no-JS group page did not render its details: %q", body)
	}
	if err := chromedp.Run(ctx,
		chromedp.Navigate(suite.browserBaseURL+"/server/auth/login?admin=1"),
		chromedp.SendKeys(`input[name="username"]`, adminUsername, chromedp.ByQuery),
		chromedp.SendKeys(`input[name="password"]`, suite.adminPassword, chromedp.ByQuery),
		chromedp.Click(`main form button[type="submit"]`, chromedp.ByQuery),
		chromedp.WaitVisible("//h1[normalize-space()='Server administration']", chromedp.BySearch),
		chromedp.Location(&location),
	); err != nil {
		captureFailure(t, ctx, "nojs-admin-login")
		t.Fatal(err)
	}
	if !strings.Contains(location, "/server/administration") {
		t.Fatalf("no-JS admin login ended at %q", location)
	}
	if err := chromedp.Run(ctx, chromedp.Text("main", &body, chromedp.ByQuery)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "Server administration") {
		t.Fatalf("no-JS administrator dashboard did not render: %q", body)
	}
	for _, path := range []string{"/server/administration/settings", "/server/administration/security/auth", "/server/administration/notifications"} {
		if err := chromedp.Run(ctx, chromedp.Navigate(suite.browserBaseURL+path), chromedp.Text("main", &body, chromedp.ByQuery)); err != nil {
			captureFailure(t, ctx, "nojs-admin-page")
			t.Fatalf("administrator page %s failed without JavaScript: %v", path, err)
		}
		if strings.TrimSpace(body) == "" {
			t.Fatalf("administrator page %s rendered no content without JavaScript", path)
		}
	}
	if err := chromedp.Run(ctx, chromedp.Navigate(suite.browserBaseURL+"/missing-nojs-page"), chromedp.OuterHTML("html", &body, chromedp.ByQuery)); err != nil || !strings.Contains(strings.ToLower(body), "not found") {
		captureFailure(t, ctx, "nojs-404-page")
		t.Fatal("404 page did not render without JavaScript")
	}
	if err := chromedp.Run(ctx, chromedp.Navigate(suite.browserBaseURL+"/server/administration")); err != nil {
		t.Fatal(err)
	}
	if err := chromedp.Run(ctx,
		chromedp.Click(`form[action="/server/auth/logout"] button`, chromedp.ByQuery),
		chromedp.WaitVisible(`input[name="username"]`, chromedp.ByQuery),
		chromedp.Location(&location),
	); err != nil {
		captureFailure(t, ctx, "nojs-admin-logout")
		t.Fatal(err)
	}
	if strings.Contains(location, "/server/administration") {
		t.Fatalf("administrator session remained active after logout at %q", location)
	}
}

func TestTier2NoJavaScriptFlashFeedback(t *testing.T) {
	ctx := browserContext(t, true)
	var message string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(suite.browserBaseURL+"/?status=Settings+saved"),
		chromedp.Text(`.alert-success[role="status"]`, &message, chromedp.ByQuery),
	); err != nil {
		captureFailure(t, ctx, "nojs-flash-feedback")
		t.Fatal(err)
	}
	if strings.TrimSpace(message) != "Settings saved" {
		t.Fatalf("no-JS flash message = %q, want Settings saved", message)
	}
}

func TestTier2NoJavaScriptRejectsInvalidAdminCredentials(t *testing.T) {
	ctx := browserContext(t, true)
	var body string
	err := chromedp.Run(ctx,
		chromedp.Navigate(suite.browserBaseURL+"/server/auth/login?admin=1"),
		chromedp.SendKeys(`input[name="username"]`, "unknown-account", chromedp.ByQuery),
		chromedp.SendKeys(`input[name="password"]`, "incorrect-password", chromedp.ByQuery),
		chromedp.Click(`main form button[type="submit"]`, chromedp.ByQuery),
		chromedp.WaitVisible(`main .alert-danger`, chromedp.ByQuery),
		chromedp.Text("main", &body, chromedp.ByQuery),
	)
	if err != nil {
		captureFailure(t, ctx, "nojs-invalid-login")
		t.Fatal(err)
	}
	if !strings.Contains(body, "Invalid credentials") || strings.Contains(body, "unknown-account") {
		t.Fatalf("invalid login did not return a generic server-rendered error: %q", body)
	}
}

func TestTier2NoJavaScriptAccountVerificationSubscriptionAndPreferences(t *testing.T) {
	ctx := browserContextWithTimeout(t, true, 3*time.Minute)
	username := "e2e-reader"
	email := "e2e-reader@usenexus.test"
	var body, location string
	runStage := func(stage string, actions ...chromedp.Action) error {
		stageContext, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		if err := chromedp.Run(stageContext, actions...); err != nil {
			return fmt.Errorf("%s: %w", stage, err)
		}
		return nil
	}
	err := runStage("load registration form",
		chromedp.Navigate(suite.browserBaseURL+"/server/auth/register"),
		chromedp.WaitVisible(`input[name="username"]`, chromedp.ByQuery),
	)
	if err == nil {
		err = runStage("decline the cookie consent prompt", chromedp.WaitVisible(`#cookie-consent form button.btn-decline`, chromedp.ByQuery), chromedp.Click(`#cookie-consent form button.btn-decline`, chromedp.ByQuery), chromedp.WaitNotPresent(`#cookie-consent`, chromedp.ByQuery))
	}
	if err == nil {
		err = runStage("fill registration form",
			chromedp.SendKeys(`input[name="username"]`, username, chromedp.ByQuery),
			chromedp.SendKeys(`input[name="email"]`, email, chromedp.ByQuery),
			chromedp.SendKeys(`input[name="password"]`, suite.userPassword, chromedp.ByQuery),
			chromedp.SendKeys(`input[name="password_confirm"]`, suite.userPassword, chromedp.ByQuery),
		)
	}
	if err == nil {
		err = runStage("submit registration form", chromedp.Click(`main form button[type="submit"]`, chromedp.ByQuery))
	}
	if err == nil {
		err = runStage("wait for registration confirmation", chromedp.WaitVisible("main .alert-info", chromedp.ByQuery), chromedp.Text("main", &body, chromedp.ByQuery))
	}
	if err != nil {
		captureFailure(t, ctx, "nojs-account-registration")
		t.Fatalf("server-rendered account registration failed: %v", err)
	}
	if !strings.Contains(body, "Check your email") {
		t.Fatalf("registration did not request email verification: %q", body)
	}
	message, ok := suite.smtp.waitForMessage(email, 10*time.Second)
	if !ok {
		t.Fatal("registration verification email was not delivered to the local SMTP sink")
	}
	verificationURL, ok := emailLink(message, `/server/auth/verify/[A-Za-z0-9_-]{43}`)
	if !ok {
		redacted := regexp.MustCompile(`/server/auth/verify/[A-Za-z0-9_-]{43}`).ReplaceAll(message, []byte("/server/auth/verify/[REDACTED]"))
		_ = os.WriteFile(filepath.Join(os.Getenv("E2E_ARTIFACT_DIR"), "registration-email.txt"), redacted, 0o600)
		t.Fatal("registration email did not contain the expected absolute verification URL; a redacted message was saved")
	}
	verificationLink, err := url.Parse(verificationURL)
	if err != nil {
		t.Fatal("registration email contained an invalid verification URL")
	}
	suiteURL, err := url.Parse(suite.browserBaseURL)
	if err != nil {
		t.Fatal("E2E server URL was invalid")
	}
	if verificationLink.Hostname() != "usenexus.test" || verificationLink.Port() != suiteURL.Port() {
		t.Fatalf("verification email origin %s:%s did not match the isolated E2E origin usenexus.test:%s", verificationLink.Hostname(), verificationLink.Port(), suiteURL.Port())
	}
	if err := chromedp.Run(ctx,
		chromedp.Navigate(suite.browserBaseURL+verificationLink.RequestURI()),
		chromedp.Text("main", &body, chromedp.ByQuery),
	); err != nil {
		captureFailure(t, ctx, "nojs-account-verification")
		var location string
		if locationErr := chromedp.Run(ctx, chromedp.Location(&location)); locationErr != nil {
			t.Fatalf("account verification navigation failed: %s", redactE2EURLToken(err.Error()))
		}
		if textErr := chromedp.Run(ctx, chromedp.Text("main", &body, chromedp.ByQuery)); textErr != nil {
			t.Fatalf("account verification page at %s was unavailable: %s", redactE2EURLToken(location), redactE2EURLToken(err.Error()))
		}
	}
	if !strings.Contains(body, "Confirm email") {
		t.Fatalf("account verification did not show its confirmation form: %q", body)
	}
	if err := chromedp.Run(ctx,
		chromedp.Click(`main form button[type="submit"]`, chromedp.ByQuery),
		chromedp.WaitVisible("main h1", chromedp.ByQuery),
	); err != nil {
		captureFailure(t, ctx, "nojs-account-verification-confirm")
		t.Fatalf("account verification confirmation failed: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Text("main", &body, chromedp.ByQuery)); err != nil {
		captureFailure(t, ctx, "nojs-account-verification-result")
		t.Fatalf("read completed account verification page: %v", err)
	}
	if !strings.Contains(body, "verified") && !strings.Contains(body, "sign in") {
		t.Fatalf("account verification did not show a success page: %q", body)
	}
	var formCSRF string
	if err := chromedp.Run(ctx,
		network.Enable(),
		chromedp.Navigate(suite.browserBaseURL+"/server/auth/login"),
		chromedp.Evaluate(`document.querySelector('main form input[name="csrf_token"]').value`, &formCSRF),
	); err != nil {
		t.Fatal("verified user sign-in form could not be loaded")
	}
	var cookies []*network.Cookie
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		var err error
		cookies, err = network.GetCookies().Do(ctx)
		return err
	})); err != nil {
		t.Fatalf("verified user sign-in cookies could not be read: %v", err)
	}
	csrfCookieMatches := false
	csrfCookieFound := false
	csrfCookieLength := 0
	for _, cookie := range cookies {
		if cookie.Name == "usenexus_user_csrf" {
			csrfCookieFound = true
			csrfCookieLength = len(cookie.Value)
			csrfCookieMatches = cookie.Value == formCSRF
		}
	}
	if !csrfCookieMatches {
		t.Fatalf("verified user sign-in form CSRF token did not match its browser cookie (form length %d, cookie found %t, cookie length %d)", len(formCSRF), csrfCookieFound, csrfCookieLength)
	}
	if err := chromedp.Run(ctx,
		chromedp.SendKeys(`input[name="username"]`, username, chromedp.ByQuery),
		chromedp.SendKeys(`input[name="password"]`, suite.userPassword, chromedp.ByQuery),
		chromedp.Click(`main form button[type="submit"]`, chromedp.ByQuery),
		chromedp.WaitVisible("//h1[normalize-space()='Your account']", chromedp.BySearch),
		chromedp.Location(&location),
		chromedp.Text("main", &body, chromedp.ByQuery),
	); err != nil {
		captureFailure(t, ctx, "nojs-account-login")
		t.Fatal("verified user could not sign in without JavaScript")
	}
	if !strings.Contains(location, "/users") {
		t.Fatalf("verified user login ended at %q with page content %q", location, body)
	}
	for _, path := range []string{"/users", "/users/profile", "/users/settings", "/users/settings/privacy", "/users/settings/notifications", "/users/settings/appearance", "/users/security/password", "/users/settings/email", "/users/sessions", "/users/tokens", "/users/subscriptions"} {
		if err := chromedp.Run(ctx,
			chromedp.Navigate(suite.browserBaseURL+path),
			chromedp.Text("main", &body, chromedp.ByQuery),
		); err != nil {
			captureFailure(t, ctx, "nojs-user-page")
			t.Fatalf("user page %s failed without JavaScript", path)
		}
		if strings.TrimSpace(body) == "" {
			t.Fatalf("user page %s rendered no content", path)
		}
	}
	var subscriptionFormPresent bool
	if err := chromedp.Run(ctx,
		chromedp.Navigate(suite.browserBaseURL+"/groups/"+fixtureGroup),
		chromedp.Evaluate(`document.querySelector('form[action="/groups/`+fixtureGroup+`/subscribe"] button') !== null`, &subscriptionFormPresent),
	); err != nil {
		t.Fatal("could not open the group subscription page without JavaScript")
	}
	if !subscriptionFormPresent {
		t.Fatal("signed-in group page omitted its subscription form")
	}
	subscriptionCtx, cancelSubscription := context.WithTimeout(ctx, 20*time.Second)
	err = chromedp.Run(subscriptionCtx,
		chromedp.Click(`form[action="/groups/`+fixtureGroup+`/subscribe"] button`, chromedp.ByQuery),
		chromedp.WaitVisible("main .alert-info", chromedp.ByQuery),
		chromedp.Text("main", &body, chromedp.ByQuery),
	)
	cancelSubscription()
	if err != nil {
		captureFailure(t, ctx, "nojs-subscription-request")
		t.Fatalf("mailing-list subscription request failed without JavaScript: %v", err)
	}
	if !strings.Contains(body, "Check your email") {
		t.Fatalf("subscription request did not render email confirmation state: %q", body)
	}
	message, ok = suite.smtp.waitForMessageContaining(email, "Confirm your subscription to", 10*time.Second)
	if !ok {
		t.Fatal("subscription confirmation email was not delivered to the local SMTP sink")
	}
	confirmationURL, ok := emailLink(message, `/server/auth/subscriptions/confirm/[A-Za-z0-9_-]{43}`)
	if !ok {
		redacted := regexp.MustCompile(`/server/auth/subscriptions/confirm/[A-Za-z0-9_-]+`).ReplaceAll(message, []byte("/server/auth/subscriptions/confirm/[REDACTED]"))
		_ = os.WriteFile(filepath.Join(os.Getenv("E2E_ARTIFACT_DIR"), "subscription-email.txt"), redacted, 0o600)
		t.Fatal("subscription email did not contain the expected confirmation link; a redacted message was saved")
	}
	confirmationLink, err := url.Parse(confirmationURL)
	if err != nil || confirmationLink.Hostname() != "usenexus.test" || confirmationLink.Port() != suiteURL.Port() {
		t.Fatal("subscription email origin did not match the isolated E2E origin")
	}
	if err := chromedp.Run(ctx,
		chromedp.Navigate(suite.browserBaseURL+confirmationLink.RequestURI()),
		chromedp.Click(`main form button[type="submit"]`, chromedp.ByQuery),
		chromedp.WaitVisible("//h1[normalize-space()='comp.e2e-test']", chromedp.BySearch),
		chromedp.Location(&location),
	); err != nil {
		captureFailure(t, ctx, "nojs-subscription-confirmation")
		t.Fatal("subscription confirmation form failed without JavaScript")
	}
	if !strings.Contains(location, "/groups/"+fixtureGroup) {
		t.Fatal("subscription confirmation did not return to the group")
	}
	if err := chromedp.Run(ctx,
		chromedp.Navigate(suite.browserBaseURL+"/users/subscriptions"),
		chromedp.Text("main", &body, chromedp.ByQuery),
	); err != nil {
		t.Fatal("could not open user subscription preferences")
	}
	if !strings.Contains(body, fixtureGroup) || !strings.Contains(body, "Email delivery") {
		t.Fatalf("confirmed subscription preferences were not rendered: %q", body)
	}
	if err := chromedp.Run(ctx,
		chromedp.SetValue(`select[name="delivery_mode"]`, "digest", chromedp.ByQuery),
		chromedp.SendKeys(`input[name="tag_preferences"]`, " e2e", chromedp.ByQuery),
		chromedp.Click(`form[action="/users/subscriptions"] button[type="submit"]`, chromedp.ByQuery),
		chromedp.Location(&location),
	); err != nil {
		captureFailure(t, ctx, "nojs-subscription-preferences")
		t.Fatal("subscription preferences could not be updated without JavaScript")
	}
	if !strings.Contains(location, "/users/subscriptions") {
		t.Fatal("subscription preference update did not return to subscriptions")
	}
}

func emailLink(message []byte, pathPattern string) (string, bool) {
	message = []byte(strings.ReplaceAll(string(message), "=\r\n", ""))
	pattern := regexp.MustCompile(`https?://[^\s<>"']+` + pathPattern)
	match := pattern.Find(message)
	if len(match) == 0 {
		return "", false
	}
	return strings.TrimRight(string(match), ".,)"), true
}

func redactE2EURLToken(value string) string {
	return regexp.MustCompile(`(/server/auth/(?:verify|subscriptions/confirm)/)[A-Za-z0-9_-]{30,}`).ReplaceAllString(value, `${1}[REDACTED]`)
}

func TestTier3EmailTemplateEditorProgressiveEnhancement(t *testing.T) {
	noJS := browserContext(t, true)
	if err := browserLogin(noJS, suite.browserBaseURL+"/server/auth/login?admin=1", adminUsername, suite.adminPassword); err != nil {
		t.Fatalf("no-JS administrator login failed: %v", err)
	}
	pageURL := suite.browserBaseURL + "/server/administration/email/templates/password_reset"
	var body string
	if err := chromedp.Run(noJS,
		chromedp.Navigate(pageURL),
		chromedp.WaitVisible(`#template-body`, chromedp.ByQuery),
		chromedp.Text("main", &body, chromedp.ByQuery),
	); err != nil {
		captureFailure(t, noJS, "nojs-email-template-editor")
		t.Fatal(err)
	}
	if !strings.Contains(body, "Available variables") || !strings.Contains(body, "Preview template") || !strings.Contains(body, "Reset to default") {
		t.Fatalf("no-JS email template editor omitted its controls: %q", body)
	}
	if err := chromedp.Run(noJS,
		chromedp.Click(`#template-subject`, chromedp.ByQuery),
		chromedp.KeyEvent("a", chromedp.KeyModifiers(input.ModifierCtrl)),
		chromedp.SendKeys(`#template-subject`, "{app_name} No-JS preview", chromedp.ByQuery),
		chromedp.Click(`#template-body`, chromedp.ByQuery),
		chromedp.KeyEvent("a", chromedp.KeyModifiers(input.ModifierCtrl)),
		chromedp.SendKeys(`#template-body`, "{app_name} {recipient_email} {fqdn} {reset_link}", chromedp.ByQuery),
		chromedp.Click(`button[formaction$="/preview"]`, chromedp.ByQuery),
		chromedp.WaitVisible(`.preview[aria-label="Email preview"]`, chromedp.ByQuery),
		chromedp.Text(`.preview[aria-label="Email preview"]`, &body, chromedp.ByQuery),
	); err != nil {
		captureFailure(t, noJS, "nojs-email-template-preview")
		t.Fatalf("no-JS email template preview failed: %v", err)
	}
	if !strings.Contains(body, "No-JS preview") || !strings.Contains(body, "preview@example.test") {
		t.Fatalf("no-JS preview did not render the submitted unsaved template: %q", body)
	}
	if err := chromedp.Run(noJS,
		chromedp.Navigate(pageURL),
		chromedp.Value(`#template-subject`, &body, chromedp.ByQuery),
	); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body, "No-JS preview") {
		t.Fatal("preview saved changes without an explicit save action")
	}

	js := noJS
	if err := chromedp.Run(js, emulation.SetScriptExecutionDisabled(false)); err != nil {
		t.Fatalf("enable JavaScript for progressive enhancement phase: %v", err)
	}
	if err := browserLogin(js, suite.browserBaseURL+"/server/auth/login?admin=1", adminUsername, suite.adminPassword); err != nil {
		t.Fatalf("browser administrator login failed: %v", err)
	}
	for _, action := range []struct {
		name string
		task chromedp.Action
	}{
		{"load editor", chromedp.Navigate(pageURL)},
		{"wait for editor", chromedp.WaitVisible(`#template-body`, chromedp.ByQuery)},
		{"insert app name variable", chromedp.Click(`.email-template-variable[data-variable="app_name"]`, chromedp.ByQuery)},
		{"type variable prefix", chromedp.Evaluate(`(() => { const field = document.querySelector('#template-body'); field.value += ' {fq'; field.dispatchEvent(new Event('input', {bubbles: true})); })()`, nil)},
		{"wait for variable suggestions", chromedp.WaitVisible(`#variable-suggestions button`, chromedp.ByQuery)},
		{"select variable suggestion", chromedp.Click(`#variable-suggestions button`, chromedp.ByQuery)},
	} {
		if err := chromedp.Run(js, action.task); err != nil {
			captureFailure(t, js, "browser-email-template-autocomplete")
			t.Fatalf("email template autocomplete could not %s: %v", action.name, err)
		}
	}
	var value, warning string
	if err := chromedp.Run(js,
		chromedp.Value(`#template-body`, &value, chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('#template-validation').textContent`, &warning),
		chromedp.Poll(`document.querySelector('#live-email-preview').innerText.includes('preview@example.test')`, nil),
	); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(value, "{app_name}") || !strings.Contains(value, "{fqdn}") {
		t.Fatalf("variable reference/autocomplete left unexpected template content: %q", value)
	}
	if err := chromedp.Run(js,
		chromedp.SendKeys(`#template-body`, " {unknown_variable}", chromedp.ByQuery),
		chromedp.WaitVisible(`#template-validation[aria-invalid="true"]`, chromedp.ByQuery),
		chromedp.Evaluate(`document.querySelector('#template-validation').textContent`, &warning),
	); err != nil {
		t.Fatalf("wait for unknown-variable validation: %v", err)
	}
	if !strings.Contains(warning, "Unknown variable: {unknown_variable}") {
		t.Fatalf("unknown variable warning = %q", warning)
	}
}

func TestTier3FullBrowserResponsiveLayoutAndAssets(t *testing.T) {
	adminContext := browserContextWithTimeout(t, false, 20*time.Minute)
	if err := chromedp.Run(adminContext, network.Enable(), runtime.Enable()); err != nil {
		t.Fatal(err)
	}
	if err := chromedp.Run(adminContext, network.SetExtraHTTPHeaders(network.Headers{"Accept": "text/html"})); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var failures []string
	requests := make(map[network.RequestID]string)
	chromedp.ListenTarget(adminContext, func(event any) {
		mu.Lock()
		defer mu.Unlock()
		switch typed := event.(type) {
		case *runtime.EventExceptionThrown:
			failures = append(failures, "console exception: "+typed.ExceptionDetails.Text)
		case *runtime.EventConsoleAPICalled:
			if typed.Type == runtime.APITypeError || typed.Type == runtime.APITypeWarning {
				failures = append(failures, "console "+string(typed.Type))
			}
		case *network.EventRequestWillBeSent:
			requests[typed.RequestID] = typed.Request.URL
		case *network.EventResponseReceived:
			if typed.Response.Status >= 400 && (typed.Type == network.ResourceTypeStylesheet || typed.Type == network.ResourceTypeScript || typed.Type == network.ResourceTypeImage || typed.Type == network.ResourceTypeFont || typed.Type == network.ResourceTypeXHR || typed.Type == network.ResourceTypeFetch) {
				failures = append(failures, fmt.Sprintf("asset/API request %s returned HTTP %d", typed.Response.URL, typed.Response.Status))
			}
		case *network.EventLoadingFailed:
			requestURL := requests[typed.RequestID]
			if !typed.Canceled && !strings.HasPrefix(requestURL, "https://www.gravatar.com/avatar/") {
				failures = append(failures, fmt.Sprintf("failed request %s: %s", requestURL, typed.ErrorText))
			}
		}
	})
	if err := browserLogin(adminContext, suite.browserBaseURL+"/server/auth/login?admin=1", adminUsername, suite.adminPassword); err != nil {
		captureFailure(t, adminContext, "browser-admin-login")
		t.Fatalf("browser administrator login failed: %v", err)
	}
	adminRoutes, err := requiredAdminPageRoutes()
	if err != nil {
		t.Fatal(err)
	}
	adminSeeds := append(adminRoutes, "/", "/groups", "/groups/"+fixtureGroup, "/groups/"+fixtureGroup+"/articles", "/server/auth/login", "/server/auth/register", "/server/preferences", "/server/about", "/server/help", "/server/contact", "/server/privacy", "/server/terms", "/missing-e2e-page")
	adminPages, err := discoverBrowserPages(adminContext, adminSeeds, 180)
	if err != nil {
		captureFailure(t, adminContext, "browser-admin-discovery")
		t.Fatal(err)
	}
	sort.Strings(adminPages)
	if err := auditResponsivePages(t, adminContext, "admin/public", adminPages); err != nil {
		captureFailure(t, adminContext, "browser-admin-layout")
		t.Fatal(err)
	}
	if err := chromedp.Run(adminContext, network.SetExtraHTTPHeaders(network.Headers{"Authorization": "Bearer " + suite.operatorToken})); err != nil {
		t.Fatal(err)
	}
	if err := auditResponsivePage(t, adminContext, "500 error", "/debug/error500"); err != nil {
		captureFailure(t, adminContext, "browser-500-layout")
		t.Fatal(err)
	}
	if err := auditResponsivePage(t, adminContext, "component gallery", "/debug/components"); err != nil {
		captureFailure(t, adminContext, "browser-component-gallery-layout")
		t.Fatal(err)
	}
	if err := chromedp.Run(adminContext, network.SetExtraHTTPHeaders(network.Headers{})); err != nil {
		t.Fatal(err)
	}
	userContext := browserContextWithTimeout(t, false, 10*time.Minute)
	if err := chromedp.Run(userContext, network.Enable(), runtime.Enable()); err != nil {
		t.Fatal(err)
	}
	if err := browserLogin(userContext, suite.browserBaseURL+"/server/auth/login", userUsername, suite.userPassword); err != nil {
		captureFailure(t, userContext, "browser-user-login")
		t.Fatalf("browser regular-user login failed: %v", err)
	}
	userSeeds := []string{"/users", "/users/profile", "/users/settings", "/users/settings/privacy", "/users/settings/notifications", "/users/settings/appearance", "/users/security/password", "/users/settings/email", "/users/sessions", "/users/tokens", "/users/subscriptions", "/users/security/2fa", "/users/security/passkeys"}
	userPages, err := discoverBrowserPages(userContext, userSeeds, 120)
	if err != nil {
		captureFailure(t, userContext, "browser-user-discovery")
		t.Fatal(err)
	}
	sort.Strings(userPages)
	if err := auditResponsivePages(t, userContext, "regular-user", userPages); err != nil {
		captureFailure(t, userContext, "browser-user-layout")
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	mu.Lock()
	collected := append([]string(nil), failures...)
	mu.Unlock()
	if len(collected) != 0 {
		captureFailure(t, adminContext, "browser-resource-errors")
		t.Fatalf("browser reported JavaScript, console, or resource failures: %s", strings.Join(collected, "; "))
	}
}

type browserLayoutReport struct {
	Issues     []string `json:"issues"`
	Width      int      `json:"width"`
	Viewport   int      `json:"viewport"`
	Path       string   `json:"path"`
	Status     int      `json:"status"`
	Background string   `json:"background"`
}

const browserLayoutAuditJS = `(theme => {
  const root = document.documentElement;
  root.classList.remove('theme-dark', 'theme-light', 'theme-auto');
  root.classList.add(theme);
  root.style.setProperty('overflow-x', 'visible', 'important');
  document.body.style.setProperty('overflow-x', 'visible', 'important');
  const issues = [];
  const width = root.scrollWidth;
  const viewport = window.innerWidth;
  if (width > viewport) {
    const offender = Array.from(document.querySelectorAll('body *')).map(element => ({
      element,
      rect: element.getBoundingClientRect()
    })).filter(item => item.rect.left < -1 || item.rect.right > viewport + 1)
      .sort((left, right) => Math.max(right.rect.right - viewport, -right.rect.left) - Math.max(left.rect.right - viewport, -left.rect.left))[0];
    const description = offender ? offender.element.tagName.toLowerCase() + '.' + String(offender.element.className || '').slice(0, 80) + ' ' + offender.element.clientWidth + '/' + offender.element.scrollWidth + ' rect=' + Math.round(offender.rect.left) + ':' + Math.round(offender.rect.right) + ' parent=' + offender.element.parentElement.tagName.toLowerCase() + '.' + String(offender.element.parentElement.className || '').slice(0, 80) + ':' + Math.round(offender.element.parentElement.getBoundingClientRect().left) + ':' + offender.element.parentElement.textContent.trim().slice(0, 80) : 'body ' + document.body.clientWidth + '/' + document.body.scrollWidth;
    issues.push('horizontal overflow ' + width + ' > ' + viewport + ' at ' + description);
  }
  const h1 = document.querySelectorAll('h1');
  if (h1.length !== 1) issues.push('expected exactly one h1, found ' + h1.length);
  const main = document.querySelector('main');
  if (!main || main.getBoundingClientRect().top > window.innerHeight) issues.push('main content starts below the first viewport');
  const visible = element => {
    const style = getComputedStyle(element);
    const rect = element.getBoundingClientRect();
    const closedDisclosure = element.closest('details:not([open])');
    if (closedDisclosure && !element.matches('summary')) return false;
    return style.display !== 'none' && style.visibility !== 'hidden' && element.getClientRects().length > 0 && rect.bottom > 0 && rect.right > 0 && rect.top < window.innerHeight && rect.left < window.innerWidth;
  };
  const interactive = document.querySelectorAll('button, a[href], input:not([type="hidden"]):not(.nav-checkbox), select, textarea, [role="switch"], [role="radio"], [role="tab"]');
  for (const element of interactive) {
    if (!visible(element)) continue;
    const rect = element.getBoundingClientRect();
    const small = Array.from(element.classList).some(value => /-sm$/.test(value));
    const minimum = viewport >= 768 && small ? 24 : 44;
	    if (rect.width + 0.5 < minimum || rect.height + 0.5 < minimum) issues.push('small hit target ' + element.tagName.toLowerCase() + ' ' + Math.round(rect.width) + 'x' + Math.round(rect.height) + ' display=' + getComputedStyle(element).display + ' min-height=' + getComputedStyle(element).minHeight);
    if ((element.tagName === 'BUTTON' || element.tagName === 'A') && !(element.innerText || '').trim() && !element.getAttribute('aria-label')) issues.push('interactive element has no accessible name: ' + element.tagName.toLowerCase() + '.' + String(element.className || '').slice(0, 80) + '#' + element.id);
    if ((element.tagName === 'INPUT' || element.tagName === 'SELECT' || element.tagName === 'TEXTAREA') && !element.labels.length && !element.getAttribute('aria-label') && !element.getAttribute('aria-labelledby')) issues.push('form control has no label: ' + (element.id || element.name || element.tagName));
    if (element.tagName === 'SELECT' && element.options.length === 0) issues.push('select has no options');
    if (element.tagName === 'BUTTON' && !(element.innerText || '').trim() && element.getAttribute('aria-label') && !element.title) issues.push('icon button has no tooltip');
  }
  const scrollerContains = element => {
    let parent = element.parentElement;
    while (parent) {
      if (parent.matches('.table-wrapper, .code-block') && parent.scrollWidth > parent.clientWidth + 1) return true;
      parent = parent.parentElement;
    }
    return false;
  };
  for (const element of document.querySelectorAll('body *')) {
    if (!visible(element) || scrollerContains(element)) continue;
    const rect = element.getBoundingClientRect();
    if (rect.left < -1 || rect.right > viewport + 1) issues.push('element extends beyond viewport: ' + element.tagName.toLowerCase() + (element.className && typeof element.className === 'string' ? '.' + element.className.trim().replace(/\s+/g, '.') : ''));
  }
  const iconLimit = parseFloat(getComputedStyle(root).fontSize) * 4;
  for (const svg of document.querySelectorAll('svg')) {
    if (!visible(svg) || svg.classList.contains('illustration')) continue;
    const rect = svg.getBoundingClientRect();
    if (rect.width < 1 || rect.height < 1 || rect.width > iconLimit + 1 || rect.height > iconLimit + 1) issues.push('SVG is unsized or exceeds icon-hero: ' + Math.round(rect.width) + 'x' + Math.round(rect.height));
  }
  const rawKey = /^([a-z_][a-z0-9_]*\.)+[a-z_][a-z0-9_]*$/;
  const forbidden = /\b(?:undefined|null|NaN|TODO)\b|\[object Object\]|\{\{|\}\}/i;
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) {
    const node = walker.currentNode;
    const text = node.nodeValue.trim();
    if (!text || !visible(node.parentElement)) continue;
    const codeText = node.parentElement.closest('code, pre, samp, kbd');
    const formValue = node.parentElement.closest('input, textarea, select');
    if (!codeText && !formValue && ((!node.parentElement.closest('.group-list') && !node.parentElement.closest('[aria-label="Responsive layout stress content"]') && rawKey.test(text)) || forbidden.test(text))) issues.push('visible raw key or placeholder text: ' + text.slice(0, 80));
  }
  const background = getComputedStyle(document.body).backgroundColor;
  const navigation = performance.getEntriesByType('navigation')[0];
  return {issues, width, viewport, path: location.pathname, status: navigation && navigation.responseStatus || 0, background};
})`

var browserViewports = []struct{ width, height int }{
	{320, 640}, {375, 812}, {390, 844}, {639, 844}, {640, 844},
	{767, 1024}, {768, 1024}, {820, 1180}, {1023, 768}, {1024, 768},
	{1279, 800}, {1280, 800}, {1440, 900}, {1920, 1080},
}

func auditResponsivePages(t *testing.T, ctx context.Context, group string, paths []string) error {
	t.Helper()
	for _, path := range paths {
		if err := auditResponsivePage(t, ctx, group, path); err != nil {
			return err
		}
	}
	return nil
}

func auditResponsivePage(t *testing.T, ctx context.Context, group, path string) error {
	t.Helper()
	if err := chromedp.Run(ctx, chromedp.Navigate(suite.browserBaseURL+path)); err != nil {
		return fmt.Errorf("%s page %s navigation failed: %w", group, path, err)
	}
	var contentType string
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.contentType`, &contentType)); err != nil {
		return fmt.Errorf("%s page %s content type: %w", group, path, err)
	}
	if contentType != "text/html" {
		return fmt.Errorf("%s registered page %s returned %s", group, path, contentType)
	}
	var pageHTML string
	if err := chromedp.Run(ctx, chromedp.OuterHTML("html", &pageHTML, chromedp.ByQuery)); err != nil {
		return fmt.Errorf("%s page %s HTML: %w", group, path, err)
	}
	if strings.Contains(strings.ToLower(pageHTML), "goroutine ") {
		return fmt.Errorf("%s page %s leaked a stack trace", group, path)
	}
	var cls float64
	if err := chromedp.Run(ctx,
		chromedp.Sleep(250*time.Millisecond),
		chromedp.Evaluate(`performance.getEntriesByType('layout-shift').filter(entry => !entry.hadRecentInput).reduce((total, entry) => total + entry.value, 0)`, &cls),
	); err != nil {
		return fmt.Errorf("%s page %s layout stability measurement: %w", group, path, err)
	}
	if cls >= 0.1 {
		return fmt.Errorf("%s page %s layout shift score %.3f exceeds 0.1", group, path, cls)
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(browserStressFixtureJS, nil)); err != nil {
		return fmt.Errorf("%s page %s stress fixture setup: %w", group, path, err)
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(axeSource, nil)); err != nil {
		return fmt.Errorf("%s page %s axe injection failed: %w", group, path, err)
	}
	for _, viewport := range browserViewports {
		for _, theme := range []string{"dark", "light"} {
			var report browserLayoutReport
			action := fmt.Sprintf("%s(%q)", browserLayoutAuditJS, theme)
			if err := chromedp.Run(ctx,
				emulation.SetDeviceMetricsOverride(int64(viewport.width), int64(viewport.height), 1, false),
				chromedp.Evaluate(action, &report),
			); err != nil {
				return fmt.Errorf("%s page %s at %dx%d %s: %w", group, path, viewport.width, viewport.height, theme, err)
			}
			if len(report.Issues) > 0 {
				return fmt.Errorf("%s page %s at %dx%d %s: %s", group, path, viewport.width, viewport.height, theme, strings.Join(report.Issues, "; "))
			}
			if viewport.width == 375 {
				if err := checkAxeContrast(ctx, group, path, theme); err != nil {
					return err
				}
			}
		}
	}
	for _, count := range []int{0, 1, 25} {
		if err := chromedp.Run(ctx,
			emulation.SetDeviceMetricsOverride(320, 640, 1, false),
			chromedp.Evaluate(fmt.Sprintf(`(() => { const list = document.querySelector('[data-e2e-stress-list]'); list.replaceChildren(); for (let i = 0; i < %d; i++) { const item = document.createElement('li'); item.textContent = 'Long realistic group name ' + i + ' — comp.layout-stress'; list.appendChild(item); } return true; })()`, count), nil),
		); err != nil {
			return fmt.Errorf("%s page %s stress list %d: %w", group, path, count, err)
		}
		for _, theme := range []string{"dark", "light"} {
			var report browserLayoutReport
			if err := chromedp.Run(ctx, chromedp.Evaluate(fmt.Sprintf("%s(%q)", browserLayoutAuditJS, theme), &report)); err != nil {
				return fmt.Errorf("%s page %s stress list %d %s: %w", group, path, count, theme, err)
			}
			if len(report.Issues) > 0 {
				return fmt.Errorf("%s page %s stress list %d %s: %s", group, path, count, theme, strings.Join(report.Issues, "; "))
			}
		}
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.documentElement.style.setProperty('font-size', '200%', 'important')`, nil)); err != nil {
		return fmt.Errorf("%s page %s 200%% text zoom setup: %w", group, path, err)
	}
	for _, theme := range []string{"dark", "light"} {
		var report browserLayoutReport
		if err := chromedp.Run(ctx, chromedp.Evaluate(fmt.Sprintf("%s(%q)", browserLayoutAuditJS, theme), &report)); err != nil {
			return fmt.Errorf("%s page %s 200%% text zoom %s: %w", group, path, theme, err)
		}
		if len(report.Issues) > 0 {
			return fmt.Errorf("%s page %s 200%% text zoom %s: %s", group, path, theme, strings.Join(report.Issues, "; "))
		}
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.documentElement.style.removeProperty('font-size')`, nil)); err != nil {
		return fmt.Errorf("%s page %s 200%% text zoom cleanup: %w", group, path, err)
	}
	if err := auditAutoThemeAndDirections(ctx, group, path); err != nil {
		return err
	}
	return nil
}

const browserStressFixtureJS = `(() => {
  const main = document.querySelector('main') || document.body;
  const section = document.createElement('section');
  section.className = 'section-card';
  section.setAttribute('aria-label', 'Responsive layout stress content');
  const host = document.createElement('p');
  host.className = 'long-string';
  host.textContent = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion';
  const token = document.createElement('p');
  token.className = 'api-token';
  token.textContent = 'tok_' + 'a'.repeat(60);
  const name = document.createElement('p');
  name.className = 'long-string';
  name.textContent = 'n'.repeat(64);
  const heading = document.createElement('h2');
  heading.textContent = 'Layout list stress';
  const list = document.createElement('ul');
  list.setAttribute('data-e2e-stress-list', '');
  section.append(heading, host, token, name, list);
  main.appendChild(section);
  return true;
})()`

func checkAxeContrast(ctx context.Context, group, path, theme string) error {
	var result struct {
		Violations []struct {
			ID    string `json:"id"`
			Help  string `json:"help"`
			Nodes []struct {
				Target []string `json:"target"`
			} `json:"nodes"`
		} `json:"violations"`
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`axe.run(document, {runOnly: {type: "rule", values: ["color-contrast"]}})`, &result, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
		return params.WithAwaitPromise(true)
	})); err != nil {
		return fmt.Errorf("%s page %s axe contrast check failed: %w", group, path, err)
	}
	if len(result.Violations) == 0 {
		return nil
	}
	var details []string
	for _, violation := range result.Violations {
		for _, node := range violation.Nodes {
			details = append(details, violation.ID+" "+violation.Help+" at "+strings.Join(node.Target, ","))
		}
	}
	return fmt.Errorf("%s page %s %s contrast violations: %s", group, path, theme, strings.Join(details, "; "))
}

func auditAutoThemeAndDirections(ctx context.Context, group, path string) error {
	var autoBackgrounds []string
	for _, media := range []string{"light", "dark"} {
		var background string
		if err := chromedp.Run(ctx,
			emulation.SetDeviceMetricsOverride(375, 812, 1, false),
			emulation.SetEmulatedMedia().WithFeatures([]*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: media}}),
			chromedp.Evaluate(`(() => { const root = document.documentElement; root.classList.remove('theme-dark', 'theme-light'); root.classList.add('theme-auto'); root.style.setProperty('overflow-x', 'visible', 'important'); document.body.style.setProperty('overflow-x', 'visible', 'important'); return getComputedStyle(document.body).backgroundColor; })()`, &background),
		); err != nil {
			return fmt.Errorf("%s page %s auto theme %s: %w", group, path, media, err)
		}
		autoBackgrounds = append(autoBackgrounds, background)
	}
	if len(autoBackgrounds) != 2 || autoBackgrounds[0] == autoBackgrounds[1] {
		return fmt.Errorf("%s page %s auto theme did not react to live system color-scheme changes", group, path)
	}
	for _, direction := range []string{"ltr", "rtl"} {
		for _, theme := range []string{"dark", "light"} {
			var report browserLayoutReport
			if err := chromedp.Run(ctx,
				emulation.SetDeviceMetricsOverride(375, 812, 1, false),
				chromedp.Evaluate(fmt.Sprintf(`(() => { document.documentElement.dir = %q; return true; })()`, direction), nil),
				chromedp.Evaluate(fmt.Sprintf("%s(%q)", browserLayoutAuditJS, theme), &report),
			); err != nil {
				return fmt.Errorf("%s page %s %s %s direction: %w", group, path, theme, direction, err)
			}
			if len(report.Issues) > 0 {
				return fmt.Errorf("%s page %s %s %s direction: %s", group, path, theme, direction, strings.Join(report.Issues, "; "))
			}
		}
	}
	return nil
}
