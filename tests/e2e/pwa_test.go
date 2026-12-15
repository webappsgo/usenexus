//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
)

func TestTier3PWAOfflineCacheIsPublicOnlyAndRecovers(t *testing.T) {
	ctx := browserContextWithTimeout(t, false, 3*time.Minute)
	if err := chromedp.Run(ctx, chromedp.Navigate(suite.browserBaseURL+"/server/about")); err != nil {
		captureFailure(t, ctx, "pwa-public-online")
		t.Fatalf("navigate to cache-eligible public about page: %v", err)
	}
	if err := waitForPWAController(ctx); err != nil {
		captureFailure(t, ctx, "pwa-worker-controller")
		t.Fatal(err)
	}
	var variant string
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelector('meta[name="offline-variant"]')?.content || ""`, &variant)); err != nil {
		t.Fatal(err)
	}
	if variant == "" {
		captureFailure(t, ctx, "pwa-public-variant")
		t.Fatal("public page did not provide its offline variant")
	}
	var pageText string
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.body.innerText`, &pageText)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pageText, "About usenexus") {
		t.Fatalf("public about page omitted its title: %q", pageText)
	}
	if err := chromedp.Run(ctx, chromedp.Navigate(suite.browserBaseURL+"/server/about")); err != nil {
		t.Fatalf("reload public about page under service worker control: %v", err)
	}
	cachedPaths, err := pwaCachePaths(ctx)
	if err != nil {
		t.Fatalf("inspect service worker cache: %v", err)
	}
	joinedCachedPaths := strings.Join(cachedPaths, "\n")
	if !strings.Contains(joinedCachedPaths, "/static/js/app.js") || !strings.Contains(joinedCachedPaths, "/__offline/current-variant") {
		t.Fatalf("service worker did not cache its public app shell: %v", cachedPaths)
	}
	if !strings.Contains(joinedCachedPaths, "/__offline/"+variant+"/server/about") {
		t.Fatalf("service worker did not cache the eligible public page for variant %q: paths=%v", variant, cachedPaths)
	}
	workerContext, cancelWorker, err := serviceWorkerTargetContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer cancelWorker()
	setOffline := func(offline bool) error {
		for _, targetContext := range []context.Context{ctx, workerContext} {
			if err := chromedp.Run(targetContext, chromedp.ActionFunc(func(targetContext context.Context) error {
				return network.EmulateNetworkConditions(offline, 0, -1, -1).Do(targetContext)
			})); err != nil {
				return err
			}
		}
		return nil
	}
	if err := chromedp.Run(ctx, network.Enable()); err != nil {
		t.Fatalf("enable browser network controls: %v", err)
	}
	if err := setOffline(true); err != nil {
		t.Fatalf("emulate offline browser: %v", err)
	}
	var browserOnline bool
	if err := chromedp.Run(ctx, chromedp.Evaluate(`navigator.onLine`, &browserOnline)); err != nil {
		t.Fatalf("inspect offline browser state: %v", err)
	}
	if browserOnline {
		t.Fatal("browser remained online after network emulation")
	}
	if err := chromedp.Run(ctx, chromedp.Navigate(suite.browserBaseURL+"/server/about")); err != nil {
		captureFailure(t, ctx, "pwa-public-offline-navigation")
		t.Fatalf("load cached public about page while offline: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.body.innerText`, &pageText)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pageText, "About usenexus") {
		captureFailure(t, ctx, "pwa-public-offline-content")
		t.Fatalf("offline public navigation did not use its cached page: %q", pageText)
	}
	if err := chromedp.Run(ctx, chromedp.Navigate(suite.browserBaseURL+"/server/administration")); err != nil {
		captureFailure(t, ctx, "pwa-private-offline-navigation")
		t.Fatalf("load uncached administrator page while offline: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.body.innerText`, &pageText)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pageText, "You are offline") || strings.Contains(pageText, "Server administration") {
		captureFailure(t, ctx, "pwa-private-offline-content")
		t.Fatalf("offline administrator navigation was not denied to cache: %q", pageText)
	}
	if err := setOffline(false); err != nil {
		t.Fatalf("restore browser connectivity: %v", err)
	}
	if err := browserLogin(ctx, suite.browserBaseURL+"/server/auth/login?admin=1", adminUsername, suite.adminPassword); err != nil {
		t.Fatalf("administrator login for PWA cache boundary: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.WaitReady("body", chromedp.ByQuery)); err != nil {
		t.Fatalf("wait for authenticated administrator page: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.body.innerText`, &pageText)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pageText, "Server administration") {
		t.Fatalf("authenticated administrator page did not render: %q", pageText)
	}
	cachedPaths, err = pwaCachePaths(ctx)
	if err != nil {
		t.Fatalf("inspect cache after authenticated navigation: %v", err)
	}
	for _, path := range cachedPaths {
		if strings.Contains(path, "/__offline/"+variant+"/server/administration") || strings.Contains(path, "/__offline/"+variant+"/server/auth/") {
			t.Fatalf("private server page was stored in the offline cache: %q", path)
		}
	}
	if err := chromedp.Run(ctx, chromedp.Navigate(suite.browserBaseURL+"/server/about")); err != nil {
		captureFailure(t, ctx, "pwa-recovery-online")
		t.Fatalf("navigate to public page after connectivity returns: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.body.innerText`, &pageText)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(pageText, "You are offline") || !strings.Contains(pageText, "About usenexus") {
		captureFailure(t, ctx, "pwa-recovery-content")
		t.Fatalf("online recovery did not render the live public page: %q", pageText)
	}
}

func serviceWorkerTargetContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	browser := chromedp.FromContext(ctx).Browser
	if browser == nil {
		return nil, nil, fmt.Errorf("browser target is unavailable")
	}
	infos, err := target.GetTargets().Do(cdp.WithExecutor(ctx, browser))
	if err != nil {
		return nil, nil, fmt.Errorf("find service-worker target: %w", err)
	}
	for _, info := range infos {
		if info.Type != "service_worker" || !strings.HasSuffix(info.URL, "/sw.js") {
			continue
		}
		workerContext, cancelWorker := chromedp.NewContext(ctx, chromedp.WithTargetID(info.TargetID))
		if err := chromedp.Run(workerContext, network.Enable()); err != nil {
			cancelWorker()
			return nil, nil, fmt.Errorf("enable service-worker network controls: %w", err)
		}
		return workerContext, cancelWorker, nil
	}
	return nil, nil, fmt.Errorf("active service-worker target was not found")
}

func waitForPWAController(ctx context.Context) error {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		var controlled bool
		if err := chromedp.Run(ctx, chromedp.Evaluate(`Boolean(navigator.serviceWorker && navigator.serviceWorker.controller)`, &controlled)); err != nil {
			return err
		}
		if controlled {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	var state string
	if err := chromedp.Run(ctx, chromedp.Evaluate(`JSON.stringify({origin: location.origin, secure: isSecureContext, available: 'serviceWorker' in navigator, controller: Boolean(navigator.serviceWorker?.controller)})`, &state)); err != nil {
		return fmt.Errorf("service worker did not control the page after registration; inspect state failed: %w", err)
	}
	return fmt.Errorf("service worker did not control the page after registration: %s", state)
}

func pwaCachePaths(ctx context.Context) ([]string, error) {
	var paths []string
	query := `(async () => { const names = (await caches.keys()).filter((name) => name.startsWith('usenexus-cache-')); const paths = []; for (const name of names) { const cache = await caches.open(name); for (const request of await cache.keys()) paths.push(new URL(request.url).pathname); } return paths; })()`
	err := chromedp.Run(ctx, chromedp.Evaluate(query, &paths, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
		return params.WithAwaitPromise(true)
	}))
	return paths, err
}
