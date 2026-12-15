//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

func TestTier3PWAInstalledUpdateWaitsForApprovalAndReloadsOnce(t *testing.T) {
	ctx := browserContextWithTimeout(t, false, 30*time.Second)
	script := `(() => {
  const loadKey = 'usenexus_pwa_update_loads';
  sessionStorage.setItem(loadKey, String(Number(sessionStorage.getItem(loadKey) || '0') + 1));
  const listeners = new Map();
  const serviceWorker = {
    controller: { postMessage() {} },
    addEventListener(type, listener) {
      const handlers = listeners.get(type) || [];
      handlers.push(listener);
      listeners.set(type, handlers);
    },
    dispatchEvent(event) {
      for (const listener of listeners.get(event.type) || []) listener(event);
    },
  };
  const registration = {
    active: serviceWorker.controller,
    waiting: null,
    addEventListener() {},
    update: async () => {},
  };
  registration.waiting = sessionStorage.getItem('usenexus_pwa_update_approved') === 'yes' ? null : {
    state: 'installed',
    postMessage(message) {
      if (message.type !== 'SKIP_WAITING') return;
      sessionStorage.setItem('usenexus_pwa_update_message', message.type);
      sessionStorage.setItem('usenexus_pwa_update_approved', 'yes');
      registration.waiting = null;
      serviceWorker.controller = { postMessage() {} };
      registration.active = serviceWorker.controller;
      setTimeout(() => serviceWorker.dispatchEvent(new Event('controllerchange')), 0);
    },
  };
  serviceWorker.register = async () => {
    sessionStorage.setItem('usenexus_pwa_update_registered', 'yes');
    return registration;
  };
  Object.defineProperty(navigator, 'serviceWorker', { configurable: true, value: serviceWorker });
  const nativeMatchMedia = window.matchMedia.bind(window);
  window.matchMedia = (query) => query === '(display-mode: standalone)'
    ? { matches: true, media: query, addListener() {}, removeListener() {}, addEventListener() {}, removeEventListener() {}, dispatchEvent() { return false; } }
    : nativeMatchMedia(query);
})();`
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		_, err := page.AddScriptToEvaluateOnNewDocument(script).Do(ctx)
		return err
	})); err != nil {
		t.Fatalf("install isolated service-worker update fixture: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Navigate(suite.browserBaseURL+"/server/about"), chromedp.WaitVisible("#banner-dock", chromedp.ByQuery), chromedp.WaitVisible("[data-pwa-update]", chromedp.ByQuery)); err != nil {
		captureFailure(t, ctx, "pwa-installed-update-prompt")
		t.Fatalf("wait for installed-app update prompt: %v", err)
	}
	var promptState string
	if err := chromedp.Run(ctx, chromedp.Evaluate(`JSON.stringify({text: document.querySelector('[data-pwa-update]').innerText, buttons: Array.from(document.querySelectorAll('[data-pwa-update] button'), button => button.textContent), message: sessionStorage.getItem('usenexus_pwa_update_message')})`, &promptState)); err != nil {
		t.Fatal(err)
	}
	if promptState == "" || !containsAll(promptState, "available", "Update now", "Later") || containsAll(promptState, "SKIP_WAITING") {
		t.Fatalf("installed app did not wait for explicit update approval: %s", promptState)
	}
	if err := chromedp.Run(ctx, chromedp.Click("[data-pwa-update] button:first-of-type", chromedp.ByQuery)); err != nil {
		t.Fatalf("accept installed-app update: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var loads int
		if err := chromedp.Run(ctx, chromedp.Evaluate(`Number(sessionStorage.getItem('usenexus_pwa_update_loads') || '0')`, &loads)); err != nil {
			t.Fatal(err)
		}
		var registered string
		if err := chromedp.Run(ctx, chromedp.Evaluate(`sessionStorage.getItem('usenexus_pwa_update_registered') || ''`, &registered)); err != nil {
			t.Fatal(err)
		}
		if loads >= 2 && registered == "yes" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	var result string
	if err := chromedp.Run(ctx, chromedp.Evaluate(`JSON.stringify({loads: Number(sessionStorage.getItem('usenexus_pwa_update_loads') || '0'), message: sessionStorage.getItem('usenexus_pwa_update_message'), prompt: Boolean(document.querySelector('[data-pwa-update]'))})`, &result)); err != nil {
		t.Fatal(err)
	}
	if !containsAll(result, `"loads":2`, `"message":"SKIP_WAITING"`, `"prompt":false`) {
		captureFailure(t, ctx, "pwa-installed-update-reload")
		t.Fatalf("accepted update did not take over and reload exactly once: %s", result)
	}
}

func TestTier3PWARealTwoBuildUpdateWaitsForApprovalAndReloadsOnce(t *testing.T) {
	if suite.updateBinary == "" {
		t.Fatal("second E2E server binary was not configured")
	}
	ctx := browserContextWithTimeout(t, false, 6*time.Minute)
	var pageLoads atomic.Int32
	chromedp.ListenTarget(ctx, func(event interface{}) {
		if _, ok := event.(*page.EventLoadEventFired); ok {
			pageLoads.Add(1)
		}
	})
	script := `(() => {
  const nativeMatchMedia = window.matchMedia.bind(window);
  window.matchMedia = (query) => query === '(display-mode: standalone)'
    ? { matches: true, media: query, addListener() {}, removeListener() {}, addEventListener() {}, removeEventListener() {}, dispatchEvent() { return false; } }
    : nativeMatchMedia(query);
})();`
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		_, err := page.AddScriptToEvaluateOnNewDocument(script).Do(ctx)
		return err
	})); err != nil {
		t.Fatalf("prepare installed-mode browser session: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Navigate(suite.browserBaseURL+"/server/about"), chromedp.WaitVisible("#banner-dock", chromedp.ByQuery)); err != nil {
		captureFailure(t, ctx, "pwa-real-update-first-build")
		t.Fatalf("load first-build public page: %v", err)
	}
	if err := waitForPWAController(ctx); err != nil {
		captureFailure(t, ctx, "pwa-real-update-first-controller")
		t.Fatal(err)
	}
	firstBuild, err := pwaServerBuildStamp()
	if err != nil {
		t.Fatalf("read first server build stamp: %v", err)
	}
	initial, err := waitForRealPWAUpdateState(ctx, "first worker activation", func(state realPWAUpdateState) bool {
		return state.Build == firstBuild && state.Controlled && state.ActiveState == "activated"
	})
	if err != nil {
		captureFailure(t, ctx, "pwa-real-update-first-state")
		t.Fatal(err)
	}
	if initial.Prompt || initial.WaitingState != "" || !containsString(initial.CacheNames, "usenexus-cache-"+firstBuild) {
		t.Fatalf("first build did not finish its initial worker install: %+v", initial)
	}
	if pageLoads.Load() != 1 {
		t.Fatalf("initial page load count is %d, want 1", pageLoads.Load())
	}

	if err := restartE2EServer(suite.updateBinary); err != nil {
		t.Fatalf("restart E2E server with second build: %v", err)
	}
	secondBuild, err := pwaServerBuildStamp()
	if err != nil {
		t.Fatalf("read second server build stamp: %v", err)
	}
	if secondBuild == firstBuild {
		t.Fatalf("second build stamp %q did not differ from first build %q", secondBuild, firstBuild)
	}
	var updateRequested bool
	if err := chromedp.Run(ctx, chromedp.Evaluate(`(async () => {
  const registration = await navigator.serviceWorker.ready;
  await registration.update();
  return true;
})()`, &updateRequested, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
		return params.WithAwaitPromise(true)
	})); err != nil {
		captureFailure(t, ctx, "pwa-real-update-request")
		t.Fatalf("request real service-worker update: %v", err)
	}
	if !updateRequested {
		t.Fatal("real service-worker update check did not complete")
	}
	waiting, err := waitForRealPWAUpdateState(ctx, "second worker waiting for approval", func(state realPWAUpdateState) bool {
		return state.WaitingState == "installed" && state.Prompt
	})
	if err != nil {
		captureFailure(t, ctx, "pwa-real-update-waiting")
		t.Fatal(err)
	}
	if waiting.Build != firstBuild || waiting.ActiveState != "activated" || !waiting.Controlled {
		t.Fatalf("second worker activated before approval: %+v", waiting)
	}
	if !containsString(waiting.CacheNames, "usenexus-cache-"+firstBuild) || !containsString(waiting.CacheNames, "usenexus-cache-"+secondBuild) {
		t.Fatalf("installed worker cache stamps do not show both builds while awaiting approval: %+v", waiting.CacheNames)
	}
	if !containsAll(strings.ToLower(waiting.PromptText), "available", "update now", "later") {
		t.Fatalf("installed app prompt omitted the approval and defer actions: %q", waiting.PromptText)
	}
	time.Sleep(time.Second)
	stillWaiting, err := readRealPWAUpdateState(ctx)
	if err != nil {
		t.Fatalf("verify worker remains pending before approval: %v", err)
	}
	if pageLoads.Load() != 1 || stillWaiting.WaitingState != "installed" || stillWaiting.Build != firstBuild {
		t.Fatalf("worker changed or page reloaded before explicit approval: %+v", stillWaiting)
	}

	if err := chromedp.Run(ctx, chromedp.Click("[data-pwa-update] button:first-of-type", chromedp.ByQuery)); err != nil {
		captureFailure(t, ctx, "pwa-real-update-approve")
		t.Fatalf("approve real service-worker update: %v", err)
	}
	updated, err := waitForRealPWAUpdateState(ctx, "new build page after approved worker takeover", func(state realPWAUpdateState) bool {
		return state.Build == secondBuild && state.Controlled && state.ActiveState == "activated"
	})
	if err != nil {
		captureFailure(t, ctx, "pwa-real-update-reloaded")
		t.Fatal(err)
	}
	if pageLoads.Load() != 2 || updated.WaitingState != "" || updated.WorkerURL == "" {
		t.Fatalf("approved update did not activate the real new worker and reload once: %+v", updated)
	}
	if !containsString(updated.CacheNames, "usenexus-cache-"+secondBuild) || containsString(updated.CacheNames, "usenexus-cache-"+firstBuild) {
		t.Fatalf("new worker cache stamp was not active after approval: %+v", updated.CacheNames)
	}
	time.Sleep(6 * time.Second)
	settled, err := readRealPWAUpdateState(ctx)
	if err != nil {
		t.Fatalf("read settled two-build update state: %v", err)
	}
	if pageLoads.Load() != 2 || settled.Build != secondBuild || settled.WaitingState != "" || settled.ActiveState != "activated" {
		t.Fatalf("approved update reloaded more than once or did not settle on build two: %+v", settled)
	}
}

type realPWAUpdateState struct {
	Build        string   `json:"build"`
	WaitingState string   `json:"waitingState"`
	ActiveState  string   `json:"activeState"`
	Controlled   bool     `json:"controlled"`
	Prompt       bool     `json:"prompt"`
	PromptText   string   `json:"promptText"`
	WorkerURL    string   `json:"workerURL"`
	CacheNames   []string `json:"cacheNames"`
}

func pwaServerBuildStamp() (string, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Get(suite.baseURL + "/server/about")
	if err != nil {
		return "", err
	}
	bodyCloseErr := response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("server about page returned HTTP %d", response.StatusCode)
	}
	if bodyCloseErr != nil {
		return "", fmt.Errorf("close server about response: %w", bodyCloseErr)
	}
	stamp := response.Header.Get("X-Build")
	if stamp == "" {
		return "", fmt.Errorf("server response did not include X-Build")
	}
	return stamp, nil
}

func readRealPWAUpdateState(ctx context.Context) (realPWAUpdateState, error) {
	const expression = `(async () => {
  const registration = await navigator.serviceWorker.getRegistration('/');
  return JSON.stringify({
    build: document.querySelector('meta[name="build-stamp"]')?.content || '',
    waitingState: registration?.waiting?.state || '',
    activeState: registration?.active?.state || '',
    controlled: Boolean(navigator.serviceWorker.controller),
    prompt: Boolean(document.querySelector('#banner-dock [data-pwa-update]')),
    promptText: document.querySelector('#banner-dock [data-pwa-update]')?.innerText || '',
    workerURL: registration?.active?.scriptURL || '',
    cacheNames: await caches.keys(),
  });
})()`
	var encoded string
	if err := chromedp.Run(ctx, chromedp.Evaluate(expression, &encoded, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
		return params.WithAwaitPromise(true)
	})); err != nil {
		return realPWAUpdateState{}, err
	}
	var state realPWAUpdateState
	if err := json.Unmarshal([]byte(encoded), &state); err != nil {
		return realPWAUpdateState{}, fmt.Errorf("decode browser update state: %w", err)
	}
	return state, nil
}

func waitForRealPWAUpdateState(ctx context.Context, stage string, ready func(realPWAUpdateState) bool) (realPWAUpdateState, error) {
	deadline := time.Now().Add(45 * time.Second)
	var lastErr error
	var lastState realPWAUpdateState
	for time.Now().Before(deadline) {
		state, err := readRealPWAUpdateState(ctx)
		if err == nil {
			lastState = state
			if ready(state) {
				return state, nil
			}
		} else {
			lastErr = err
		}
		if ctx.Err() != nil {
			return realPWAUpdateState{}, fmt.Errorf("%s: browser context ended: %w", stage, ctx.Err())
		}
		time.Sleep(100 * time.Millisecond)
	}
	if lastErr != nil {
		return realPWAUpdateState{}, fmt.Errorf("%s: timed out reading browser state: %w", stage, lastErr)
	}
	return realPWAUpdateState{}, fmt.Errorf("%s: timed out waiting for browser state; last state: %+v", stage, lastState)
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func containsAll(value string, required ...string) bool {
	for _, part := range required {
		if !strings.Contains(value, part) {
			return false
		}
	}
	return true
}
