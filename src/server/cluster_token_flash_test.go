package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestClusterJoinTokenFlashIsSessionBoundAndOneUse(t *testing.T) {
	app := &App{Config: config.Default()}
	request := httptest.NewRequest(http.MethodPost, "http://example.test/server/administration/nodes/add", nil)
	issued := httptest.NewRecorder()
	if err := app.issueClusterTokenFlash(issued, request, "session-hash", "node_secret"); err != nil {
		t.Fatal(err)
	}
	cookies := issued.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "cluster_token_view" || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].Path != "/server/administration/nodes/add" {
		t.Fatalf("token view cookie has unsafe attributes: %#v", cookies)
	}

	view := httptest.NewRequest(http.MethodGet, "http://example.test/server/administration/nodes/add", nil)
	view.AddCookie(cookies[0])
	wrongSessionResponse := httptest.NewRecorder()
	if token := app.consumeClusterTokenFlash(wrongSessionResponse, view, "different-session"); token != "" {
		t.Fatalf("token was disclosed to a different session: %q", token)
	}
	if wrongSessionResponse.Result().Cookies()[0].MaxAge >= 0 {
		t.Fatal("failed token delivery did not expire its view cookie")
	}
	if token := app.consumeClusterTokenFlash(httptest.NewRecorder(), view, "session-hash"); token != "" {
		t.Fatalf("token flash was reusable after a failed session check: %q", token)
	}
}

func TestClusterJoinTokenFlashIsConsumedOnce(t *testing.T) {
	app := &App{Config: config.Default()}
	request := httptest.NewRequest(http.MethodPost, "http://example.test/server/administration/nodes/add", nil)
	issued := httptest.NewRecorder()
	if err := app.issueClusterTokenFlash(issued, request, "session-hash", "node_secret"); err != nil {
		t.Fatal(err)
	}
	view := httptest.NewRequest(http.MethodGet, "http://example.test/server/administration/nodes/add", nil)
	view.AddCookie(issued.Result().Cookies()[0])
	if token := app.consumeClusterTokenFlash(httptest.NewRecorder(), view, "session-hash"); token != "node_secret" {
		t.Fatalf("token flash returned %q", token)
	}
	if token := app.consumeClusterTokenFlash(httptest.NewRecorder(), view, "session-hash"); token != "" {
		t.Fatalf("token flash was reusable: %q", token)
	}
}
