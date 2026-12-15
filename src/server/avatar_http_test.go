package server

import (
	"bytes"
	"context"
	"image"
	"image/color"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAvatarUploadCreatesVariantsAndProtectsPrivateOwner(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.DataDir = t.TempDir()
	ctx := context.Background()
	if err := app.Store.CreateUser(ctx, store.User{Username: "avatar-test", Email: "avatar-test@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	owner, err := app.Store.UserByUsername(ctx, "avatar-test")
	if err != nil {
		t.Fatal(err)
	}
	imageData := image.NewRGBA(image.Rect(0, 0, 96, 80))
	imageData.Set(0, 0, color.White)
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, imageData); err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("file", "avatar.png")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(encoded.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	upload := httptest.NewRequest(http.MethodPost, "/", &body)
	upload.Header.Set("Content-Type", form.FormDataContentType())
	if err := app.uploadAvatar(httptest.NewRecorder(), upload, "user", owner.ID); err != nil {
		t.Fatal(err)
	}
	for _, size := range []string{"original", "256", "128", "64", "32"} {
		path := filepath.Join(app.DataDir, "avatars", "user_"+owner.ID+"_"+size+".png")
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("variant %s is missing or not private: %v, %v", size, info, err)
		}
	}
	if err := app.Store.UpdateUserPrivacySettings(ctx, owner.ID, store.UserPrivacySettings{Visibility: "private", OrgVisibility: true}); err != nil {
		t.Fatal(err)
	}
	path := "/uploads/avatars/user_" + owner.ID + "_128.png"
	unauthorized := httptest.NewRecorder()
	app.Handler().ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, path, nil))
	if unauthorized.Code != http.StatusNotFound {
		t.Fatalf("private avatar without owner session returned %d", unauthorized.Code)
	}
	const token = "avatar-owner-session"
	if err := app.Store.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(token), UserID: owner.ID, CSRFHash: service.HashToken("csrf"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: token})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "private, no-store" || response.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("private owner avatar response: status=%d headers=%v", response.Code, response.Header())
	}
}

func TestAvatarRejectsSVGAndUnsafeOwnerPaths(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.DataDir = t.TempDir()
	if err := os.Mkdir(filepath.Join(app.DataDir, "avatars"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(app.DataDir, "avatars", "user_123_128.png")
	if err := os.Symlink("/etc/passwd", path); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/uploads/avatars/user_123_128.png", nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || strings.Contains(response.Body.String(), "root:") {
		t.Fatalf("unsafe avatar path returned %d with body %q", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader("<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"))
	request.Header.Set("Content-Type", "image/svg+xml")
	if err := app.uploadAvatar(httptest.NewRecorder(), request, "user", "123"); err == nil {
		t.Fatal("SVG avatar was accepted")
	}
}
