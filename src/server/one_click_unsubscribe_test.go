package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestOneClickUnsubscribeRequiresSignedHTTPSAndRemovesOnlyItsSubscription(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.unsubscribe", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(ctx, store.User{Username: "unsubscribe-user", Email: "reader@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "unsubscribe-user")
	if err != nil {
		t.Fatal(err)
	}
	group, err := database.GroupByName(ctx, "comp.unsubscribe")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO subscriptions (id, user_id, group_id, delivery_mode, confirmed, membership_status) VALUES ('unsubscribe-subscription', ?, ?, 'realtime', 1, 'active')`, user.ID, group.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	dkimKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.PublicOrigin = "https://lists.example.test"
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", []byte("0123456789abcdef0123456789abcdef"))
	app.EmailSender = service.EmailSender{Config: service.SMTPConfig{FromEmail: "no-reply@example.test"}, DKIMKeys: []service.DKIMSigningKey{{Domain: "example.test", Selector: "list", Signer: dkimKey, Enabled: true}}}
	link, ok := app.OneClickUnsubscribeURL(ctx, user.ID, group.ID)
	if !ok {
		t.Fatal("active DKIM key and public HTTPS origin did not produce an unsubscribe URL")
	}
	parsed, err := url.Parse(link)
	if err != nil || parsed.Scheme != "https" {
		t.Fatalf("unsubscribe URL = %q, %v", link, err)
	}
	token := strings.TrimPrefix(parsed.Path, "/users/unsubscribe/")
	if token == parsed.Path {
		t.Fatalf("generated unsubscribe token did not verify: %q", token)
	}
	if subscriptionID, ok := app.oneClickUnsubscribeSubscription(token); !ok || subscriptionID != "unsubscribe-subscription" {
		t.Fatalf("generated unsubscribe token resolved to %q, %t", subscriptionID, ok)
	}
	var getResponse *httptest.ResponseRecorder
	get := httptest.NewRequest(http.MethodGet, parsed.Path, nil)
	getResponse = httptest.NewRecorder()
	app.Handler().ServeHTTP(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), `name="List-Unsubscribe"`) {
		t.Fatalf("human unsubscribe page = %d %s", getResponse.Code, getResponse.Body.String())
	}
	if _, err := database.SubscriptionByID(ctx, "unsubscribe-subscription"); err != nil {
		t.Fatalf("GET changed membership: %v", err)
	}
	post := func(body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, parsed.Path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	if response := post("List-Unsubscribe=wrong"); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid one-click body returned %d", response.Code)
	}
	if _, err := database.SubscriptionByID(ctx, "unsubscribe-subscription"); err != nil {
		t.Fatalf("invalid POST changed membership: %v", err)
	}
	if response := post("List-Unsubscribe=One-Click"); response.Code != http.StatusNoContent {
		t.Fatalf("valid one-click POST returned %d: %s", response.Code, response.Body.String())
	}
	if _, err := database.SubscriptionByID(ctx, "unsubscribe-subscription"); err == nil {
		t.Fatal("valid one-click POST did not remove the subscription")
	}
	if response := post("List-Unsubscribe=One-Click"); response.Code != http.StatusNoContent {
		t.Fatalf("replayed one-click POST returned %d", response.Code)
	}
	if _, ok := app.OneClickUnsubscribeURL(ctx, user.ID, group.ID); ok {
		t.Fatal("unsubscribed membership produced another token")
	}
}

func TestOneClickUnsubscribeRequiresDKIMAndHTTPS(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.no-one-click", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(ctx, store.User{Username: "plain-user", Email: "plain@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "plain-user")
	if err != nil {
		t.Fatal(err)
	}
	group, err := database.GroupByName(ctx, "comp.no-one-click")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO subscriptions (id, user_id, group_id, delivery_mode, confirmed, membership_status) VALUES ('plain-subscription', ?, ?, 'realtime', 1, 'active')`, user.ID, group.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		origin string
		sender interface {
			Configured() bool
			Test(context.Context) error
			Send(context.Context, service.EmailMessage) error
		}
	}{
		{name: "http origin", origin: "http://lists.example.test", sender: service.EmailSender{Config: service.SMTPConfig{FromEmail: "no-reply@example.test"}}},
		{name: "no signing key", origin: "https://lists.example.test", sender: service.EmailSender{Config: service.SMTPConfig{FromEmail: "no-reply@example.test"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.Server.PublicOrigin = test.origin
			app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", []byte("0123456789abcdef0123456789abcdef"))
			app.EmailSender = test.sender
			if link, ok := app.OneClickUnsubscribeURL(ctx, user.ID, group.ID); ok || link != "" {
				t.Fatalf("unsigned or non-HTTPS URL = %q, %t", link, ok)
			}
		})
	}
}
