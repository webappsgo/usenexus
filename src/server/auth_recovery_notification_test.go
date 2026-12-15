package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAuthRecoveryUseNotifiesMatchingAccountWithoutKeyDisclosure(t *testing.T) {
	for _, accountType := range []string{"admin", "user"} {
		t.Run(accountType, func(t *testing.T) {
			app := newPreferenceTestApp(t)
			ctx := t.Context()
			var accountID, otherAccountID string
			switch accountType {
			case "admin":
				if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "recovery-owner", Email: "owner@example.test", PasswordHash: "unused"}); err != nil {
					t.Fatal(err)
				}
				if err := app.Store.CreateAdmin(ctx, store.Admin{Username: "recovery-other", Email: "other@example.test", PasswordHash: "unused"}); err != nil {
					t.Fatal(err)
				}
				owner, err := app.Store.AdminByUsername(ctx, "recovery-owner")
				if err != nil {
					t.Fatal(err)
				}
				other, err := app.Store.AdminByUsername(ctx, "recovery-other")
				if err != nil {
					t.Fatal(err)
				}
				accountID, otherAccountID = owner.ID, other.ID
			case "user":
				if err := app.Store.CreateUser(ctx, store.User{Username: "recovery-owner", Email: "owner@example.test", PasswordHash: "unused", Verified: true}); err != nil {
					t.Fatal(err)
				}
				if err := app.Store.CreateUser(ctx, store.User{Username: "recovery-other", Email: "other@example.test", PasswordHash: "unused", Verified: true}); err != nil {
					t.Fatal(err)
				}
				owner, err := app.Store.UserByUsername(ctx, "recovery-owner")
				if err != nil {
					t.Fatal(err)
				}
				other, err := app.Store.UserByUsername(ctx, "recovery-other")
				if err != nil {
					t.Fatal(err)
				}
				accountID, otherAccountID = owner.ID, other.ID
			}

			const recoveryKey = "A1B2-C3D4-E5F6-G7H8"
			const unusedRecoveryKey = "H8G7-F6E5-D4C3-B2A1"
			hashes := []string{service.HashToken(recoveryKey), service.HashToken(unusedRecoveryKey)}
			if accountType == "admin" {
				if err := app.Store.ReplaceRecoveryKeys(ctx, accountID, hashes); err != nil {
					t.Fatal(err)
				}
			} else if err := app.Store.ReplaceUserRecoveryKeys(ctx, accountID, hashes); err != nil {
				t.Fatal(err)
			}
			const partialToken = "partial-recovery-login-token"
			if err := app.Store.CreatePartialSession(ctx, service.HashToken(partialToken), store.PartialSession{AccountType: accountType, AccountID: accountID, ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
				t.Fatal(err)
			}

			request := func() *httptest.ResponseRecorder {
				body := `{"partial_token":"` + partialToken + `","recovery_key":"` + recoveryKey + `"}`
				req := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/recovery/use", strings.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				response := httptest.NewRecorder()
				app.Handler().ServeHTTP(response, req)
				return response
			}
			response := request()
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"remaining_keys":1`) {
				t.Fatalf("recovery login response = %d %s; want success with one remaining key", response.Code, response.Body.String())
			}

			var ownerNotifications, otherNotifications []store.Notification
			var remaining int
			var err error
			if accountType == "admin" {
				ownerNotifications, err = app.Store.ListAdminNotifications(ctx, accountID, false)
				if err == nil {
					otherNotifications, err = app.Store.ListAdminNotifications(ctx, otherAccountID, false)
				}
				if err == nil {
					remaining, err = app.Store.AdminRecoveryKeyCount(ctx, accountID)
				}
			} else {
				ownerNotifications, err = app.Store.ListUserNotifications(ctx, accountID, false)
				if err == nil {
					otherNotifications, err = app.Store.ListUserNotifications(ctx, otherAccountID, false)
				}
				if err == nil {
					remaining, err = app.Store.UserRecoveryKeyCount(ctx, accountID)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(ownerNotifications) != 2 {
				t.Fatalf("owner recovery notifications = %+v; want recovery-use and low-count notices", ownerNotifications)
			}
			wantTitles := map[string]bool{"Recovery key used": false, "Recovery keys running low": false}
			for _, notification := range ownerNotifications {
				if _, ok := wantTitles[notification.Title]; !ok {
					t.Errorf("unexpected recovery notification title %q", notification.Title)
					continue
				}
				wantTitles[notification.Title] = true
				if !strings.Contains(notification.Message, "1 recovery key remains") {
					t.Errorf("recovery notification omitted remaining count: %+v", notification)
				}
			}
			for title, found := range wantTitles {
				if !found {
					t.Errorf("missing recovery notification %q", title)
				}
			}
			if len(otherNotifications) != 0 {
				t.Fatalf("unrelated account received recovery notification: %+v", otherNotifications)
			}
			if remaining != 1 {
				t.Fatalf("remaining recovery keys = %d; want 1", remaining)
			}
			for _, notification := range ownerNotifications {
				for _, value := range []string{recoveryKey, unusedRecoveryKey, service.HashToken(recoveryKey)} {
					if strings.Contains(notification.Title+notification.Message+notification.Link, value) {
						t.Fatalf("stored recovery notice disclosed a recovery key or hash")
					}
				}
			}

			if replay := request(); replay.Code != http.StatusUnauthorized {
				t.Fatalf("replayed recovery login returned %d: %s", replay.Code, replay.Body.String())
			}
			if accountType == "admin" {
				ownerNotifications, err = app.Store.ListAdminNotifications(ctx, accountID, false)
			} else {
				ownerNotifications, err = app.Store.ListUserNotifications(ctx, accountID, false)
			}
			if err != nil || len(ownerNotifications) != 2 {
				t.Fatalf("notifications after replay = %+v, %v; want unchanged recovery notices", ownerNotifications, err)
			}
		})
	}
}
