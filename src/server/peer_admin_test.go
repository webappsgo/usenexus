package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/backup"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func newPeerAdminTestApp(t *testing.T) (*App, *store.Store, string, string, string) {
	t.Helper()
	directory, err := backup.NewProjectTempDir("webappsgo", "usenexus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(directory, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	admin := store.Admin{Username: "peer-admin", Email: "peer-admin@example.test", PasswordHash: "unused"}
	if err := database.CreateAdmin(context.Background(), admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(context.Background(), admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	apiToken, sessionToken, csrfToken := "adm_peer-admin-token", "peer-admin-session", signedTestCSRF(t, database)
	if err := database.CreateAdminAPIToken(context.Background(), store.AdminAPIToken{AdminID: admin.ID, Name: "peer test token", TokenHash: service.HashToken(apiToken), TokenPrefix: "adm_peer", Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateSession(context.Background(), store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	return app, database, apiToken, sessionToken, csrfToken
}

func TestAdminPeerAPIManagesPeersWithoutLeakingCredentials(t *testing.T) {
	app, database, token, _, _ := newPeerAdminTestApp(t)
	deferToken := token
	path := "/api/v1/peers"
	unauthenticated := httptest.NewRecorder()
	app.Handler().ServeHTTP(unauthenticated, negotiatedTestRequest(http.MethodGet, path, nil))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("peer API without bearer token returned %d", unauthenticated.Code)
	}
	if got := unauthenticated.Header().Get("WWW-Authenticate"); got != `Bearer realm="usenexus"` {
		t.Fatalf("peer API bearer challenge = %q", got)
	}
	request := negotiatedTestRequest(http.MethodPost, path, strings.NewReader(`{"hostname":"news.example.test","port":563,"tls":true,"direction":"both","auth_user":"feed-user","password":"super-secret","wildmat":"comp.*,!comp.test.*"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+deferToken)
	created := httptest.NewRecorder()
	app.Handler().ServeHTTP(created, request)
	if created.Code != http.StatusCreated || strings.Contains(created.Body.String(), "super-secret") || strings.Contains(created.Body.String(), "CredentialCiphertext") {
		t.Fatalf("peer creation returned %d or leaked a credential: %s", created.Code, created.Body.String())
	}
	var response struct {
		Data store.Peer `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &response); err != nil || response.Data.ID == "" || !response.Data.HasCredentials {
		t.Fatalf("created peer response = %+v, %v", response, err)
	}
	stored, err := database.PeerByID(context.Background(), response.Data.ID)
	if err != nil || len(stored.CredentialCiphertext) == 0 {
		t.Fatalf("stored peer credential ciphertext = %+v, %v", stored, err)
	}
	plaintext, err := service.DecryptSecret(app.installationKey, stored.CredentialCiphertext)
	if err != nil || string(plaintext) != "super-secret" {
		t.Fatalf("peer credential decrypt = %q, %v", plaintext, err)
	}
	listRequest := negotiatedTestRequest(http.MethodGet, path+"?limit=1&offset=0", nil)
	listRequest.Header.Set("Authorization", "Bearer "+deferToken)
	listed := httptest.NewRecorder()
	app.Handler().ServeHTTP(listed, listRequest)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"count":1`) || strings.Contains(listed.Body.String(), "super-secret") {
		t.Fatalf("peer list returned %d: %s", listed.Code, listed.Body.String())
	}
	patch := negotiatedTestRequest(http.MethodPatch, path+"/"+response.Data.ID, strings.NewReader(`{"enabled":false,"wildmat":"alt.*"}`))
	patch.Header.Set("Content-Type", "application/json")
	patch.Header.Set("Authorization", "Bearer "+deferToken)
	updated := httptest.NewRecorder()
	app.Handler().ServeHTTP(updated, patch)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"enabled":false`) {
		t.Fatalf("peer update returned %d: %s", updated.Code, updated.Body.String())
	}
	updatedStored, err := database.PeerByID(context.Background(), response.Data.ID)
	if err != nil || string(updatedStored.CredentialCiphertext) != string(stored.CredentialCiphertext) {
		t.Fatalf("peer update did not preserve encrypted credentials: %+v (%v)", updatedStored, err)
	}
	deleteRequest := negotiatedTestRequest(http.MethodDelete, path+"/"+response.Data.ID, nil)
	deleteRequest.Header.Set("Authorization", "Bearer "+deferToken)
	deleted := httptest.NewRecorder()
	app.Handler().ServeHTTP(deleted, deleteRequest)
	if deleted.Code != http.StatusOK {
		t.Fatalf("peer delete returned %d: %s", deleted.Code, deleted.Body.String())
	}
	swagger := httptest.NewRecorder()
	app.Handler().ServeHTTP(swagger, negotiatedTestRequest(http.MethodGet, "/api/v1/server/swagger", nil))
	if swagger.Code != http.StatusOK || !strings.Contains(swagger.Body.String(), `"/peers"`) || !strings.Contains(swagger.Body.String(), `"/peers/{peer}/test"`) {
		t.Fatalf("OpenAPI document omits peer routes: %d %s", swagger.Code, swagger.Body.String())
	}
}

func TestAdminPeerReadOnlyScopeAndServerRenderedPage(t *testing.T) {
	app, database, _, session, csrf := newPeerAdminTestApp(t)
	admin, err := database.AdminByUsername(context.Background(), "peer-admin")
	if err != nil {
		t.Fatal(err)
	}
	readToken := "adm_peer-read-only"
	if err := database.CreateAdminAPIToken(context.Background(), store.AdminAPIToken{AdminID: admin.ID, Name: "read only", TokenHash: service.HashToken(readToken), TokenPrefix: "adm_peer", Scope: "read"}); err != nil {
		t.Fatal(err)
	}
	write := negotiatedTestRequest(http.MethodPost, "/api/v1/peers", strings.NewReader(`{}`))
	write.Header.Set("Authorization", "Bearer "+readToken)
	write.Header.Set("Content-Type", "application/json")
	denied := httptest.NewRecorder()
	app.Handler().ServeHTTP(denied, write)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("read-only peer token mutation returned %d", denied.Code)
	}
	if got := denied.Header().Get("WWW-Authenticate"); got != `Bearer error="insufficient_scope"` {
		t.Fatalf("read-only peer bearer challenge = %q", got)
	}
	page := negotiatedTestRequest(http.MethodGet, "/server/administration/peers", nil)
	page.AddCookie(&http.Cookie{Name: "admin_session", Value: session})
	page.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, page)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "NNTP peers") || !strings.Contains(response.Body.String(), `method="post"`) || strings.Contains(response.Body.String(), "<script") {
		t.Fatalf("peer admin page returned %d: %s", response.Code, response.Body.String())
	}
	form := "csrf_token=" + csrf + "&action=create&hostname=news.example.test&port=119&direction=out&wildmat=%2A&enabled=1"
	post := negotiatedTestRequest(http.MethodPost, "/server/administration/peers", strings.NewReader(form))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: "admin_session", Value: session})
	post.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	created := httptest.NewRecorder()
	app.Handler().ServeHTTP(created, post)
	if created.Code != http.StatusSeeOther || !strings.Contains(created.Header().Get("Location"), "status=") {
		t.Fatalf("peer no-JS form submit returned %d: %s", created.Code, created.Body.String())
	}
	peers, err := database.ListPeers(context.Background())
	if err != nil || len(peers) != 1 {
		t.Fatalf("peer form created %+v: %v", peers, err)
	}
	page = negotiatedTestRequest(http.MethodGet, "/server/administration/peers", nil)
	page.AddCookie(&http.Cookie{Name: "admin_session", Value: session})
	page.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, page)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Edit settings") {
		t.Fatalf("peer page omitted server-rendered edit controls: %d %s", response.Code, response.Body.String())
	}
	updateForm := url.Values{
		"csrf_token": {csrf}, "action": {"update"}, "id": {peers[0].ID}, "hostname": {"updated.example.test"},
		"port": {"563"}, "tls": {"1"}, "direction": {"both"}, "wildmat": {"comp.*"}, "enabled": {"1"},
	}
	update := negotiatedTestRequest(http.MethodPost, "/server/administration/peers", strings.NewReader(updateForm.Encode()))
	update.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	update.AddCookie(&http.Cookie{Name: "admin_session", Value: session})
	update.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	updated := httptest.NewRecorder()
	app.Handler().ServeHTTP(updated, update)
	stored, err := database.PeerByID(context.Background(), peers[0].ID)
	if updated.Code != http.StatusSeeOther || err != nil || stored.Hostname != "updated.example.test" || stored.Wildmat != "comp.*" {
		t.Fatalf("peer no-JS update returned %d, peer %+v, error %v", updated.Code, stored, err)
	}
}

func TestPeerConnectivityCheckUsesBoundedNNTPHandshake(t *testing.T) {
	app, database, token, _, _ := newPeerAdminTestApp(t)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close peer connectivity listener: %v", err)
		}
	})
	done := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		var resultErr error
		defer func() {
			resultErr = errors.Join(resultErr, connection.Close())
			done <- resultErr
		}()
		if _, err := io.WriteString(connection, "200 test NNTP server\r\n"); err != nil {
			resultErr = err
			return
		}
		buffer := make([]byte, 64)
		if _, err := connection.Read(buffer); err != nil {
			resultErr = err
			return
		}
		_, resultErr = io.WriteString(connection, "101 capabilities follow\r\n")
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	peer, err := database.CreatePeer(context.Background(), store.Peer{Hostname: "127.0.0.1", Port: port, Direction: "out", Wildmat: "*", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/peers/"+peer.ID+"/test", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "connected") {
		t.Fatalf("peer connectivity API returned %d: %s", response.Code, response.Body.String())
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestPeerControlReviewUsesCSRFAndAppliesApprovedNewgroup(t *testing.T) {
	app, database, _, session, csrf := newPeerAdminTestApp(t)
	peer, err := database.CreatePeer(context.Background(), store.Peer{Hostname: "control-source.example.test", Port: 563, Direction: "in", Wildmat: "comp.*", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := database.HoldPeerControlMessage(context.Background(), store.PeerControlMessage{
		MessageID: "<admin-review@example.test>", PeerID: peer.ID, ControlType: "newgroup",
		ControlValue: "comp.approved moderated", Article: "Control: newgroup comp.approved moderated\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	page := negotiatedTestRequest(http.MethodGet, "/server/administration/peer-controls", nil)
	page.AddCookie(&http.Cookie{Name: "admin_session", Value: session})
	page.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, page)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "comp.approved moderated") || strings.Contains(response.Body.String(), "<script") {
		t.Fatalf("peer control page returned %d: %s", response.Code, response.Body.String())
	}
	form := url.Values{"csrf_token": {csrf}, "id": {control.ID}, "status": {"approved"}}
	review := negotiatedTestRequest(http.MethodPost, "/server/administration/peer-controls", strings.NewReader(form.Encode()))
	review.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	review.AddCookie(&http.Cookie{Name: "admin_session", Value: session})
	review.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	reviewResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(reviewResponse, review)
	if reviewResponse.Code != http.StatusSeeOther {
		t.Fatalf("peer control review returned %d: %s", reviewResponse.Code, reviewResponse.Body.String())
	}
	message, err := database.PeerControlMessageByID(context.Background(), control.ID)
	if err != nil || message.Status != "approved" || message.ReviewedBy != "peer-admin" {
		t.Fatalf("reviewed peer control = %+v, %v", message, err)
	}
	groups, err := database.ListGroups(context.Background())
	if err != nil || len(groups) != 1 || groups[0].Name != "comp.approved" || groups[0].Posting != "moderated" {
		t.Fatalf("approved newgroup result = %+v, %v", groups, err)
	}
}

func TestGroupModerationQueueRequiresCSRFAndPublishesOnApproval(t *testing.T) {
	app, database, _, session, csrf := newPeerAdminTestApp(t)
	ctx := context.Background()
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.review", Visibility: "public", Posting: "moderated"}); err != nil {
		t.Fatal(err)
	}
	guest := negotiatedTestRequest(http.MethodGet, "/groups/comp.review/queue", nil)
	guestResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(guestResponse, guest)
	if guestResponse.Code != http.StatusSeeOther {
		t.Fatalf("unauthenticated moderation page returned %d", guestResponse.Code)
	}
	articleService := service.ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool")}
	article := []byte("From: Author <author@example.test>\r\nSubject: Held for review\r\nMessage-ID: <held-review@example.test>\r\nNewsgroups: comp.review\r\n\r\nReview this post.\r\n")
	result, err := articleService.Ingest(ctx, article, "nntp")
	if err != nil || !result.Held {
		t.Fatalf("moderated post = %+v, %v", result, err)
	}
	page := negotiatedTestRequest(http.MethodGet, "/groups/comp.review/queue", nil)
	page.AddCookie(&http.Cookie{Name: "admin_session", Value: session})
	pageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "Held for review") {
		t.Fatalf("moderation queue page returned %d: %s", pageResponse.Code, pageResponse.Body.String())
	}
	items, err := database.ListPendingModeration(ctx, "comp.review", 50)
	if err != nil || len(items) != 1 {
		t.Fatalf("pending moderation items = %+v, %v", items, err)
	}
	invalidCSRF := url.Values{"id": {items[0].ID}, "status": {"approved"}}
	csrfRequest := negotiatedTestRequest(http.MethodPost, "/groups/comp.review/queue", strings.NewReader(invalidCSRF.Encode()))
	csrfRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	csrfRequest.AddCookie(&http.Cookie{Name: "admin_session", Value: session})
	csrfResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(csrfResponse, csrfRequest)
	if csrfResponse.Code != http.StatusForbidden {
		t.Fatalf("moderation review without CSRF returned %d", csrfResponse.Code)
	}
	form := url.Values{"csrf_token": {csrf}, "id": {items[0].ID}, "status": {"approved"}}
	review := negotiatedTestRequest(http.MethodPost, "/groups/comp.review/queue", strings.NewReader(form.Encode()))
	review.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	review.AddCookie(&http.Cookie{Name: "admin_session", Value: session})
	review.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, review)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("moderation review returned %d: %s", response.Code, response.Body.String())
	}
	articles, err := database.ListArticles(ctx, "comp.review", 50)
	if err != nil || len(articles) != 1 || articles[0].MessageID != result.MessageID {
		t.Fatalf("approved article list = %+v, %v", articles, err)
	}
	rejectedArticle := []byte("From: Author <author@example.test>\r\nSubject: Rejected post\r\nMessage-ID: <rejected-review@example.test>\r\nNewsgroups: comp.review\r\n\r\nReject this post.\r\n")
	if _, err := articleService.Ingest(ctx, rejectedArticle, "nntp"); err != nil {
		t.Fatal(err)
	}
	items, err = database.ListPendingModeration(ctx, "comp.review", 50)
	if err != nil || len(items) != 1 {
		t.Fatalf("second pending moderation items = %+v, %v", items, err)
	}
	badReason := url.Values{"csrf_token": {csrf}, "id": {items[0].ID}, "status": {"rejected"}}
	missingReason := negotiatedTestRequest(http.MethodPost, "/groups/comp.review/queue", strings.NewReader(badReason.Encode()))
	missingReason.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	missingReason.AddCookie(&http.Cookie{Name: "admin_session", Value: session})
	missingReason.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	missingReasonResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(missingReasonResponse, missingReason)
	if missingReasonResponse.Code != http.StatusSeeOther {
		t.Fatalf("missing rejection reason returned %d", missingReasonResponse.Code)
	}
	form = url.Values{"csrf_token": {csrf}, "id": {items[0].ID}, "status": {"rejected"}, "reason": {"Out of scope"}}
	review = negotiatedTestRequest(http.MethodPost, "/groups/comp.review/queue", strings.NewReader(form.Encode()))
	review.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	review.AddCookie(&http.Cookie{Name: "admin_session", Value: session})
	review.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, review)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("moderation rejection returned %d: %s", response.Code, response.Body.String())
	}
	articles, err = database.ListArticles(ctx, "comp.review", 50)
	if err != nil || len(articles) != 1 {
		t.Fatalf("rejected article appeared in the archive: %+v, %v", articles, err)
	}
}

func TestGroupModerationQueueAllowsAssignedModerator(t *testing.T) {
	app, database, _, _, _ := newPeerAdminTestApp(t)
	ctx := context.Background()
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.moderated", Visibility: "public", Posting: "moderated"}); err != nil {
		t.Fatal(err)
	}
	group, err := database.GroupByName(ctx, "comp.moderated")
	if err != nil {
		t.Fatal(err)
	}
	for _, user := range []store.User{
		{Username: "assigned-moderator", Email: "moderator@example.test", PasswordHash: "unused", Verified: true},
		{Username: "ordinary-user", Email: "ordinary@example.test", PasswordHash: "unused", Verified: true},
	} {
		if err := database.CreateUser(ctx, user); err != nil {
			t.Fatal(err)
		}
	}
	moderator, err := database.UserByUsername(ctx, "assigned-moderator")
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := database.UserByUsername(ctx, "ordinary-user")
	if err != nil {
		t.Fatal(err)
	}
	moderatorToken, moderatorCSRF := "moderation-user-session", signedTestCSRF(t, database)
	if err := database.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(moderatorToken), CSRFHash: service.HashToken(moderatorCSRF), UserID: moderator.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	ordinaryToken := "ordinary-user-session"
	if err := database.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(ordinaryToken), CSRFHash: service.HashToken("ordinary-user-csrf"), UserID: ordinary.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO moderators (user_id, group_id, granted_by) VALUES (?, ?, ?)`, moderator.ID, group.ID, moderator.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	articleService := service.ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool")}
	article := []byte("From: Author <author@example.test>\r\nSubject: Moderator review\r\nMessage-ID: <moderator-review@example.test>\r\nNewsgroups: comp.moderated\r\n\r\nReview this post.\r\n")
	if _, err := articleService.Ingest(ctx, article, "nntp"); err != nil {
		t.Fatal(err)
	}
	path := "/groups/comp.moderated/queue"
	page := negotiatedTestRequest(http.MethodGet, path, nil)
	page.AddCookie(&http.Cookie{Name: userSessionCookie, Value: moderatorToken})
	page.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: moderatorCSRF})
	pageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "Moderator review") {
		t.Fatalf("assigned moderator page returned %d: %s", pageResponse.Code, pageResponse.Body.String())
	}
	items, err := database.ListPendingModeration(ctx, "comp.moderated", 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("moderation items = %+v, %v", items, err)
	}
	form := url.Values{"csrf_token": {moderatorCSRF}, "id": {items[0].ID}, "status": {"rejected"}, "reason": {"Not suitable"}}
	review := negotiatedTestRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	review.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	review.AddCookie(&http.Cookie{Name: userSessionCookie, Value: moderatorToken})
	review.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: moderatorCSRF})
	reviewResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(reviewResponse, review)
	if reviewResponse.Code != http.StatusSeeOther {
		t.Fatalf("assigned moderator review returned %d: %s", reviewResponse.Code, reviewResponse.Body.String())
	}
	unauthorized := negotiatedTestRequest(http.MethodGet, path, nil)
	unauthorized.AddCookie(&http.Cookie{Name: userSessionCookie, Value: ordinaryToken})
	unauthorizedResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(unauthorizedResponse, unauthorized)
	if unauthorizedResponse.Code != http.StatusNotFound {
		t.Fatalf("unassigned user moderation page returned %d", unauthorizedResponse.Code)
	}
}
