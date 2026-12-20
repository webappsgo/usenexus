package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type moderationUserActivity struct {
	EventAt time.Time `json:"event_at"`
	Result  string    `json:"result"`
}

type moderationUserAPIDay struct {
	Date  string `json:"date"`
	Count int    `json:"count"`
}

type moderationUserDetail struct {
	ID          string                   `json:"id"`
	Username    string                   `json:"username"`
	Email       string                   `json:"email"`
	DisplayName string                   `json:"display_name"`
	Bio         string                   `json:"bio,omitempty"`
	AvatarURL   string                   `json:"avatar_url,omitempty"`
	Role        string                   `json:"role"`
	Status      string                   `json:"status"`
	TwoFactor   bool                     `json:"two_factor_enabled"`
	LastLogin   *time.Time               `json:"last_login,omitempty"`
	LoginEvents []moderationUserActivity `json:"login_history"`
	APIRequests []moderationUserAPIDay   `json:"api_requests"`
	Sessions    int                      `json:"active_sessions"`
}

var moderationUserDetailTemplate = template.Must(template.New("moderation-user-detail").Parse(`<section class="section-card"><h2>User: {{.User.Username}}</h2>{{if .Message}}<p role="status">{{.Message}}</p>{{end}}{{if .AvatarURL}}<img width="64" height="64" src="{{.AvatarURL}}" alt="User avatar">{{end}}<dl><dt>Email</dt><dd>{{.Email}}</dd><dt>Name</dt><dd>{{.User.DisplayName}}</dd><dt>Bio</dt><dd>{{.Bio}}</dd><dt>Role</dt><dd>{{.User.Role}}</dd><dt>Status</dt><dd>{{.Status}}</dd><dt>Two-factor authentication</dt><dd>{{.TwoFactor}}</dd><dt>Last login</dt><dd>{{.LastLogin}}</dd><dt>Active sessions</dt><dd>{{.Sessions}}</dd></dl><h2>Recent login activity</h2><ol>{{range .Logins}}<li>{{.EventAt}} · {{.Result}}</li>{{else}}<li>No login activity recorded.</li>{{end}}</ol><h2>API requests by day</h2><ul>{{range .Requests}}<li>{{.Date}} · {{.Count}}</li>{{else}}<li>No API activity recorded.</li>{{end}}</ul><form method="post" action="{{.RevokeAction}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button type="submit">Revoke all sessions</button></form>{{if .CanDisable}}<form method="post" action="{{.DisableAction}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button type="submit">Disable user</button></form>{{end}}{{if .CanEnable}}<form method="post" action="{{.EnableAction}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button type="submit">Enable user</button></form>{{end}}{{if .CanResetPassword}}<h2>Send password reset</h2><p>This sends a single-use password reset link to the masked account email ({{.Email}}). The administrator will not see the link or password.</p><form method="post" action="{{.PasswordResetAction}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="password-reset-reason">Reason (10 to 500 characters)</label><textarea id="password-reset-reason" name="reason" minlength="10" maxlength="500" required></textarea><button type="submit">Send reset link</button></form>{{end}}{{if .TwoFactor}}<h2>Disable authenticator app</h2><p>Use only after the required out-of-band identity check. Passkeys remain available.</p><form method="post" action="{{.MFAAction}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="mfa-confirm-username">Type {{.User.Username}} to confirm</label><input id="mfa-confirm-username" name="confirm" required autocomplete="off"><label for="mfa-disable-reason">Reason (10 to 500 characters)</label><textarea id="mfa-disable-reason" name="reason" minlength="10" maxlength="500" required></textarea><button type="submit">Disable authenticator app</button></form>{{end}}<h2>Schedule account deletion</h2><form method="post" action="{{.DeleteAction}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="confirm-username">Type {{.User.Username}} to confirm</label><input id="confirm-username" name="username" required autocomplete="off"><label for="delete-reason">Reason (10 to 500 characters)</label><textarea id="delete-reason" name="reason" minlength="10" maxlength="500" required></textarea><button type="submit">Schedule deletion</button></form></section>`))

var moderationUsersListTemplate = template.Must(template.New("moderation-users-list").Parse(`<section class="section-card"><h2>User filters</h2><form method="get"><label for="search">Search username or email</label><input id="search" name="q" value="{{.Query}}"><label for="status">Status</label><select id="status" name="status"><option value="">All</option><option value="active"{{if eq .Status "active"}} selected{{end}}>Active</option><option value="disabled"{{if eq .Status "disabled"}} selected{{end}}>Disabled</option><option value="pending_verification"{{if eq .Status "pending_verification"}} selected{{end}}>Pending verification</option></select><label for="role">Role</label><input id="role" name="role" value="{{.Role}}"><button type="submit">Filter</button></form><div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">Username</th><th scope="col">Email</th><th scope="col">Status</th><th scope="col">Details</th></tr></thead><tbody>{{range .Users}}<tr><td>{{.Username}}</td><td>{{.Email}}</td><td>{{.Status}}</td><td><a href="{{.URL}}">View</a></td></tr>{{else}}<tr><td colspan="4">No users match these filters.</td></tr>{{end}}</tbody></table></div><nav aria-label="User pages">{{if .PreviousURL}}<a href="{{.PreviousURL}}">Previous</a>{{end}} {{if .NextURL}}<a href="{{.NextURL}}">Next</a>{{end}}</nav></section>`))

type moderationUserListRow struct {
	Username string
	Email    string
	Status   string
	URL      string
}

type moderationUsersListData struct {
	Query       string
	Status      string
	Role        string
	Users       []moderationUserListRow
	PreviousURL string
	NextURL     string
}

type moderationUserPageData struct {
	User                store.User
	Email               string
	Bio                 string
	AvatarURL           string
	Status              string
	TwoFactor           bool
	LastLogin           string
	Sessions            int
	Logins              []moderationUserActivity
	Requests            []moderationUserAPIDay
	Message             string
	CSRF                string
	RevokeAction        string
	PasswordResetAction string
	MFAAction           string
	DisableAction       string
	EnableAction        string
	DeleteAction        string
	CanResetPassword    bool
	CanDisable          bool
	CanEnable           bool
}

var errModerationUsernameMismatch = errors.New("username confirmation does not match")
var errModerationUserEmailNotVerified = errors.New("user email is not verified")
var errModerationEmailUnavailable = errors.New("outbound email is not configured")

func (a *App) sendModerationPasswordReset(r *http.Request, userID string) error {
	user, err := a.Store.UserByID(r.Context(), userID)
	if err != nil {
		return err
	}
	if !user.Verified {
		return errModerationUserEmailNotVerified
	}
	if !a.emailConfigured() {
		return errModerationEmailUnavailable
	}
	fqdn := a.requestFQDN(r)
	linkHostURL, absolute := a.BuildAbsoluteURL(r, "/")
	if fqdn == "" || !absolute {
		a.warnMissingPublicOrigin(r, "administrator-issued password reset email")
		return errors.New("password reset URL could not be determined")
	}
	raw, err := service.NewSecret(32)
	if err != nil {
		return fmt.Errorf("create administrator password reset token: %w", err)
	}
	expiresAt := time.Now().UTC().Add(time.Hour)
	tokenHash := service.HashToken(raw)
	if err := a.Store.CreateAdminUserPasswordReset(r.Context(), store.UserPasswordReset{TokenHash: tokenHash, UserID: user.ID, ExpiresAt: expiresAt}); err != nil {
		return err
	}
	link, absolute := a.BuildAbsoluteURL(r, "/server/auth/password/reset/"+raw)
	if !absolute {
		a.warnMissingPublicOrigin(r, "administrator-issued password reset email")
		_ = a.Store.DeleteUserPasswordReset(r.Context(), tokenHash)
		return errors.New("password reset URL could not be determined")
	}
	message, err := (emailTemplates{directory: a.EmailTemplateDir, logger: a.Logger}).message("password_reset_admin", link, user.Email, user.Username, "usenexus", linkHostURL, fqdn, "1 hour", "")
	if err != nil {
		_ = a.Store.DeleteUserPasswordReset(r.Context(), tokenHash)
		return fmt.Errorf("render administrator password reset email: %w", err)
	}
	message.To = user.Email
	if err := a.sendEmail(r.Context(), message); err != nil {
		cleanupErr := a.Store.DeleteUserPasswordReset(r.Context(), tokenHash)
		return errors.Join(fmt.Errorf("send administrator password reset email: %w", err), cleanupErr)
	}
	return nil
}

func (a *App) ensureUserActivitySchema(ctx context.Context) error {
	a.userActivitySchemaOnce.Do(func() {
		a.userActivitySchemaErr = a.Store.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
			if _, err := tx.ExecContext(ctx, a.Store.Bind(`CREATE TABLE IF NOT EXISTS user_activity (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, event_type TEXT NOT NULL, occurred_at TIMESTAMP NOT NULL, result TEXT NOT NULL DEFAULT '')`)); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, a.Store.Bind(`CREATE INDEX IF NOT EXISTS idx_user_activity_user_type_time ON user_activity(user_id, event_type, occurred_at)`))
			return err
		})
	})
	return a.userActivitySchemaErr
}

func (a *App) recordModerationUserActivity(ctx context.Context, userID, eventType, result string) {
	if userID == "" || (eventType != "login_success" && eventType != "login_failure" && eventType != "api_request") {
		return
	}
	if err := a.ensureUserActivitySchema(ctx); err != nil {
		if a.Logger != nil {
			a.Logger.Warn("user activity storage is unavailable", "event_type", eventType)
		}
		return
	}
	err := a.Store.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, a.Store.Bind(`INSERT INTO user_activity (id, user_id, event_type, occurred_at, result) VALUES (?, ?, ?, ?, ?)`), uuid.NewString(), userID, eventType, time.Now().UTC(), result)
		return err
	})
	if err != nil && a.Logger != nil {
		a.Logger.Warn("could not record user activity", "event_type", eventType)
	}
}

func (a *App) moderationUserDetail(r *http.Request, userID string) (moderationUserDetail, error) {
	ctx := r.Context()
	if err := a.ensureUserActivitySchema(ctx); err != nil {
		return moderationUserDetail{}, err
	}
	user, err := a.Store.UserByID(ctx, userID)
	if err != nil {
		return moderationUserDetail{}, err
	}
	detail := moderationUserDetail{ID: user.ID, Username: user.Username, Email: maskModerationEmail(user.Email), DisplayName: user.DisplayName, Role: user.Role, Status: "active", LoginEvents: []moderationUserActivity{}, APIRequests: []moderationUserAPIDay{}}
	profile, profileErr := a.Store.PublicUserProfileByUsername(ctx, user.Username)
	if profileErr == nil {
		detail.Bio = profile.Bio
		if !a.isTorRequest(r) {
			if urls, ok := profile.Avatar["urls"].(map[string]string); ok {
				detail.AvatarURL = urls["64"]
			}
		}
	} else if !errors.Is(profileErr, sql.ErrNoRows) {
		return moderationUserDetail{}, profileErr
	}
	if user.Suspended {
		detail.Status = "disabled"
	} else if !user.Verified {
		detail.Status = "pending_verification"
	}
	if err := a.ensureModerationDeletionSchema(ctx); err != nil {
		return moderationUserDetail{}, err
	}
	var purgeAfter time.Time
	err = a.Store.Read(ctx, store.UsersOwner, func(ctx context.Context, database store.ReadOnlyDatabase) error {
		return database.QueryRowContext(ctx, a.Store.Bind(`SELECT purge_after FROM user_moderation_deletions WHERE user_id = ?`), user.ID).Scan(&purgeAfter)
	})
	if err == nil {
		detail.Status = "pending_deletion"
	} else if !errors.Is(err, sql.ErrNoRows) {
		return moderationUserDetail{}, err
	}
	_, enabled, totpErr := a.Store.UserTOTPSecret(ctx, user.ID)
	if totpErr != nil && !errors.Is(totpErr, sql.ErrNoRows) {
		return moderationUserDetail{}, totpErr
	}
	detail.TwoFactor = enabled
	if err := a.Store.Read(ctx, store.UsersOwner, func(ctx context.Context, database store.ReadOnlyDatabase) error {
		var passkeys int
		if err := database.QueryRowContext(ctx, a.Store.Bind(`SELECT COUNT(*) FROM passkeys WHERE user_type = 'user' AND owner_id = ?`), user.ID).Scan(&passkeys); err != nil {
			return err
		}
		detail.TwoFactor = detail.TwoFactor || passkeys > 0
		return nil
	}); err != nil {
		return moderationUserDetail{}, err
	}
	sessions, err := a.Store.ListUserSessions(ctx, user.ID, time.Now().UTC())
	if err != nil {
		return moderationUserDetail{}, err
	}
	detail.Sessions = len(sessions)
	if err := a.Store.Read(ctx, store.UsersOwner, func(ctx context.Context, database store.ReadOnlyDatabase) error {
		rows, err := database.QueryContext(ctx, a.Store.Bind(`SELECT occurred_at, result FROM user_activity WHERE user_id = ? AND event_type IN ('login_success', 'login_failure') AND occurred_at >= ? ORDER BY occurred_at DESC LIMIT 20`), user.ID, time.Now().UTC().Add(-90*24*time.Hour))
		if err != nil {
			return err
		}
		for rows.Next() {
			var event moderationUserActivity
			if err := rows.Scan(&event.EventAt, &event.Result); err != nil {
				_ = rows.Close()
				return err
			}
			detail.LoginEvents = append(detail.LoginEvents, event)
			if detail.LastLogin == nil && event.Result == "success" {
				lastLogin := event.EventAt
				detail.LastLogin = &lastLogin
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		return nil
	}); err != nil {
		return moderationUserDetail{}, err
	}
	days, err := a.Store.UserAPIDailyActivity(ctx, user.ID, time.Now().UTC().Add(-30*24*time.Hour))
	if err != nil {
		return moderationUserDetail{}, err
	}
	for _, day := range days {
		detail.APIRequests = append(detail.APIRequests, moderationUserAPIDay{Date: day.Date, Count: day.Count})
	}
	return detail, nil
}

func (a *App) adminModerationUsersPage(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := a.currentAdmin(r); !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
	roleFilter := strings.TrimSpace(r.URL.Query().Get("role"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if offset < 0 {
		offset = 0
	}
	const pageSize = 50
	users, err := a.Store.SearchUsersForModeration(r.Context(), query, statusFilter, roleFilter, pageSize+1, offset)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	rows := moderationUsersListData{Query: query, Status: statusFilter, Role: roleFilter, Users: []moderationUserListRow{}}
	if len(users) > pageSize {
		users = users[:pageSize]
		rows.NextURL = moderationUsersPageURL(r.URL, offset+pageSize)
	}
	if offset > 0 {
		previous := offset - pageSize
		if previous < 0 {
			previous = 0
		}
		rows.PreviousURL = moderationUsersPageURL(r.URL, previous)
	}
	for _, user := range users {
		status := "active"
		if user.Suspended {
			status = "disabled"
		} else if !user.Verified {
			status = "pending_verification"
		}
		rows.Users = append(rows.Users, moderationUserListRow{Username: user.Username, Email: maskModerationEmail(user.Email), Status: status, URL: r.URL.Path + "/" + url.PathEscape(user.ID)})
	}
	var body strings.Builder
	if err := moderationUsersListTemplate.Execute(&body, rows); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "User moderation", Body: template.HTML(body.String())}, http.StatusOK)
}

func moderationUsersPageURL(current *url.URL, offset int) string {
	values := current.Query()
	values.Set("offset", strconv.Itoa(offset))
	return current.Path + "?" + values.Encode()
}

func maskModerationEmail(email string) string {
	parts := strings.SplitN(strings.TrimSpace(email), "@", 2)
	if len(parts) != 2 {
		return ""
	}
	local := []rune(parts[0])
	domain := strings.Split(parts[1], ".")
	if len(local) > 0 {
		if len(local) == 1 {
			parts[0] = string(local[0]) + "***"
		} else {
			parts[0] = string(local[0]) + "***" + string(local[len(local)-1])
		}
	}
	if len(domain) > 0 && domain[0] != "" {
		domain[0] = string([]rune(domain[0])[0]) + "***"
	}
	return parts[0] + "@" + strings.Join(domain, ".")
}

func (a *App) adminModerationUserPage(w http.ResponseWriter, r *http.Request) {
	session, _, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if !strings.HasSuffix(r.URL.Path, "/sessions/revoke") {
			a.adminModerationUserPageAction(w, r)
			return
		}
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
			return
		}
		if err := a.revokeModerationUserSessions(r.Context(), r.PathValue("id")); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				http.NotFound(w, r)
				return
			}
			a.internalError(w, r, err)
			return
		}
		_, admin, _ := a.currentAdmin(r)
		a.recordAudit(r, audit.Entry{Event: "user.sessions_revoked", Category: "users", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"user_id": r.PathValue("id")}, Result: "success"})
		http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/sessions/revoke"), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	detail, err := a.moderationUserDetail(r, r.PathValue("id"))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		a.internalError(w, r, err)
		return
	}
	csrf := ""
	if cookie, err := r.Cookie(csrfCookieName); err == nil {
		if current, _, ok := a.currentAdmin(r); ok && service.CSRFMatches(cookie.Value, current.CSRFHash) {
			csrf = cookie.Value
		}
	}
	lastLogin := "Not recorded"
	if detail.LastLogin != nil {
		lastLogin = detail.LastLogin.UTC().Format(time.RFC3339)
	}
	data := moderationUserPageData{Email: detail.Email, Bio: detail.Bio, AvatarURL: detail.AvatarURL, Status: detail.Status, TwoFactor: detail.TwoFactor, LastLogin: lastLogin, Sessions: detail.Sessions, Logins: detail.LoginEvents, Requests: detail.APIRequests, Message: r.URL.Query().Get("message"), CSRF: csrf, RevokeAction: r.URL.Path + "/sessions/revoke", PasswordResetAction: r.URL.Path + "/password-reset", MFAAction: r.URL.Path + "/2fa/disable", DisableAction: r.URL.Path + "/disable", EnableAction: r.URL.Path + "/enable", DeleteAction: r.URL.Path, CanResetPassword: detail.Status != "pending_verification", CanDisable: detail.Status == "active" || detail.Status == "pending_verification", CanEnable: detail.Status == "disabled"}
	data.User = store.User{Username: detail.Username, DisplayName: detail.DisplayName, Role: detail.Role}
	var body strings.Builder
	if err := moderationUserDetailTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "User moderation", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) adminModerationUserPageAction(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
		return
	}
	userID := r.PathValue("id")
	if strings.HasSuffix(r.URL.Path, "/password-reset") {
		reason := strings.TrimSpace(r.FormValue("reason"))
		if utf8.RuneCountInString(reason) < 10 || utf8.RuneCountInString(reason) > 500 {
			http.Error(w, "Enter a reason between 10 and 500 characters.", http.StatusUnprocessableEntity)
			return
		}
		if err := a.sendModerationPasswordReset(r, userID); err != nil {
			switch {
			case errors.Is(err, sql.ErrNoRows):
				http.NotFound(w, r)
			case errors.Is(err, errModerationUserEmailNotVerified):
				http.Error(w, "The user does not have a verified email address.", http.StatusConflict)
			case errors.Is(err, errModerationEmailUnavailable):
				http.Error(w, "Outbound email is not configured.", http.StatusServiceUnavailable)
			default:
				a.internalError(w, r, err)
			}
			return
		}
		a.recordAudit(r, audit.Entry{Event: "user.password_reset_sent", Category: "users", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"user_id": userID}, Details: map[string]any{"reason": reason}, Result: "success"})
		http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/password-reset")+"?message="+url.QueryEscape("Password reset link sent to the user."), http.StatusSeeOther)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/disable") || strings.HasSuffix(r.URL.Path, "/enable") {
		_, err := a.Store.UserByID(r.Context(), userID)
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		disabled := strings.HasSuffix(r.URL.Path, "/disable")
		pendingDeletion, err := a.moderationDeletionPending(r.Context(), userID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if pendingDeletion && !disabled {
			http.Error(w, "A scheduled deletion cannot be cancelled here.", http.StatusConflict)
			return
		}
		if err := a.Store.SetUserSuspended(r.Context(), userID, disabled); err != nil {
			a.internalError(w, r, err)
			return
		}
		event, message := "user.enabled", "The account is enabled."
		if disabled {
			count, err := a.revokeModerationUserSessionsCount(r.Context(), userID)
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			event, message = "user.disabled", "The account is disabled and its active sessions were revoked."
			a.recordAudit(r, audit.Entry{Event: event, Category: "users", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"user_id": userID}, Details: map[string]any{"revoked_sessions": count}, Result: "success"})
		} else {
			a.recordAudit(r, audit.Entry{Event: event, Category: "users", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"user_id": userID}, Result: "success"})
		}
		detailPath := strings.TrimSuffix(r.URL.Path, "/disable")
		detailPath = strings.TrimSuffix(detailPath, "/enable")
		http.Redirect(w, r, detailPath+"?message="+url.QueryEscape(message), http.StatusSeeOther)
		return
	}
	if r.FormValue("username") == "" || utf8.RuneCountInString(strings.TrimSpace(r.FormValue("reason"))) < 10 || utf8.RuneCountInString(strings.TrimSpace(r.FormValue("reason"))) > 500 {
		http.Error(w, "Enter the exact username and a reason between 10 and 500 characters.", http.StatusUnprocessableEntity)
		return
	}
	if err := a.ensureModerationDeletionSchema(r.Context()); err != nil {
		a.internalError(w, r, err)
		return
	}
	now := time.Now().UTC()
	purgeAfter := now.Add(30 * 24 * time.Hour)
	err := a.Store.Write(r.Context(), store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		var username string
		if err := tx.QueryRowContext(ctx, a.Store.Bind(`SELECT username FROM users WHERE id = ?`), userID).Scan(&username); err != nil {
			return err
		}
		if r.FormValue("username") != username {
			return errModerationUsernameMismatch
		}
		if _, err := tx.ExecContext(ctx, a.Store.Bind(`UPDATE users SET suspended = 1, updated_at = ? WHERE id = ?`), now, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, a.Store.Bind(`DELETE FROM user_sessions WHERE user_id = ?`), userID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, a.Store.Bind(`INSERT INTO user_moderation_deletions (user_id, requested_by, reason, requested_at, purge_after) VALUES (?, ?, ?, ?, ?) ON CONFLICT (user_id) DO NOTHING`), userID, admin.Username, strings.TrimSpace(r.FormValue("reason")), now, purgeAfter)
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if errors.Is(err, errModerationUsernameMismatch) {
		http.Error(w, "The username confirmation does not match.", http.StatusUnprocessableEntity)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "user.deletion_scheduled", Category: "users", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"user_id": userID}, Details: map[string]any{"reason": strings.TrimSpace(r.FormValue("reason")), "purge_after": purgeAfter.Format(time.RFC3339)}, Result: "success"})
	http.Redirect(w, r, r.URL.Path+"?message="+url.QueryEscape("Deletion scheduled for "+purgeAfter.Format(time.RFC3339)+"."), http.StatusSeeOther)
}

func (a *App) adminModerationUserPasswordResetAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, true)
	if !ok {
		return
	}
	var input struct {
		Reason string `json:"reason"`
	}
	decoder := newRequestJSONDecoder(http.MaxBytesReader(w, r.Body, 8192))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid password reset request is required.")
		return
	}
	reason := strings.TrimSpace(input.Reason)
	if utf8.RuneCountInString(reason) < 10 || utf8.RuneCountInString(reason) > 500 {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Provide a reason between 10 and 500 characters.")
		return
	}
	if err := a.sendModerationPasswordReset(r, r.PathValue("id")); err != nil {
		switch {
		case errors.Is(err, sql.ErrNoRows):
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "The user was not found.")
		case errors.Is(err, errModerationUserEmailNotVerified):
			writeAPIError(w, http.StatusConflict, "EMAIL_NOT_VERIFIED", "The user does not have a verified email address.")
		case errors.Is(err, errModerationEmailUnavailable):
			writeAPIError(w, http.StatusServiceUnavailable, "EMAIL_UNAVAILABLE", "Outbound email is not configured.")
		default:
			a.internalError(w, r, err)
		}
		return
	}
	a.recordAudit(r, audit.Entry{Event: "user.password_reset_sent", Category: "users", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"user_id": r.PathValue("id")}, Details: map[string]any{"reason": reason}, Result: "success"})
	writeJSON(w, http.StatusAccepted, map[string]any{"sent": true})
}

func (a *App) adminModerationUserAPI(w http.ResponseWriter, r *http.Request) {
	mutating := r.Method == http.MethodPatch || r.Method == http.MethodDelete
	admin, ok := a.adminAPIRequest(w, r, mutating)
	if !ok {
		return
	}
	userID := r.PathValue("id")
	switch r.Method {
	case http.MethodGet:
		detail, err := a.moderationUserDetail(r, userID)
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "The user was not found.")
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": detail})
	case http.MethodPatch:
		writeAPIError(w, http.StatusUnprocessableEntity, "UNSUPPORTED_UPDATE", "The user update fields are not defined by the server specification.")
	case http.MethodDelete:
		a.deleteModerationUserAPI(w, r, admin, userID)
	default:
		w.Header().Set("Allow", "GET, PATCH, DELETE")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}

func (a *App) deleteModerationUserAPI(w http.ResponseWriter, r *http.Request, admin store.Admin, userID string) {
	var input struct {
		Confirm  bool   `json:"confirm"`
		Username string `json:"username"`
		Reason   string `json:"reason"`
	}
	decoder := newRequestJSONDecoder(http.MaxBytesReader(w, r.Body, 8192))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid deletion request is required.")
		return
	}
	reason := strings.TrimSpace(input.Reason)
	if !input.Confirm || utf8.RuneCountInString(reason) < 10 || utf8.RuneCountInString(reason) > 500 {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Confirm the deletion and provide a 10 to 500 character reason.")
		return
	}
	if err := a.ensureModerationDeletionSchema(r.Context()); err != nil {
		a.internalError(w, r, err)
		return
	}
	now := time.Now().UTC()
	purgeAfter := now.Add(30 * 24 * time.Hour)
	var username string
	err := a.Store.Write(r.Context(), store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		if err := tx.QueryRowContext(ctx, a.Store.Bind(`SELECT username FROM users WHERE id = ?`), userID).Scan(&username); err != nil {
			return err
		}
		if input.Username != username {
			return errModerationUsernameMismatch
		}
		result, err := tx.ExecContext(ctx, a.Store.Bind(`UPDATE users SET suspended = 1, updated_at = ? WHERE id = ?`), now, userID)
		if err != nil {
			return err
		}
		if err := requireOneModerationRow(result); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, a.Store.Bind(`DELETE FROM user_sessions WHERE user_id = ?`), userID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, a.Store.Bind(`INSERT INTO user_moderation_deletions (user_id, requested_by, reason, requested_at, purge_after) VALUES (?, ?, ?, ?, ?) ON CONFLICT (user_id) DO NOTHING`), userID, admin.Username, reason, now, purgeAfter)
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "The user was not found.")
		return
	}
	if err != nil {
		if errors.Is(err, errModerationUsernameMismatch) {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "The username confirmation does not match.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	if err := a.Store.Read(r.Context(), store.UsersOwner, func(ctx context.Context, database store.ReadOnlyDatabase) error {
		return database.QueryRowContext(ctx, a.Store.Bind(`SELECT purge_after FROM user_moderation_deletions WHERE user_id = ?`), userID).Scan(&purgeAfter)
	}); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "user.deletion_scheduled", Category: "users", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"user_id": userID}, Details: map[string]any{"reason": reason, "purge_after": purgeAfter.UTC().Format(time.RFC3339)}, Result: "success"})
	writeJSON(w, http.StatusAccepted, map[string]any{"id": userID, "status": "pending_deletion", "purge_after": purgeAfter.UTC().Format(time.RFC3339)})
}

func (a *App) ensureModerationDeletionSchema(ctx context.Context) error {
	return a.Store.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, a.Store.Bind(`CREATE TABLE IF NOT EXISTS user_moderation_deletions (user_id TEXT PRIMARY KEY, requested_by TEXT NOT NULL, reason TEXT NOT NULL, requested_at TIMESTAMP NOT NULL, purge_after TIMESTAMP NOT NULL)`))
		return err
	})
}

func (a *App) moderationDeletionPending(ctx context.Context, userID string) (bool, error) {
	if err := a.ensureModerationDeletionSchema(ctx); err != nil {
		return false, err
	}
	var count int
	err := a.Store.Read(ctx, store.UsersOwner, func(ctx context.Context, database store.ReadOnlyDatabase) error {
		return database.QueryRowContext(ctx, a.Store.Bind(`SELECT COUNT(*) FROM user_moderation_deletions WHERE user_id = ?`), userID).Scan(&count)
	})
	return count > 0, err
}

func (a *App) cleanupUserModerationActivity(ctx context.Context) error {
	if err := a.ensureUserActivitySchema(ctx); err != nil {
		return err
	}
	return a.Store.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		if _, err := tx.ExecContext(ctx, a.Store.Bind(`DELETE FROM user_activity WHERE event_type IN ('login_success', 'login_failure') AND occurred_at < ?`), time.Now().UTC().Add(-90*24*time.Hour)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, a.Store.Bind(`DELETE FROM user_activity WHERE event_type = 'api_request' AND occurred_at < ?`), time.Now().UTC().AddDate(-13, 0, 0))
		return err
	})
}

func (a *App) adminModerationUserStateAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, true)
	if !ok {
		return
	}
	if r.ContentLength > 0 {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "This operation does not accept a request body.")
		return
	}
	userID := r.PathValue("id")
	if _, err := a.Store.UserByID(r.Context(), userID); errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "The user was not found.")
		return
	} else if err != nil {
		a.internalError(w, r, err)
		return
	}
	disabled := strings.HasSuffix(r.URL.Path, "/disable")
	pendingDeletion, err := a.moderationDeletionPending(r.Context(), userID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if pendingDeletion && !disabled {
		writeAPIError(w, http.StatusConflict, "DELETION_PENDING", "A scheduled deletion cannot be cancelled here.")
		return
	}
	if err := a.Store.SetUserSuspended(r.Context(), userID, disabled); err != nil {
		a.internalError(w, r, err)
		return
	}
	status := "active"
	if disabled {
		status = "disabled"
	} else {
		user, err := a.Store.UserByID(r.Context(), userID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if !user.Verified {
			status = "pending_verification"
		}
	}
	event := "user.enabled"
	if disabled {
		event = "user.disabled"
	}
	a.recordAudit(r, audit.Entry{Event: event, Category: "users", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"user_id": userID}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]string{"id": userID, "status": status})
}

func (a *App) adminModerationUserSessionsRevokeAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, true)
	if !ok {
		return
	}
	count, err := a.revokeModerationUserSessionsCount(r.Context(), r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "The user was not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "user.sessions_revoked", Category: "users", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"user_id": r.PathValue("id")}, Details: map[string]any{"count": count}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]int{"revoked": count})
}

func (a *App) revokeModerationUserSessions(ctx context.Context, userID string) error {
	_, err := a.revokeModerationUserSessionsCount(ctx, userID)
	return err
}

func (a *App) revokeModerationUserSessionsCount(ctx context.Context, userID string) (int, error) {
	var count int
	err := a.Store.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		var exists int
		if err := tx.QueryRowContext(ctx, a.Store.Bind(`SELECT 1 FROM users WHERE id = ?`), userID).Scan(&exists); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, a.Store.Bind(`DELETE FROM user_sessions WHERE user_id = ?`), userID)
		if err != nil {
			return err
		}
		removed, err := result.RowsAffected()
		count = int(removed)
		return err
	})
	return count, err
}

func requireOneModerationRow(result sql.Result) error {
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return sql.ErrNoRows
	}
	return nil
}
