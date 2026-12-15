package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	nameutil "github.com/webappsgo/usenexus/src/name"
)

var orgSlugPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

type Organization struct {
	ID                string    `json:"id"`
	Slug              string    `json:"slug"`
	Name              string    `json:"name"`
	Description       string    `json:"description"`
	Website           string    `json:"website,omitempty"`
	Location          string    `json:"location,omitempty"`
	Visibility        string    `json:"visibility"`
	DefaultMemberRole string    `json:"default_member_role"`
	Require2FA        bool      `json:"require_2fa"`
	MemberCount       int       `json:"member_count"`
	YourRole          string    `json:"your_role,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
}

type OrganizationMember struct {
	UserID            string    `json:"user_id"`
	Username          string    `json:"username"`
	DisplayName       string    `json:"display_name,omitempty"`
	Role              string    `json:"role"`
	ProfileVisibility string    `json:"profile_visibility"`
	JoinedAt          time.Time `json:"joined_at"`
}

type OrganizationPreferences struct {
	OrgID                 string `json:"org_id"`
	ShowMembers           bool   `json:"show_members"`
	ShowActivity          bool   `json:"show_activity"`
	NotifySecurity        bool   `json:"notify_security"`
	NotifyMemberJoined    bool   `json:"notify_member_joined"`
	NotifyMemberLeft      bool   `json:"notify_member_left"`
	NotifyRoleChanged     bool   `json:"notify_role_changed"`
	NotifyTokenActivity   bool   `json:"notify_token_activity"`
	NotifyActivitySummary bool   `json:"notify_activity_summary"`
	NotifyBilling         bool   `json:"notify_billing"`
	UseOwnerEmail         bool   `json:"-"`
	NotifyNewMember       bool   `json:"-"`
	NotifyMemberLeave     bool   `json:"-"`
	NotifyRoleChange      bool   `json:"-"`
}

type OrganizationEmail struct {
	OrgID            string    `json:"org_id"`
	Email            string    `json:"email"`
	VerifiedAt       time.Time `json:"verified_at,omitempty"`
	Verified         bool      `json:"verified"`
	PendingEmail     string    `json:"pending_email,omitempty"`
	PendingExpiresAt time.Time `json:"pending_expires_at,omitempty"`
}

func (s *Store) OrganizationEmailByID(ctx context.Context, orgID string) (OrganizationEmail, error) {
	_, err := s.execWriteUsers(ctx, s.Bind(`INSERT INTO org_emails (org_id) VALUES (?) ON CONFLICT (org_id) DO NOTHING`), orgID)
	if err != nil {
		return OrganizationEmail{}, fmt.Errorf("initialize organization email settings: %w", err)
	}
	var record OrganizationEmail
	var verifiedAt, pendingExpiresAt sql.NullTime
	err = s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT org_id, email, verified_at, pending_email, pending_expires_at FROM org_emails WHERE org_id = ?`), orgID).Scan(&record.OrgID, &record.Email, &verifiedAt, &record.PendingEmail, &pendingExpiresAt)
	if err != nil {
		return OrganizationEmail{}, fmt.Errorf("read organization email settings: %w", err)
	}
	if verifiedAt.Valid {
		record.Verified = true
		record.VerifiedAt = verifiedAt.Time
	}
	if pendingExpiresAt.Valid {
		record.PendingExpiresAt = pendingExpiresAt.Time
	}
	return record, nil
}

func (s *Store) RequestOrganizationEmail(ctx context.Context, orgID, email, tokenHash string, expiresAt time.Time) error {
	if orgID == "" || email == "" || tokenHash == "" || !expiresAt.After(time.Now()) {
		return errors.New("invalid organization email verification request")
	}
	_, err := s.execWriteUsers(ctx, s.Bind(`INSERT INTO org_emails (org_id, pending_email, pending_token_hash, pending_expires_at) VALUES (?, ?, ?, ?) ON CONFLICT (org_id) DO UPDATE SET pending_email = excluded.pending_email, pending_token_hash = excluded.pending_token_hash, pending_expires_at = excluded.pending_expires_at`), orgID, strings.ToLower(strings.TrimSpace(email)), tokenHash, expiresAt)
	if err != nil {
		return fmt.Errorf("save pending organization email: %w", err)
	}
	return nil
}

func (s *Store) ConfirmOrganizationEmail(ctx context.Context, orgID, tokenHash string, now time.Time) error {
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE org_emails SET email = pending_email, verified_at = ?, pending_email = '', pending_token_hash = '', pending_expires_at = NULL WHERE org_id = ? AND pending_token_hash = ? AND pending_expires_at > ?`), now, orgID, tokenHash, now)
	if err != nil {
		return fmt.Errorf("confirm organization email: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) OrganizationEmailVerificationValid(ctx context.Context, orgID, tokenHash string, now time.Time) bool {
	var found int
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT 1 FROM org_emails WHERE org_id = ? AND pending_token_hash = ? AND pending_expires_at > ?`), orgID, tokenHash, now).Scan(&found)
	return err == nil && found == 1
}

func (s *Store) ClearPendingOrganizationEmail(ctx context.Context, orgID, tokenHash string) error {
	_, err := s.execWriteUsers(ctx, s.Bind(`UPDATE org_emails SET pending_email = '', pending_token_hash = '', pending_expires_at = NULL WHERE org_id = ? AND pending_token_hash = ?`), orgID, tokenHash)
	if err != nil {
		return fmt.Errorf("clear pending organization email: %w", err)
	}
	return nil
}

func (s *Store) ClearOrganizationEmail(ctx context.Context, orgID string) error {
	_, err := s.execWriteUsers(ctx, s.Bind(`INSERT INTO org_emails (org_id) VALUES (?) ON CONFLICT (org_id) DO NOTHING`), orgID)
	if err != nil {
		return fmt.Errorf("initialize organization email settings: %w", err)
	}
	_, err = s.execWriteUsers(ctx, s.Bind(`UPDATE org_emails SET email = '', verified_at = NULL, pending_email = '', pending_token_hash = '', pending_expires_at = NULL WHERE org_id = ?`), orgID)
	if err != nil {
		return fmt.Errorf("clear organization email: %w", err)
	}
	return nil
}

func (s *Store) OrganizationPreferences(ctx context.Context, orgID string) (OrganizationPreferences, error) {
	var prefs OrganizationPreferences
	var showMembers, showActivity, security, joined, left, roleChanged, tokenActivity, summary, billing, useOwnerEmail, newMember, memberLeave, roleChange int
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT org_id, show_members, show_activity, notify_security, notify_member_joined, notify_member_left, notify_role_changed, notify_token_activity, notify_activity_summary, notify_billing, use_owner_email, notify_new_member, notify_member_leave, notify_role_change FROM org_preferences WHERE org_id = ?`), orgID).Scan(&prefs.OrgID, &showMembers, &showActivity, &security, &joined, &left, &roleChanged, &tokenActivity, &summary, &billing, &useOwnerEmail, &newMember, &memberLeave, &roleChange)
	if errors.Is(err, sql.ErrNoRows) {
		if _, err = s.execWriteUsers(ctx, s.Bind(`INSERT INTO org_preferences (org_id) VALUES (?) ON CONFLICT (org_id) DO NOTHING`), orgID); err != nil {
			return OrganizationPreferences{}, fmt.Errorf("initialize organization preferences: %w", err)
		}
		return s.OrganizationPreferences(ctx, orgID)
	}
	if err != nil {
		return OrganizationPreferences{}, fmt.Errorf("read organization preferences: %w", err)
	}
	prefs.ShowMembers = showMembers != 0
	prefs.ShowActivity = showActivity != 0
	prefs.NotifySecurity = security != 0
	prefs.NotifyMemberJoined = joined != 0
	prefs.NotifyMemberLeft = left != 0
	prefs.NotifyRoleChanged = roleChanged != 0
	prefs.NotifyTokenActivity = tokenActivity != 0
	prefs.NotifyActivitySummary = summary != 0
	prefs.NotifyBilling = billing != 0
	prefs.UseOwnerEmail = useOwnerEmail != 0
	prefs.NotifyNewMember = newMember != 0
	prefs.NotifyMemberLeave = memberLeave != 0
	prefs.NotifyRoleChange = roleChange != 0
	return prefs, nil
}

func (s *Store) UpdateOrganizationPreferences(ctx context.Context, prefs OrganizationPreferences) error {
	query := s.Bind(`INSERT INTO org_preferences (org_id, show_members, show_activity, notify_security, notify_member_joined, notify_member_left, notify_role_changed, notify_token_activity, notify_activity_summary, notify_billing) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?) ON CONFLICT (org_id) DO UPDATE SET show_members = excluded.show_members, show_activity = excluded.show_activity, notify_member_joined = excluded.notify_member_joined, notify_member_left = excluded.notify_member_left, notify_role_changed = excluded.notify_role_changed, notify_token_activity = excluded.notify_token_activity, notify_activity_summary = excluded.notify_activity_summary, notify_billing = excluded.notify_billing, updated_at = CURRENT_TIMESTAMP`)
	_, err := s.execWriteUsers(ctx, query, prefs.OrgID, boolInt(prefs.ShowMembers), boolInt(prefs.ShowActivity), boolInt(prefs.NotifyMemberJoined), boolInt(prefs.NotifyMemberLeft), boolInt(prefs.NotifyRoleChanged), boolInt(prefs.NotifyTokenActivity), boolInt(prefs.NotifyActivitySummary), boolInt(prefs.NotifyBilling))
	if err != nil {
		return fmt.Errorf("update organization preferences: %w", err)
	}
	return nil
}

func (s *Store) UpdateOrganizationNotificationPreferences(ctx context.Context, prefs OrganizationPreferences) error {
	if prefs.OrgID == "" {
		return errors.New("organization ID is required")
	}
	query := s.Bind(`INSERT INTO org_preferences (org_id, notify_security, notify_member_joined, notify_member_left, notify_role_changed, notify_token_activity, notify_activity_summary, notify_billing, use_owner_email, notify_new_member, notify_member_leave, notify_role_change) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (org_id) DO UPDATE SET notify_security = 1, notify_member_joined = excluded.notify_member_joined, notify_member_left = excluded.notify_member_left, notify_role_changed = excluded.notify_role_changed, notify_token_activity = excluded.notify_token_activity, notify_activity_summary = excluded.notify_activity_summary, notify_billing = excluded.notify_billing, use_owner_email = excluded.use_owner_email, notify_new_member = excluded.notify_new_member, notify_member_leave = excluded.notify_member_leave, notify_role_change = excluded.notify_role_change, updated_at = CURRENT_TIMESTAMP`)
	_, err := s.execWriteUsers(ctx, query, prefs.OrgID, boolInt(prefs.NotifyNewMember), boolInt(prefs.NotifyMemberLeave), boolInt(prefs.NotifyRoleChange), boolInt(prefs.NotifyTokenActivity), boolInt(prefs.NotifyActivitySummary), boolInt(prefs.NotifyBilling), boolInt(prefs.UseOwnerEmail), boolInt(prefs.NotifyNewMember), boolInt(prefs.NotifyMemberLeave), boolInt(prefs.NotifyRoleChange))
	if err != nil {
		return fmt.Errorf("update organization notification preferences: %w", err)
	}
	return nil
}

func validOrgSlug(slug string) bool {
	slug = nameutil.Normalize(slug)
	return nameutil.ValidSlug(slug) && orgSlugPattern.MatchString(slug)
}

func (s *Store) CreateOrganization(ctx context.Context, org Organization, ownerID string) (Organization, error) {
	return s.createOrganization(ctx, org, ownerID, "")
}

func (s *Store) CreateOrganizationWithInvite(ctx context.Context, org Organization, ownerID, tokenHash string) (Organization, error) {
	if tokenHash == "" {
		return Organization{}, errors.New("organization creation invite is invalid")
	}
	return s.createOrganization(ctx, org, ownerID, tokenHash)
}

func (s *Store) createOrganization(ctx context.Context, org Organization, ownerID, inviteHash string) (Organization, error) {
	org.Slug = nameutil.Normalize(org.Slug)
	org.Name = strings.TrimSpace(org.Name)
	org.Description = strings.TrimSpace(org.Description)
	org.Website = strings.TrimSpace(org.Website)
	org.Location = strings.TrimSpace(org.Location)
	if !validOrgSlug(org.Slug) || org.Name == "" || len(org.Name) > 100 || len(org.Description) > 500 || len(org.Website) > 2048 || len(org.Location) > 200 || ownerID == "" {
		return Organization{}, errors.New("organization settings are invalid")
	}
	if org.Visibility == "" {
		org.Visibility = "public"
	}
	if org.Visibility != "public" && org.Visibility != "private" {
		return Organization{}, errors.New("organization visibility must be public or private")
	}
	if org.Website != "" {
		website, err := url.ParseRequestURI(org.Website)
		if err != nil || (website.Scheme != "http" && website.Scheme != "https") || website.Host == "" {
			return Organization{}, errors.New("organization website must be an HTTP or HTTPS URL")
		}
	}
	if org.DefaultMemberRole == "" {
		org.DefaultMemberRole = "member"
	}
	if org.DefaultMemberRole != "member" {
		return Organization{}, errors.New("organization default member role is invalid")
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return Organization{}, fmt.Errorf("begin organization creation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if inviteHash != "" {
		result, err := tx.ExecContext(ctx, s.Bind(`UPDATE org_creation_invites SET accepted_at = CURRENT_TIMESTAMP WHERE token_hash = ? AND expires_at > ? AND accepted_at IS NULL`), inviteHash, time.Now())
		if err != nil {
			return Organization{}, fmt.Errorf("redeem organization creation invite: %w", err)
		}
		if err := requireOneRow(result); err != nil {
			return Organization{}, errors.New("organization creation invite is invalid or expired")
		}
	}
	org.ID, err = newID()
	if err != nil {
		return Organization{}, fmt.Errorf("create organization ID: %w", err)
	}
	claimed, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO name_registry (name, owner_type, owner_id) VALUES (?, 'org', ?) ON CONFLICT (name) DO NOTHING`), org.Slug, org.ID)
	if err != nil || requireOneRow(claimed) != nil {
		return Organization{}, errors.New("organization settings are invalid")
	}
	query := s.Bind(`INSERT INTO organizations (id, name, display_name, description, website, location, visibility, owner_id, default_member_role, require_2fa, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if _, err := tx.ExecContext(ctx, query, org.ID, org.Slug, org.Name, org.Description, org.Website, org.Location, org.Visibility, ownerID, org.DefaultMemberRole, boolInt(org.Require2FA), ownerID); err != nil {
		return Organization{}, fmt.Errorf("create organization: %w", err)
	}
	ownerResult, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO org_members (org_id, user_id, role) SELECT ?, id, 'owner' FROM users WHERE id = ? AND verified = 1 AND suspended = 0`), org.ID, ownerID)
	if err != nil {
		return Organization{}, fmt.Errorf("add organization owner: %w", err)
	}
	if err := requireOneRow(ownerResult); err != nil {
		return Organization{}, errors.New("organization owner account is unavailable")
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO org_preferences (org_id) VALUES (?)`), org.ID); err != nil {
		return Organization{}, fmt.Errorf("initialize organization preferences: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Organization{}, fmt.Errorf("commit organization creation: %w", err)
	}
	org.YourRole = "owner"
	org.MemberCount = 1
	return org, nil
}

func (s *Store) CreateOrganizationCreationInvite(ctx context.Context, tokenHash, adminID string, expiresAt time.Time) error {
	if tokenHash == "" || adminID == "" || !expiresAt.After(time.Now()) {
		return errors.New("organization creation invite is invalid")
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`INSERT INTO org_creation_invites (token_hash, created_by, expires_at) SELECT ?, id, ? FROM admins WHERE id = ?`), tokenHash, expiresAt, adminID)
	if err != nil {
		return fmt.Errorf("create organization creation invite: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) OrganizationBySlug(ctx context.Context, slug, viewerID string, admin bool) (Organization, error) {
	var org Organization
	var require2FA int
	query := `SELECT o.id, o.name, o.display_name, o.description, o.website, o.location, o.visibility, o.default_member_role, o.require_2fa, o.created_at, COUNT(m.user_id), COALESCE((SELECT role FROM org_members WHERE org_id = o.id AND user_id = ?), '') FROM organizations o LEFT JOIN org_members m ON m.org_id = o.id WHERE LOWER(o.name) = LOWER(?) GROUP BY o.id, o.name, o.display_name, o.description, o.website, o.location, o.visibility, o.default_member_role, o.require_2fa, o.created_at`
	if err := s.usersRead().QueryRowContext(ctx, s.Bind(query), viewerID, strings.TrimSpace(slug)).Scan(&org.ID, &org.Slug, &org.Name, &org.Description, &org.Website, &org.Location, &org.Visibility, &org.DefaultMemberRole, &require2FA, &org.CreatedAt, &org.MemberCount, &org.YourRole); err != nil {
		return Organization{}, err
	}
	if org.Visibility != "public" && !admin && org.YourRole == "" {
		return Organization{}, sql.ErrNoRows
	}
	org.Require2FA = require2FA != 0
	return org, nil
}

func (s *Store) OrganizationByID(ctx context.Context, id string) (Organization, error) {
	var org Organization
	var require2FA int
	query := `SELECT o.id, o.name, o.display_name, o.description, o.website, o.location, o.visibility, o.default_member_role, o.require_2fa, o.created_at, COUNT(m.user_id), '' FROM organizations o LEFT JOIN org_members m ON m.org_id = o.id WHERE o.id = ? GROUP BY o.id, o.name, o.display_name, o.description, o.website, o.location, o.visibility, o.default_member_role, o.require_2fa, o.created_at`
	if err := s.usersRead().QueryRowContext(ctx, s.Bind(query), id).Scan(&org.ID, &org.Slug, &org.Name, &org.Description, &org.Website, &org.Location, &org.Visibility, &org.DefaultMemberRole, &require2FA, &org.CreatedAt, &org.MemberCount, &org.YourRole); err != nil {
		return Organization{}, err
	}
	org.Require2FA = require2FA != 0
	return org, nil
}

func (s *Store) ListOrganizations(ctx context.Context, viewerID string, admin bool) ([]Organization, error) {
	query := `SELECT o.id, o.name, o.display_name, o.description, o.website, o.location, o.visibility, o.default_member_role, o.require_2fa, o.created_at, COUNT(m.user_id), COALESCE((SELECT role FROM org_members WHERE org_id = o.id AND user_id = ?), '') FROM organizations o LEFT JOIN org_members m ON m.org_id = o.id WHERE (o.visibility = 'public' OR EXISTS (SELECT 1 FROM org_members mine WHERE mine.org_id = o.id AND mine.user_id = ?)) GROUP BY o.id, o.name, o.display_name, o.description, o.website, o.location, o.visibility, o.default_member_role, o.require_2fa, o.created_at ORDER BY o.name`
	if admin {
		query = `SELECT o.id, o.name, o.display_name, o.description, o.website, o.location, o.visibility, o.default_member_role, o.require_2fa, o.created_at, COUNT(m.user_id), COALESCE((SELECT role FROM org_members WHERE org_id = o.id AND user_id = ?), '') FROM organizations o LEFT JOIN org_members m ON m.org_id = o.id GROUP BY o.id, o.name, o.display_name, o.description, o.website, o.location, o.visibility, o.default_member_role, o.require_2fa, o.created_at ORDER BY o.name`
	}
	args := []any{viewerID, viewerID}
	if admin {
		args = []any{viewerID}
	}
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(query), args...)
	if err != nil {
		return nil, fmt.Errorf("list organizations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	orgs := make([]Organization, 0)
	for rows.Next() {
		var org Organization
		var require2FA int
		if err := rows.Scan(&org.ID, &org.Slug, &org.Name, &org.Description, &org.Website, &org.Location, &org.Visibility, &org.DefaultMemberRole, &require2FA, &org.CreatedAt, &org.MemberCount, &org.YourRole); err != nil {
			return nil, fmt.Errorf("read organization: %w", err)
		}
		org.Require2FA = require2FA != 0
		orgs = append(orgs, org)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate organizations: %w", err)
	}
	return orgs, nil
}

func (s *Store) OrganizationMembers(ctx context.Context, orgID string, publicOnly bool) ([]OrganizationMember, error) {
	query := `SELECT u.id, u.username, u.display_name, m.role, u.visibility, u.org_visibility, m.created_at FROM org_members m JOIN users u ON u.id = m.user_id WHERE m.org_id = ?`
	if publicOnly {
		query += ` AND u.visibility = 'public'`
	}
	query += ` ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, LOWER(u.username)`
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(query), orgID)
	if err != nil {
		return nil, fmt.Errorf("list organization members: %w", err)
	}
	defer func() { _ = rows.Close() }()
	members := make([]OrganizationMember, 0)
	for rows.Next() {
		var member OrganizationMember
		var visibility string
		var orgVisibility int
		if err := rows.Scan(&member.UserID, &member.Username, &member.DisplayName, &member.Role, &visibility, &orgVisibility, &member.JoinedAt); err != nil {
			return nil, fmt.Errorf("read organization member: %w", err)
		}
		if visibility == "private" {
			if orgVisibility != 0 {
				member.ProfileVisibility = "org_only"
			} else {
				member.ProfileVisibility = "hidden"
				member.DisplayName = ""
			}
		} else {
			member.ProfileVisibility = "public"
		}
		members = append(members, member)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate organization members: %w", err)
	}
	return members, nil
}

func (s *Store) AddOrganizationMember(ctx context.Context, orgID, userID, role string) error {
	if role != "member" && role != "admin" {
		return errors.New("organization member role is invalid")
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`INSERT INTO org_members (org_id, user_id, role) SELECT o.id, u.id, ? FROM organizations o JOIN users u ON u.id = ? WHERE o.id = ? AND u.verified = 1 AND u.suspended = 0`), role, userID, orgID)
	if err != nil {
		return fmt.Errorf("add organization member: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) UpdateOrganization(ctx context.Context, org Organization) error {
	org.Name = strings.TrimSpace(org.Name)
	org.Description = strings.TrimSpace(org.Description)
	org.Website = strings.TrimSpace(org.Website)
	org.Location = strings.TrimSpace(org.Location)
	if org.Name == "" || len(org.Name) > 100 || len(org.Description) > 500 || len(org.Website) > 2048 || len(org.Location) > 200 || (org.Visibility != "public" && org.Visibility != "private") || org.DefaultMemberRole != "member" {
		return errors.New("organization settings are invalid")
	}
	if org.Website != "" {
		website, err := url.ParseRequestURI(org.Website)
		if err != nil || (website.Scheme != "http" && website.Scheme != "https") || website.Host == "" {
			return errors.New("organization website must be an HTTP or HTTPS URL")
		}
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE organizations SET display_name = ?, description = ?, website = ?, location = ?, visibility = ?, default_member_role = ?, require_2fa = ? WHERE id = ?`), org.Name, org.Description, org.Website, org.Location, org.Visibility, org.DefaultMemberRole, boolInt(org.Require2FA), org.ID)
	if err != nil {
		return fmt.Errorf("update organization: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) SetOrganizationMemberRole(ctx context.Context, orgID, userID, role string) error {
	if role != "admin" && role != "member" {
		return errors.New("organization member role is invalid")
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE org_members SET role = ? WHERE org_id = ? AND user_id = ? AND role <> 'owner'`), role, orgID, userID)
	if err != nil {
		return fmt.Errorf("update organization member role: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) TransferOrganizationOwnership(ctx context.Context, orgID, currentOwnerID, newOwnerID string) error {
	if newOwnerID == "" || newOwnerID == currentOwnerID {
		return errors.New("new organization owner must be another member")
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin organization ownership transfer: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var exists int
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM org_members WHERE org_id = ? AND user_id = ? AND role <> 'owner'`), orgID, newOwnerID).Scan(&exists); err != nil {
		return fmt.Errorf("verify new organization owner: %w", err)
	}
	if exists != 1 {
		return errors.New("new organization owner must be a current member")
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE org_members SET role = 'admin' WHERE org_id = ? AND user_id = ? AND role = 'owner'`), orgID, currentOwnerID); err != nil {
		return fmt.Errorf("demote previous organization owner: %w", err)
	}
	result, err := tx.ExecContext(ctx, s.Bind(`UPDATE org_members SET role = 'owner' WHERE org_id = ? AND user_id = ? AND role <> 'owner'`), orgID, newOwnerID)
	if err != nil {
		return fmt.Errorf("promote new organization owner: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return err
	}
	result, err = tx.ExecContext(ctx, s.Bind(`UPDATE organizations SET owner_id = ? WHERE id = ? AND owner_id = ?`), newOwnerID, orgID, currentOwnerID)
	if err != nil {
		return fmt.Errorf("update organization owner: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) RemoveOrganizationMember(ctx context.Context, orgID, userID string) error {
	result, err := s.execWriteUsers(ctx, s.Bind(`DELETE FROM org_members WHERE org_id = ? AND user_id = ? AND role <> 'owner'`), orgID, userID)
	if err != nil {
		return fmt.Errorf("remove organization member: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) LeaveOrganization(ctx context.Context, orgID, userID string) error {
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var role string
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT role FROM org_members WHERE org_id = ? AND user_id = ?`), orgID, userID).Scan(&role); err != nil {
		return err
	}
	if role == "owner" {
		var owners int
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM org_members WHERE org_id = ? AND role = 'owner'`), orgID).Scan(&owners); err != nil {
			return err
		}
		if owners <= 1 {
			return errors.New("last organization owner cannot leave")
		}
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM org_members WHERE org_id = ? AND user_id = ?`), orgID, userID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) DeleteOrganization(ctx context.Context, orgID string) error {
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin organization deletion: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := s.execWriteServer(ctx, s.Bind(`UPDATE groups SET org_id = '' WHERE org_id = ?`), orgID); err != nil {
		return fmt.Errorf("detach organization groups: %w", err)
	}
	for _, table := range []string{"org_members", "org_preferences", "org_invites"} {
		if _, err := tx.ExecContext(ctx, s.Bind("DELETE FROM "+table+" WHERE org_id = ?"), orgID); err != nil {
			return fmt.Errorf("delete organization %s: %w", table, err)
		}
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM name_registry WHERE owner_type = 'org' AND owner_id = ?`), orgID); err != nil {
		return fmt.Errorf("release organization namespace name: %w", err)
	}
	result, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM organizations WHERE id = ?`), orgID)
	if err != nil {
		return fmt.Errorf("delete organization: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return err
	}
	return tx.Commit()
}
