package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/webappsgo/usenexus/src/importer"
	nameutil "github.com/webappsgo/usenexus/src/name"
)

var importGroupPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+_-]*(\.[A-Za-z0-9][A-Za-z0-9+_-]*)*$`)

func (s *Store) ImportGroup(ctx context.Context, item importer.Group) (bool, error) {
	if !importGroupPattern.MatchString(item.Name) || len(item.Name) > 255 || len(item.Description) > 500 || item.High < 0 || item.Low < 0 || item.Low > item.High+1 {
		return false, errors.New("imported group has invalid name or description")
	}
	if _, err := s.GroupByName(ctx, item.Name); err == nil {
		return false, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	group := Group{
		Name: item.Name, Description: item.Description, Visibility: item.Visibility,
		Posting: item.Posting, Moderated: item.Moderated, ReplyTo: item.ReplyTo,
		RetentionDays: item.RetentionDays, MaxMessageBytes: item.MaxMessageBytes,
		AllowedMIMETypes: append([]string(nil), item.AllowedMIMETypes...),
		WelcomeTemplate:  item.WelcomeTemplate, GoodbyeTemplate: item.GoodbyeTemplate,
		AutoresponseTemplate: item.AutoresponseTemplate, AnnouncementOnly: item.AnnouncementOnly,
		HeaderPrefix: item.HeaderPrefix, FooterText: item.FooterText,
		DefaultDeliveryMode: "realtime", NonMemberPolicy: "hold", Peering: true,
	}
	if group.Visibility == "" {
		group.Visibility = "public"
	}
	if group.Posting == "" {
		group.Posting = "open"
	}
	if err := s.CreateGroup(ctx, group); err != nil {
		if _, lookupErr := s.GroupByName(ctx, item.Name); lookupErr == nil {
			return false, nil
		}
		return false, err
	}
	if item.High > 0 || item.Low > 0 {
		if err := s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
			_, err := tx.ExecContext(ctx, s.Bind(`UPDATE groups SET high_water = ?, low_water = ? WHERE name = ?`), item.High, item.Low, item.Name)
			return err
		}); err != nil {
			return false, fmt.Errorf("set imported group article water marks: %w", err)
		}
	}
	return true, nil
}

func (s *Store) ImportPeer(ctx context.Context, item importer.Peer) (bool, error) {
	peers, err := s.ListPeers(ctx)
	if err != nil {
		return false, fmt.Errorf("list existing peers: %w", err)
	}
	for _, peer := range peers {
		if strings.EqualFold(peer.Hostname, item.Hostname) && peer.Port == item.Port && peer.Direction == item.Direction {
			return false, nil
		}
	}
	_, err = s.CreatePeer(ctx, Peer{Hostname: item.Hostname, Port: item.Port, TLS: item.TLS, Direction: item.Direction, Wildmat: item.Wildmat, Enabled: true})
	if err != nil {
		return false, fmt.Errorf("create imported peer: %w", err)
	}
	return true, nil
}

func (s *Store) ImportMember(ctx context.Context, item importer.Member) (bool, error) {
	address, err := mail.ParseAddress(strings.TrimSpace(item.Email))
	if err != nil || strings.ContainsAny(address.Address, "\r\n\x00") {
		return false, errors.New("imported member address is invalid")
	}
	email := strings.ToLower(address.Address)
	group, err := s.GroupByName(ctx, item.Group)
	if err != nil {
		return false, fmt.Errorf("look up imported member group: %w", err)
	}
	mode := strings.TrimSpace(item.DeliveryMode)
	if mode == "" {
		mode = "realtime"
	}
	if mode != "realtime" && mode != "digest" && mode != "announcement" {
		return false, errors.New("imported member delivery mode is invalid")
	}
	user, err := s.UserByEmail(ctx, email)
	if errors.Is(err, sql.ErrNoRows) {
		user, err = s.createImportedUser(ctx, email)
	}
	if err != nil {
		return false, fmt.Errorf("prepare imported member account: %w", err)
	}
	subscriptionID := uuid.NewString()
	var inserted bool
	if err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		result, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO subscriptions (id, user_id, group_id, delivery_mode, tag_preferences, confirmed, membership_status) VALUES (?, ?, ?, ?, '[]', 1, 'active') ON CONFLICT (user_id, group_id) DO NOTHING`), subscriptionID, user.ID, group.ID, mode)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		inserted = count == 1
		return nil
	}); err != nil {
		return false, fmt.Errorf("import member subscription: %w", err)
	}
	return inserted, nil
}

func (s *Store) createImportedUser(ctx context.Context, email string) (User, error) {
	local, _, _ := strings.Cut(email, "@")
	username := nameutil.Normalize(local)
	if !nameutil.ValidSlug(username) {
		digest := sha256.Sum256([]byte(email))
		username = "member-" + fmt.Sprintf("%x", digest[:6])
	}
	if len(username) > 32 {
		username = username[:32]
	}
	if _, err := s.UserByUsername(ctx, username); err == nil {
		digest := sha256.Sum256([]byte(email))
		suffix := "-" + fmt.Sprintf("%x", digest[:4])
		username = strings.TrimRight(username[:min(len(username), 39-len(suffix))], "-") + suffix
	} else if !errors.Is(err, sql.ErrNoRows) {
		return User{}, err
	}
	if !nameutil.ValidSlug(username) {
		return User{}, errors.New("could not derive an available member username")
	}
	id, err := newID()
	if err != nil {
		return User{}, err
	}
	user := User{ID: id, Username: username, Email: email, NotificationEmail: email, Timezone: "UTC", Role: "user", Verified: true, PasswordHash: ""}
	if err := s.CreateUser(ctx, user); err != nil {
		if existing, lookupErr := s.UserByEmail(ctx, email); lookupErr == nil {
			return existing, nil
		}
		return User{}, err
	}
	return s.UserByID(ctx, id)
}

func (s *Store) ImportArticle(ctx context.Context, item importer.Article, spoolRoot string) (bool, error) {
	if len(item.Raw) == 0 || len(item.Raw) > importer.MaxArticleBytes || strings.TrimSpace(item.MessageID) == "" || !importGroupPattern.MatchString(item.Group) || !filepath.IsAbs(spoolRoot) {
		return false, errors.New("imported article is incomplete or exceeds the article size limit")
	}
	message, err := mail.ReadMessage(strings.NewReader(string(item.Raw)))
	if err != nil {
		return false, fmt.Errorf("parse imported article: %w", err)
	}
	if message.Header.Get("Message-Id") != item.MessageID || message.Header.Get("From") == "" || message.Header.Get("Subject") == "" {
		return false, errors.New("imported article metadata does not match its headers")
	}
	if _, err := s.GroupByName(ctx, item.Group); err != nil {
		return false, fmt.Errorf("look up imported article group: %w", err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(item.MessageID)))
	directory := filepath.Join(spoolRoot, digest[:2], digest[2:4])
	if err := os.MkdirAll(directory, 0700); err != nil {
		return false, fmt.Errorf("create imported article spool: %w", err)
	}
	path := filepath.Join(directory, digest)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		exists, lookupErr := s.importArticleExists(ctx, item.MessageID)
		if lookupErr == nil && exists {
			return false, nil
		}
		return false, errors.New("article spool already contains data with no matching stored article")
	}
	if err != nil {
		return false, fmt.Errorf("create imported article spool file: %w", err)
	}
	if _, err := io.Copy(file, bytes.NewReader(item.Raw)); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return false, fmt.Errorf("write imported article spool file: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return false, fmt.Errorf("sync imported article spool file: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return false, fmt.Errorf("close imported article spool file: %w", err)
	}
	date := item.Date.UTC()
	if date.IsZero() {
		date = time.Now().UTC()
	}
	var inserted bool
	err = s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		result, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO article_message_ids (message_id) VALUES (?) ON CONFLICT (message_id) DO NOTHING`), item.MessageID)
		if err != nil {
			return err
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if rows == 0 {
			return nil
		}
		inserted = true
		if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO articles (message_id, subject, sender, body_path, headers, origin, state, created_at) VALUES (?, ?, ?, ?, ?, 'import', 'active', ?)`), item.MessageID, item.Subject, item.From, path, string(item.Raw), date); err != nil {
			return err
		}
		var groupID string
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT id FROM groups WHERE name = ?`), item.Group).Scan(&groupID); err != nil {
			return err
		}
		var number int64
		if err := tx.QueryRowContext(ctx, s.Bind(`UPDATE groups SET high_water = high_water + 1 WHERE id = ? RETURNING high_water`), groupID).Scan(&number); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO group_articles (group_id, message_id, article_number) VALUES (?, ?, ?)`), groupID, item.MessageID, number); err != nil {
			return err
		}
		return nil
	})
	if err != nil || !inserted {
		_ = os.Remove(path)
		if err != nil {
			return false, fmt.Errorf("store imported article: %w", err)
		}
		return false, nil
	}
	return true, nil
}

func (s *Store) importArticleExists(ctx context.Context, messageID string) (bool, error) {
	var exists bool
	err := s.Read(ctx, ServerOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, s.Bind(`SELECT EXISTS (SELECT 1 FROM articles WHERE message_id = ?)`), messageID).Scan(&exists)
	})
	return exists, err
}
