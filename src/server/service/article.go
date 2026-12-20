package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/server/peering"
	"github.com/webappsgo/usenexus/src/server/store"
)

const MaxArticleBytes = 1 << 20
const MaxEmailBytes = 10 << 20

var ErrStalePeerArticle = errors.New("peer article is older than the configured age limit")
var ErrRejectedArticle = errors.New("article rejected by validation or posting policy")

func rejectArticle(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrRejectedArticle, fmt.Sprintf(format, args...))
}

var messageIDPattern = regexp.MustCompile("^<[[:alnum:]!#$%&'*+\\-/=?^_`{|}~.]+@[[:alnum:].-]+>$")

type ArticleService struct {
	Store            *store.Store
	SpoolDir         string
	MaxEmailBytes    int
	ServerPath       string
	WebhookAppURL    string
	ProjectVersion   string
	PeerMaxAge       time.Duration
	OnModerationHeld func(context.Context, ModerationNotice) error
}

type ModerationNotice struct {
	ID, GroupID, GroupName, MessageID, Subject, Sender, Excerpt string
}

type IngestResult struct {
	MessageID         string
	Duplicate         bool
	Held              bool
	Groups            []string
	ModerationNotices []ModerationNotice
}

func (s *ArticleService) Ingest(ctx context.Context, raw []byte, origin string) (IngestResult, error) {
	return s.IngestAs(ctx, raw, origin, "")
}

// IngestAs records the verified account that authenticated the article ingress.
func (s *ArticleService) IngestAs(ctx context.Context, raw []byte, origin, authorUserID string) (IngestResult, error) {
	if origin != "nntp" && origin != "email" {
		authorUserID = ""
	}
	return s.ingest(ctx, raw, origin, "", "", authorUserID)
}

// IngestPeer applies the configured peer group filter and local peering policy.
func (s *ArticleService) IngestPeer(ctx context.Context, raw []byte, peer store.Peer) (IngestResult, error) {
	return s.ingest(ctx, raw, "peer", peer.Wildmat, peer.ID, "")
}

func (s *ArticleService) ingest(ctx context.Context, raw []byte, origin, peerFilter, sourcePeerID, authorUserID string) (IngestResult, error) {
	maxBytes := s.MaxBytesForOrigin(origin)
	if len(raw) == 0 || len(raw) > maxBytes {
		return IngestResult{}, rejectArticle("article size must be between 1 and %d bytes", maxBytes)
	}
	message, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		return IngestResult{}, fmt.Errorf("%w: parse article headers: %v", ErrRejectedArticle, err)
	}
	if pathComponent := strings.TrimSpace(s.ServerPath); pathComponent != "" {
		articlePath := message.Header.Get("Path")
		if origin == "peer" && hasPathComponent(articlePath, pathComponent) {
			return IngestResult{}, rejectArticle("peer article path contains this server")
		}
		if articlePath == "" {
			articlePath = "not-for-mail"
		}
		raw, err = prependHeader(raw, "Path", pathComponent+"!"+articlePath)
		if err != nil {
			return IngestResult{}, rejectArticle("update article Path header: %v", err)
		}
		message, err = mail.ReadMessage(strings.NewReader(string(raw)))
		if err != nil {
			return IngestResult{}, fmt.Errorf("%w: parse article headers after Path update: %v", ErrRejectedArticle, err)
		}
	}
	messageID := strings.TrimSpace(message.Header.Get("Message-Id"))
	if !messageIDPattern.MatchString(messageID) {
		return IngestResult{}, rejectArticle("article requires a valid Message-ID header")
	}
	from := strings.TrimSpace(message.Header.Get("From"))
	if from == "" {
		return IngestResult{}, rejectArticle("article requires a From header")
	}
	parsedFrom, err := mail.ParseAddress(from)
	if err != nil {
		return IngestResult{}, rejectArticle("article From header is invalid")
	}
	groupNames := splitGroups(message.Header.Get("Newsgroups"))
	if origin == "peer" {
		filtered := groupNames[:0]
		for _, groupName := range groupNames {
			if peering.MatchWildmat(peerFilter, groupName) {
				filtered = append(filtered, groupName)
			}
		}
		groupNames = filtered
		if len(groupNames) == 0 {
			return IngestResult{}, rejectArticle("article does not match peer group filter")
		}
	}
	if len(groupNames) == 0 || len(groupNames) > 20 {
		return IngestResult{}, rejectArticle("article requires between one and twenty Newsgroups")
	}
	if strings.TrimSpace(message.Header.Get("Subject")) == "" {
		return IngestResult{}, rejectArticle("article requires a Subject header")
	}
	date := time.Now().UTC()
	if value := message.Header.Get("Date"); value != "" {
		parsed, parseErr := mail.ParseDate(value)
		if parseErr != nil {
			return IngestResult{}, rejectArticle("article Date header is invalid")
		}
		date = parsed.UTC()
	}
	if origin == "peer" && s.PeerMaxAge > 0 && date.Before(time.Now().UTC().Add(-s.PeerMaxAge)) {
		return IngestResult{}, ErrStalePeerArticle
	}
	if origin == "peer" {
		controlFields := strings.Fields(message.Header.Get("Control"))
		if len(controlFields) > 0 {
			controlType := strings.ToLower(controlFields[0])
			if controlType == "newgroup" || controlType == "rmgroup" || controlType == "checkgroups" {
				if s.Store == nil {
					return IngestResult{}, errors.New("peer control message store is unavailable")
				}
				_, duplicate, err := s.Store.HoldPeerControlMessage(ctx, store.PeerControlMessage{
					MessageID: messageID, PeerID: sourcePeerID, ControlType: controlType,
					ControlValue: strings.Join(controlFields[1:], " "), Article: string(raw),
				})
				if err != nil {
					return IngestResult{}, err
				}
				return IngestResult{MessageID: messageID, Duplicate: duplicate}, nil
			}
		}
	}
	if origin != "nntp" && origin != "email" && origin != "peer" {
		return IngestResult{}, rejectArticle("article origin is invalid")
	}
	bodyPath, created, err := s.writeSpool(messageID, raw)
	if err != nil {
		return IngestResult{}, err
	}
	result, err := s.insert(ctx, messageID, strings.TrimSpace(message.Header.Get("Subject")), from, parsedFrom.Address, date, origin, bodyPath, string(raw), groupNames, sourcePeerID, authorUserID)
	if err != nil {
		if created {
			_ = os.Remove(bodyPath)
		}
		return IngestResult{}, err
	}
	if result.Duplicate && created {
		_ = os.Remove(bodyPath)
	}
	return result, nil
}

func hasPathComponent(pathValue, component string) bool {
	for _, part := range strings.Split(pathValue, "!") {
		if strings.EqualFold(strings.TrimSpace(part), component) {
			return true
		}
	}
	return false
}

func prependHeader(raw []byte, name, value string) ([]byte, error) {
	separator := []byte("\r\n\r\n")
	newline := []byte("\r\n")
	index := bytes.Index(raw, separator)
	if index < 0 {
		separator = []byte("\n\n")
		newline = []byte("\n")
		index = bytes.Index(raw, separator)
	}
	if index < 0 {
		return nil, errors.New("article headers are not terminated")
	}
	updated := make([]byte, 0, len(raw)+len(name)+len(value)+len(newline))
	updated = append(updated, raw[:index]...)
	updated = append(updated, newline...)
	updated = append(updated, name...)
	updated = append(updated, ": "...)
	updated = append(updated, value...)
	updated = append(updated, raw[index:]...)
	return updated, nil
}

// MaxBytesForOrigin returns the configured limit for one ingestion path.
func (s *ArticleService) MaxBytesForOrigin(origin string) int {
	if origin == "email" {
		if s.MaxEmailBytes > 0 {
			return s.MaxEmailBytes
		}
		return MaxEmailBytes
	}
	return MaxArticleBytes
}

func (s *ArticleService) writeSpool(messageID string, raw []byte) (bodyPath string, created bool, resultErr error) {
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(messageID)))
	directory := filepath.Join(s.SpoolDir, digest[:2], digest[2:4])
	if err := os.MkdirAll(directory, 0700); err != nil {
		return "", false, fmt.Errorf("create article spool directory: %w", err)
	}
	path := filepath.Join(directory, digest)
	if _, err := os.Stat(path); err == nil {
		return path, false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", false, fmt.Errorf("inspect article spool file: %w", err)
	}
	file, err := os.CreateTemp(directory, ".article-*")
	if err != nil {
		return "", false, fmt.Errorf("create article spool file: %w", err)
	}
	temporary := file.Name()
	defer func() {
		if err := os.Remove(temporary); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove temporary article spool file: %w", err))
		}
	}()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return "", false, fmt.Errorf("secure article spool file: %w", err)
	}
	if _, err := io.Copy(file, bytes.NewReader(raw)); err != nil {
		_ = file.Close()
		return "", false, fmt.Errorf("write article spool file: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return "", false, fmt.Errorf("sync article spool file: %w", err)
	}
	if err := file.Close(); err != nil {
		return "", false, fmt.Errorf("close article spool file: %w", err)
	}
	if err := os.Rename(temporary, path); err != nil {
		if _, statErr := os.Stat(path); statErr == nil {
			return path, false, nil
		}
		return "", false, fmt.Errorf("publish article spool file: %w", err)
	}
	return path, true, nil
}

func (s *ArticleService) insert(ctx context.Context, messageID, subject, from, senderAddress string, date time.Time, origin, bodyPath, headers string, groupNames []string, sourcePeerID, authorUserID string) (IngestResult, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	result := IngestResult{MessageID: messageID, Groups: groupNames}
	err := s.Store.Write(queryCtx, store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		insertID := s.Store.Bind(`INSERT INTO article_message_ids (message_id) VALUES (?) ON CONFLICT (message_id) DO NOTHING`)
		inserted, err := tx.ExecContext(ctx, insertID, messageID)
		if err != nil {
			return fmt.Errorf("record Message-ID: %w", err)
		}
		changed, err := inserted.RowsAffected()
		if err != nil {
			return fmt.Errorf("check Message-ID history: %w", err)
		}
		if changed == 0 {
			result.Duplicate = true
			return nil
		}
		articleQuery := s.Store.Bind(`INSERT INTO articles (message_id, subject, sender, body_path, headers, origin, state, created_at, author_user_id) VALUES (?, ?, ?, ?, ?, ?, 'held', ?, ?)`)
		if _, err := tx.ExecContext(ctx, articleQuery, messageID, subject, from, bodyPath, headers, origin, date, authorUserID); err != nil {
			return fmt.Errorf("store article metadata: %w", err)
		}
		feedableGroups := make([]string, 0, len(groupNames))
		publishedGroups := make([]string, 0, len(groupNames))
		heldGroups := 0
		for _, groupName := range groupNames {
			var groupID, postingPolicy, nonMemberPolicy, allowedMIMETypes string
			var moderated, peeringEnabled, emergencyModeration, announcementOnly int
			var maxMessageBytes int64
			groupQuery := s.Store.Bind(`SELECT id, posting_policy, non_member_policy, moderated, peering_enabled, emergency_moderation, announcement_only, max_message_bytes, allowed_mime_types FROM groups WHERE name = ? AND visibility = 'public'`)
			if err := tx.QueryRowContext(ctx, groupQuery, groupName).Scan(&groupID, &postingPolicy, &nonMemberPolicy, &moderated, &peeringEnabled, &emergencyModeration, &announcementOnly, &maxMessageBytes, &allowedMIMETypes); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return rejectArticle("newsgroup %q is unavailable", groupName)
				}
				return fmt.Errorf("look up newsgroup %q: %w", groupName, err)
			}
			if origin == "peer" && peeringEnabled == 0 {
				continue
			}
			if maxMessageBytes > 0 && int64(len(headers)) > maxMessageBytes {
				return rejectArticle("article exceeds the message size limit for group %q", groupName)
			}
			if allowedMIMETypes != "" && allowedMIMETypes != "[]" {
				var allowed []string
				if err := json.Unmarshal([]byte(allowedMIMETypes), &allowed); err != nil {
					return fmt.Errorf("read MIME policy for group %q: %w", groupName, err)
				}
				mediaType := "text/plain"
				message, parseErr := mail.ReadMessage(strings.NewReader(headers))
				if parseErr != nil {
					return fmt.Errorf("read article MIME headers for group %q: %w", groupName, parseErr)
				}
				if value := message.Header.Get("Content-Type"); value != "" {
					var err error
					mediaType, _, err = mime.ParseMediaType(value)
					if err != nil {
						return rejectArticle("article MIME type is invalid for group %q", groupName)
					}
				}
				accepted := false
				for _, candidate := range allowed {
					if candidate == mediaType || strings.HasSuffix(candidate, "/*") && strings.HasPrefix(mediaType, strings.TrimSuffix(candidate, "*")) {
						accepted = true
						break
					}
				}
				if !accepted {
					return rejectArticle("article MIME type %q is not permitted in group %q", mediaType, groupName)
				}
			}
			trustedSubscriber := false
			if origin == "nntp" && authorUserID != "" {
				trustedSubscriber, err = s.Store.IsConfirmedSubscriber(ctx, authorUserID, groupID)
				if err != nil {
					return fmt.Errorf("check posting account membership: %w", err)
				}
			}
			trustedAddress := false
			if origin != "peer" && authorUserID != "" {
				trustedAddress, err = s.Store.IsVerifiedAccountEmail(ctx, authorUserID, senderAddress)
				if err != nil {
					return fmt.Errorf("check authenticated sender address: %w", err)
				}
			}
			senderAction := ""
			if !trustedSubscriber {
				patterns := make(map[string][]string)
				rows, err := tx.QueryContext(ctx, s.Store.Bind(`SELECT sender_pattern, action FROM group_sender_rules WHERE group_id = ?`), groupID)
				if err != nil {
					return fmt.Errorf("load posting sender overrides: %w", err)
				}
				for rows.Next() {
					var pattern, action string
					if err := rows.Scan(&pattern, &action); err != nil {
						_ = rows.Close()
						return fmt.Errorf("read posting sender override: %w", err)
					}
					patterns[action] = append(patterns[action], pattern)
				}
				if err := rows.Err(); err != nil {
					_ = rows.Close()
					return fmt.Errorf("iterate posting sender overrides: %w", err)
				}
				if err := rows.Close(); err != nil {
					return fmt.Errorf("close posting sender overrides: %w", err)
				}
				senderAction, err = store.MatchGroupSenderAction(patterns, senderAddress)
				if err != nil {
					return err
				}
				if senderAction == "accept" && !trustedAddress {
					senderAction = ""
				}
			}
			if !trustedSubscriber && senderAction == "" {
				senderAction = nonMemberPolicy
			}
			if announcementOnly != 0 {
				moderator := false
				if authorUserID != "" {
					moderator, err = s.Store.IsGroupModerator(ctx, authorUserID, groupID)
					if err != nil {
						return fmt.Errorf("check announcement-only posting role: %w", err)
					}
				}
				if !moderator {
					return rejectArticle("only group moderators may post to announcement-only group %q", groupName)
				}
				if senderAction == "" {
					senderAction = "accept"
				}
			}
			if emergencyModeration != 0 {
				senderAction = "hold"
			}
			if senderAction == "reject" {
				return rejectArticle("sender is not permitted to post to group %q", groupName)
			}
			if senderAction == "discard" {
				continue
			}
			requiresReview := emergencyModeration != 0 || senderAction == "hold" || (!trustedSubscriber && senderAction != "accept" && (postingPolicy != "open" || moderated != 0))
			if requiresReview {
				reason := "Group posting policy requires moderator review."
				if emergencyModeration != 0 {
					reason = "Emergency moderation requires moderator review."
				} else if senderAction == "hold" {
					reason = "Sender override requires moderator review."
				}
				moderationID := fmt.Sprintf("%x", sha256.Sum256([]byte(groupID+"\x00"+messageID)))
				if _, err := tx.ExecContext(ctx, s.Store.Bind(`INSERT INTO moderation_queue (id, group_id, message_id, status, reason) VALUES (?, ?, ?, 'pending', ?)`), moderationID, groupID, messageID, reason); err != nil {
					return fmt.Errorf("queue article for moderation in %q: %w", groupName, err)
				}
				_, body, _ := strings.Cut(string(headers), "\r\n\r\n")
				if body == string(headers) {
					_, body, _ = strings.Cut(string(headers), "\n\n")
				}
				excerpt := strings.TrimSpace(body)
				if len(excerpt) > 400 {
					excerpt = excerpt[:400]
				}
				result.ModerationNotices = append(result.ModerationNotices, ModerationNotice{ID: moderationID, GroupID: groupID, GroupName: groupName, MessageID: messageID, Subject: subject, Sender: from, Excerpt: excerpt})
				heldGroups++
				continue
			}
			var number int64
			if err := tx.QueryRowContext(ctx, s.Store.Bind(`UPDATE groups SET high_water = high_water + 1 WHERE id = ? RETURNING high_water`), groupID).Scan(&number); err != nil {
				return fmt.Errorf("allocate article number: %w", err)
			}
			if _, err := tx.ExecContext(ctx, s.Store.Bind(`INSERT INTO group_articles (group_id, message_id, article_number) VALUES (?, ?, ?)`), groupID, messageID, number); err != nil {
				return fmt.Errorf("link article to newsgroup: %w", err)
			}
			if _, err := tx.ExecContext(ctx, s.Store.Bind(`INSERT INTO article_delivery_fanout (message_id, group_id) VALUES (?, ?)`), messageID, groupID); err != nil {
				return fmt.Errorf("schedule subscriber fanout for %q: %w", groupName, err)
			}
			if peeringEnabled != 0 {
				feedableGroups = append(feedableGroups, groupName)
			}
			publishedGroups = append(publishedGroups, groupName)
		}
		if len(publishedGroups) > 0 {
			if _, err := tx.ExecContext(ctx, s.Store.Bind(`UPDATE articles SET state = 'active' WHERE message_id = ?`), messageID); err != nil {
				return fmt.Errorf("activate article: %w", err)
			}
		}
		result.Held = heldGroups > 0
		if heldGroups > 0 || len(publishedGroups) > 0 {
			eventTime := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
			projectVersion := s.ProjectVersion
			if projectVersion == "" {
				projectVersion = "devel"
			}
			queueArticleEvent := func(event string, groups []string, outcome string) error {
				payload, err := json.Marshal(map[string]any{
					"role": "server", "event": event, "subject": subject,
					"body":     fmt.Sprintf("Article %s was %s in %s.", messageID, outcome, strings.Join(groups, ", ")),
					"severity": "info", "timestamp": eventTime, "project_name": "usenexus",
					"project_version": projectVersion, "app_url": s.WebhookAppURL,
				})
				if err != nil {
					return fmt.Errorf("encode article webhook summary: %w", err)
				}
				return s.Store.EnqueueWebhookEventTx(ctx, tx, event, payload)
			}
			if heldGroups > 0 {
				heldNames := make([]string, 0, heldGroups)
				for _, groupName := range groupNames {
					var exists int
					if err := tx.QueryRowContext(ctx, s.Store.Bind(`SELECT COUNT(*) FROM moderation_queue m JOIN groups g ON g.id = m.group_id WHERE m.message_id = ? AND g.name = ? AND m.status = 'pending'`), messageID, groupName).Scan(&exists); err != nil {
						return fmt.Errorf("check held article group for webhook: %w", err)
					}
					if exists > 0 {
						heldNames = append(heldNames, groupName)
					}
				}
				if err := queueArticleEvent("article.held", heldNames, "held for moderation"); err != nil {
					return err
				}
			}
			if len(publishedGroups) > 0 {
				if err := queueArticleEvent("article.posted", publishedGroups, "published"); err != nil {
					return err
				}
			}
		}
		if origin == "peer" {
			var linked int
			if err := tx.QueryRowContext(ctx, s.Store.Bind(`SELECT COUNT(*) FROM group_articles WHERE message_id = ?`), messageID).Scan(&linked); err != nil {
				return fmt.Errorf("count peer article group links: %w", err)
			}
			var pending int
			if err := tx.QueryRowContext(ctx, s.Store.Bind(`SELECT COUNT(*) FROM moderation_queue WHERE message_id = ? AND status = 'pending'`), messageID).Scan(&pending); err != nil {
				return fmt.Errorf("count held peer article groups: %w", err)
			}
			if linked == 0 && pending == 0 {
				return errors.New("article matches no group accepting peer feeds")
			}
			result.Groups = feedableGroups
		}
		peerRows, err := tx.QueryContext(ctx, s.Store.Bind(`SELECT id, wildmat FROM peers WHERE enabled = 1 AND direction IN ('out', 'both')`))
		if err != nil {
			return fmt.Errorf("list peers for outbound feed: %w", err)
		}
		outboundPeers := make([]struct{ id, wildmat string }, 0)
		for peerRows.Next() {
			var peerID, wildmat string
			if err := peerRows.Scan(&peerID, &wildmat); err != nil {
				return errors.Join(fmt.Errorf("read outbound peer: %w", err), peerRows.Close())
			}
			outboundPeers = append(outboundPeers, struct{ id, wildmat string }{peerID, wildmat})
		}
		if err := peerRows.Err(); err != nil {
			return errors.Join(fmt.Errorf("iterate outbound peers: %w", err), peerRows.Close())
		}
		if err := peerRows.Close(); err != nil {
			return fmt.Errorf("close outbound peer rows: %w", err)
		}
		for _, peer := range outboundPeers {
			if peer.id == sourcePeerID {
				continue
			}
			matched := false
			for _, groupName := range feedableGroups {
				if peering.MatchWildmat(peer.wildmat, groupName) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			queueID := peer.id + ":" + messageID
			if _, err := tx.ExecContext(ctx, s.Store.Bind(`INSERT INTO peer_outbound_deliveries (id, peer_id, message_id) VALUES (?, ?, ?) ON CONFLICT (peer_id, message_id) DO NOTHING`), queueID, peer.id, messageID); err != nil {
				return fmt.Errorf("queue peer article delivery: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return IngestResult{}, fmt.Errorf("store article transaction: %w", err)
	}
	if !result.Duplicate && s.OnModerationHeld != nil {
		for _, notice := range result.ModerationNotices {
			if err := s.OnModerationHeld(queryCtx, notice); err != nil {
				return result, fmt.Errorf("article stored; moderation notification for %s remains undelivered: %w", notice.MessageID, err)
			}
		}
	}
	if !result.Duplicate {
		if _, err := s.Store.ProcessArticleFanout(queryCtx, len(groupNames)); err != nil {
			return result, fmt.Errorf("article stored; subscriber fanout remains queued: %w", err)
		}
	}
	return result, nil
}

func splitGroups(value string) []string {
	seen := make(map[string]struct{})
	groups := make([]string, 0)
	for _, candidate := range strings.Split(value, ",") {
		name := strings.TrimSpace(candidate)
		if name == "" || strings.ContainsAny(name, " \t\r\n") {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		groups = append(groups, name)
	}
	return groups
}
