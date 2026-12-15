package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/mail"
	"path"
	"strings"
)

var senderActions = []string{"hold", "accept", "reject", "discard"}

// ValidNonMemberPolicy reports whether a group non-member policy is supported.
func ValidNonMemberPolicy(policy string) bool {
	switch policy {
	case "hold", "reject", "discard", "accept":
		return true
	default:
		return false
	}
}

// loadGroupSenderRules loads the configured sender patterns for a group.
func (s *Store) loadGroupSenderRules(ctx context.Context, group *Group) error {
	rows, err := s.serverRead().QueryContext(ctx, s.Bind(`SELECT sender_pattern, action FROM group_sender_rules WHERE group_id = ? ORDER BY sender_pattern`), group.ID)
	if err != nil {
		return fmt.Errorf("load group sender rules: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var pattern, action string
		if err := rows.Scan(&pattern, &action); err != nil {
			return fmt.Errorf("read group sender rule: %w", err)
		}
		switch action {
		case "hold":
			group.HoldSenders = append(group.HoldSenders, pattern)
		case "accept":
			group.AcceptSenders = append(group.AcceptSenders, pattern)
		case "reject":
			group.RejectSenders = append(group.RejectSenders, pattern)
		case "discard":
			group.DiscardSenders = append(group.DiscardSenders, pattern)
		default:
			return fmt.Errorf("load group sender rules: unsupported action %q", action)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate group sender rules: %w", err)
	}
	return rows.Close()
}

// SaveGroupSenderRules atomically replaces a group's non-member sender overrides.
func (s *Store) SaveGroupSenderRules(ctx context.Context, groupID string, group Group) error {
	if strings.TrimSpace(groupID) == "" {
		return errors.New("group sender rules require a group ID")
	}
	if err := NormalizeGroupSenderRules(&group); err != nil {
		return err
	}
	tx, err := s.beginWrite(ctx, ServerOwner)
	if err != nil {
		return fmt.Errorf("begin sender rule update: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM group_sender_rules WHERE group_id = ?`), groupID); err != nil {
		return fmt.Errorf("clear group sender rules: %w", err)
	}
	for _, rules := range []struct {
		action   string
		patterns []string
	}{{"hold", group.HoldSenders}, {"accept", group.AcceptSenders}, {"reject", group.RejectSenders}, {"discard", group.DiscardSenders}} {
		for _, pattern := range rules.patterns {
			id, err := newID()
			if err != nil {
				return fmt.Errorf("generate sender rule ID: %w", err)
			}
			if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO group_sender_rules (id, group_id, sender_pattern, action) VALUES (?, ?, ?, ?)`), id, groupID, pattern, rules.action); err != nil {
				return fmt.Errorf("save group sender rule: %w", err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit sender rules: %w", err)
	}
	return nil
}

// NormalizeGroupSenderRules validates and canonicalizes the configured sender patterns.
func NormalizeGroupSenderRules(group *Group) error {
	sets := []struct {
		name     string
		patterns *[]string
	}{{"hold_senders", &group.HoldSenders}, {"accept_senders", &group.AcceptSenders}, {"reject_senders", &group.RejectSenders}, {"discard_senders", &group.DiscardSenders}}
	for _, set := range sets {
		if len(*set.patterns) > 100 {
			return fmt.Errorf("%s may contain at most 100 entries", set.name)
		}
		seen := make(map[string]struct{}, len(*set.patterns))
		cleaned := make([]string, 0, len(*set.patterns))
		for _, raw := range *set.patterns {
			pattern := strings.ToLower(strings.TrimSpace(raw))
			if pattern == "" {
				continue
			}
			if len(pattern) > 254 || strings.ContainsAny(pattern, " \t\r\n") || strings.Count(pattern, "@") != 1 {
				return fmt.Errorf("%s contains an invalid address pattern", set.name)
			}
			if _, err := path.Match(pattern, "sender@example.test"); err != nil {
				return fmt.Errorf("%s contains an invalid address pattern", set.name)
			}
			if !strings.ContainsAny(pattern, "*?[") {
				parsed, err := mail.ParseAddress(pattern)
				if err != nil || !strings.EqualFold(parsed.Address, pattern) {
					return fmt.Errorf("%s contains an invalid email address", set.name)
				}
			}
			if _, exists := seen[pattern]; exists {
				continue
			}
			seen[pattern] = struct{}{}
			cleaned = append(cleaned, pattern)
		}
		*set.patterns = cleaned
	}
	return nil
}

func matchSenderPattern(pattern, address string) (bool, error) {
	matched, err := path.Match(strings.ToLower(pattern), strings.ToLower(address))
	if err != nil {
		return false, err
	}
	return matched, nil
}

// IsConfirmedSubscriber reports whether a verified local account has confirmed membership.
func (s *Store) IsConfirmedSubscriber(ctx context.Context, userID, groupID string) (bool, error) {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(groupID) == "" {
		return false, nil
	}
	var exists int
	query := s.Bind(`SELECT EXISTS (SELECT 1 FROM subscriptions s JOIN users u ON u.id = s.user_id WHERE s.user_id = ? AND s.group_id = ? AND s.confirmed = 1 AND u.verified = 1 AND u.suspended = 0)`)
	err := s.usersRead().QueryRowContext(ctx, query, userID, groupID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check confirmed group subscriber: %w", err)
	}
	return exists != 0, nil
}

// IsVerifiedAccountEmail checks an authenticated account's verified address before it can use a sender allowlist.
func (s *Store) IsVerifiedAccountEmail(ctx context.Context, userID, address string) (bool, error) {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(address) == "" {
		return false, nil
	}
	var exists int
	query := s.Bind(`SELECT EXISTS (SELECT 1 FROM users WHERE id = ? AND LOWER(email) = LOWER(?) AND verified = 1 AND suspended = 0)`)
	err := s.usersRead().QueryRowContext(ctx, query, userID, strings.TrimSpace(address)).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("check authenticated sender address: %w", err)
	}
	return exists != 0, nil
}

// MatchGroupSenderAction applies sender overrides in their defined precedence order.
func MatchGroupSenderAction(patterns map[string][]string, address string) (string, error) {
	address = strings.ToLower(strings.TrimSpace(address))
	for _, action := range senderActions {
		for _, pattern := range patterns[action] {
			matched, err := matchSenderPattern(pattern, address)
			if err != nil {
				return "", fmt.Errorf("match sender override: %w", err)
			}
			if matched {
				return action, nil
			}
		}
	}
	return "", nil
}
