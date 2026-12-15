package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

type Avatar struct {
	OwnerType string `json:"owner_type"`
	OwnerID   string `json:"owner_id"`
	Type      string `json:"type"`
	Extension string `json:"-"`
}

func (s *Store) Avatar(ctx context.Context, ownerType, ownerID string) (Avatar, error) {
	if (ownerType != "user" && ownerType != "org") || strings.TrimSpace(ownerID) == "" {
		return Avatar{}, errors.New("avatar owner is invalid")
	}
	avatar := Avatar{OwnerType: ownerType, OwnerID: ownerID, Type: "gravatar"}
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT type, extension FROM avatars WHERE owner_type = ? AND owner_id = ?`), ownerType, ownerID).Scan(&avatar.Type, &avatar.Extension)
	if errors.Is(err, sql.ErrNoRows) {
		return avatar, nil
	}
	if err != nil {
		return Avatar{}, fmt.Errorf("read avatar settings: %w", err)
	}
	return avatar, nil
}

func (s *Store) SetAvatar(ctx context.Context, avatar Avatar) error {
	if (avatar.OwnerType != "user" && avatar.OwnerType != "org") || strings.TrimSpace(avatar.OwnerID) == "" {
		return errors.New("avatar owner is invalid")
	}
	if avatar.Type != "gravatar" && avatar.Type != "upload" {
		return errors.New("avatar type is invalid")
	}
	if avatar.Type == "gravatar" {
		avatar.Extension = ""
	} else if avatar.Extension != "png" {
		return errors.New("uploaded avatar format is invalid")
	}
	_, err := s.execWriteUsers(ctx, s.Bind(`INSERT INTO avatars(owner_type, owner_id, type, extension) VALUES (?, ?, ?, ?) ON CONFLICT(owner_type, owner_id) DO UPDATE SET type = excluded.type, extension = excluded.extension, updated_at = CURRENT_TIMESTAMP`), avatar.OwnerType, avatar.OwnerID, avatar.Type, avatar.Extension)
	if err != nil {
		return fmt.Errorf("save avatar settings: %w", err)
	}
	return nil
}
