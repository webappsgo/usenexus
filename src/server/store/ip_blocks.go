package store

import (
	"context"
	"database/sql"
	"time"
)

// BlockType distinguishes temporary, extended and permanent IP blocks.
type BlockType string

const (
	// BlockTypeTemporary expires automatically after its configured duration.
	BlockTypeTemporary BlockType = "temporary"
	// BlockTypeExtended covers repeated or credential-stuffing offenses.
	BlockTypeExtended BlockType = "extended"
	// BlockTypePermanent remains until an administrator removes it.
	BlockTypePermanent BlockType = "permanent"
)

// IPBlock is a persisted manual or automatic address/range block.
type IPBlock struct {
	IP           string     `json:"ip"`
	CIDR         string     `json:"cidr,omitempty"`
	Type         BlockType  `json:"type"`
	Reason       string     `json:"reason"`
	BlockedAt    time.Time  `json:"blocked_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	OffenseCount int        `json:"offense_count"`
	AutoBlocked  bool       `json:"auto_blocked"`
	BlockedBy    string     `json:"blocked_by,omitempty"`
	ReleasedAt   *time.Time `json:"released_at,omitempty"`
}

// AdminAlertRecipients returns Server Admin accounts with an email address.
func (s *Store) AdminAlertRecipients(ctx context.Context) ([]Admin, error) {
	recipients := []Admin{}
	err := s.Read(ctx, UsersOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		rows, err := db.QueryContext(ctx, s.Bind(`SELECT id, username, email FROM admins ORDER BY id`))
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var recipient Admin
			if err := rows.Scan(&recipient.ID, &recipient.Username, &recipient.Email); err != nil {
				return err
			}
			if recipient.Email != "" {
				recipients = append(recipients, recipient)
			}
		}
		return rows.Err()
	})
	return recipients, err
}

// ListIPBlocks returns blocks ordered by creation time, optionally including expired records.
func (s *Store) ListIPBlocks(ctx context.Context, includeExpired bool) ([]IPBlock, error) {
	query := `SELECT ip, cidr, type, reason, blocked_at, expires_at, offense_count, auto_blocked, blocked_by, released_at FROM ip_blocks`
	query += ` ORDER BY blocked_at DESC, ip`
	blocks := []IPBlock{}
	err := s.Read(ctx, ServerOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		rows, err := db.QueryContext(ctx, s.Bind(query))
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			block, err := scanIPBlock(rows)
			if err != nil {
				return err
			}
			if includeExpired || block.ReleasedAt == nil && (block.ExpiresAt == nil || block.ExpiresAt.After(time.Now().UTC())) {
				blocks = append(blocks, block)
			}
		}
		return rows.Err()
	})
	return blocks, err
}

// GetIPBlock returns the stored block for a canonical address or prefix key.
func (s *Store) GetIPBlock(ctx context.Context, ip string) (IPBlock, error) {
	var block IPBlock
	err := s.Read(ctx, ServerOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		var err error
		block, err = scanIPBlock(db.QueryRowContext(ctx, s.Bind(`SELECT ip, cidr, type, reason, blocked_at, expires_at, offense_count, auto_blocked, blocked_by, released_at FROM ip_blocks WHERE ip = ?`), ip))
		return err
	})
	return block, err
}

// SaveIPBlock inserts or replaces a block record.
func (s *Store) SaveIPBlock(ctx context.Context, block IPBlock) error {
	var expires any
	if block.ExpiresAt != nil {
		expires = block.ExpiresAt.UTC().Format(time.RFC3339Nano)
	}
	var released any
	if block.ReleasedAt != nil {
		released = block.ReleasedAt.UTC().Format(time.RFC3339Nano)
	}
	values := []any{block.IP, block.CIDR, string(block.Type), block.Reason, block.BlockedAt.UTC().Format(time.RFC3339Nano), expires, block.OffenseCount, block.AutoBlocked, block.BlockedBy, released}
	query := `INSERT INTO ip_blocks (ip, cidr, type, reason, blocked_at, expires_at, offense_count, auto_blocked, blocked_by, released_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(ip) DO UPDATE SET cidr=excluded.cidr, type=excluded.type, reason=excluded.reason, blocked_at=excluded.blocked_at, expires_at=excluded.expires_at, offense_count=excluded.offense_count, auto_blocked=excluded.auto_blocked, blocked_by=excluded.blocked_by, released_at=excluded.released_at`
	switch s.driver {
	case "mysql":
		query = `INSERT INTO ip_blocks (ip, cidr, type, reason, blocked_at, expires_at, offense_count, auto_blocked, blocked_by, released_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE cidr=VALUES(cidr), type=VALUES(type), reason=VALUES(reason), blocked_at=VALUES(blocked_at), expires_at=VALUES(expires_at), offense_count=VALUES(offense_count), auto_blocked=VALUES(auto_blocked), blocked_by=VALUES(blocked_by), released_at=VALUES(released_at)`
	case "sqlserver":
		query = `MERGE ip_blocks WITH (HOLDLOCK) AS target USING (SELECT ? AS ip, ? AS cidr, ? AS type, ? AS reason, ? AS blocked_at, ? AS expires_at, ? AS offense_count, ? AS auto_blocked, ? AS blocked_by, ? AS released_at) AS source ON target.ip = source.ip WHEN MATCHED THEN UPDATE SET cidr=source.cidr, type=source.type, reason=source.reason, blocked_at=source.blocked_at, expires_at=source.expires_at, offense_count=source.offense_count, auto_blocked=source.auto_blocked, blocked_by=source.blocked_by, released_at=source.released_at WHEN NOT MATCHED THEN INSERT (ip, cidr, type, reason, blocked_at, expires_at, offense_count, auto_blocked, blocked_by, released_at) VALUES (source.ip, source.cidr, source.type, source.reason, source.blocked_at, source.expires_at, source.offense_count, source.auto_blocked, source.blocked_by, source.released_at);`
	}
	_, err := s.execWriteServer(ctx, s.Bind(query), values...)
	return err
}

// DeleteIPBlock releases one block record and reports whether it was active.
func (s *Store) DeleteIPBlock(ctx context.Context, ip string) (bool, error) {
	result, err := s.execWriteServer(ctx, s.Bind(`UPDATE ip_blocks SET released_at = ? WHERE ip = ? AND released_at IS NULL`), time.Now().UTC().Format(time.RFC3339Nano), ip)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count > 0, err
}

// PurgeExpiredIPBlocks removes expired block history records.
func (s *Store) PurgeExpiredIPBlocks(ctx context.Context) (int64, error) {
	result, err := s.execWriteServer(ctx, s.Bind(`DELETE FROM ip_blocks WHERE expires_at IS NOT NULL AND expires_at <= ? AND released_at IS NULL`), time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// CleanupIPBlockHistory releases expired entries and removes released or expired history older than retention.
func (s *Store) CleanupIPBlockHistory(ctx context.Context, now time.Time, retention time.Duration) error {
	now = now.UTC()
	cutoff := now.Add(-retention).Format(time.RFC3339Nano)
	_, err := s.execWriteServer(ctx, s.Bind(`DELETE FROM ip_blocks WHERE (released_at IS NOT NULL AND released_at <= ?) OR (expires_at IS NOT NULL AND expires_at <= ?)`), cutoff, cutoff)
	return err
}

type ipBlockRow interface {
	Scan(...any) error
}

func scanIPBlock(row ipBlockRow) (IPBlock, error) {
	var block IPBlock
	var blockedAt string
	var expiresAt sql.NullString
	var releasedAt sql.NullString
	var autoBlocked bool
	err := row.Scan(&block.IP, &block.CIDR, &block.Type, &block.Reason, &blockedAt, &expiresAt, &block.OffenseCount, &autoBlocked, &block.BlockedBy, &releasedAt)
	if err != nil {
		return IPBlock{}, err
	}
	block.BlockedAt, err = time.Parse(time.RFC3339Nano, blockedAt)
	if err != nil {
		return IPBlock{}, err
	}
	if expiresAt.Valid {
		parsed, err := time.Parse(time.RFC3339Nano, expiresAt.String)
		if err != nil {
			return IPBlock{}, err
		}
		block.ExpiresAt = &parsed
	}
	block.AutoBlocked = autoBlocked
	if releasedAt.Valid {
		parsed, err := time.Parse(time.RFC3339Nano, releasedAt.String)
		if err != nil {
			return IPBlock{}, err
		}
		block.ReleasedAt = &parsed
	}
	return block, nil
}
