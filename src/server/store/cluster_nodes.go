package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type ClusterNode struct {
	ID                        string          `json:"id"`
	DisplayName               string          `json:"display_name"`
	Hostname                  string          `json:"hostname"`
	IPAddress                 string          `json:"-"`
	PublicURL                 string          `json:"public_url"`
	Version                   string          `json:"version"`
	CommitHash                string          `json:"commit_hash"`
	Status                    string          `json:"status"`
	LastHeartbeat             time.Time       `json:"last_heartbeat"`
	JoinedAt                  time.Time       `json:"joined_at"`
	SystemInfo                json.RawMessage `json:"system_info"`
	InstallationSecretVersion int             `json:"installation_secret_version"`
	EncryptionKeyVersion      int             `json:"server_security_encryption_key_version"`
	CookieSigningKeyVersion   int             `json:"cookie_signing_key_version"`
	CSRFTokenSecretVersion    int             `json:"csrf_token_secret_version"`
	LearnedOriginsVersion     *time.Time      `json:"learned_origins_version"`
}

type ClusterJoinToken struct {
	ID           string
	TokenHash    string
	CreatedBy    string
	Hostname     string
	Label        string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	UsedAt       *time.Time
	UsedBy       string
	LockoutUntil *time.Time
}

func (s *Store) ClusterStateString(ctx context.Context, key string) (string, error) {
	var raw string
	if err := s.serverRead().QueryRowContext(ctx, s.Bind(`SELECT value FROM cluster_state WHERE key = ? AND node_id = ''`), key).Scan(&raw); err != nil {
		return "", err
	}
	var value string
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		return "", fmt.Errorf("decode cluster state %q: %w", key, err)
	}
	return value, nil
}

func (s *Store) SetClusterStateString(ctx context.Context, key, value string) error {
	if strings.TrimSpace(key) == "" {
		return errors.New("cluster state key is required")
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode cluster state %q: %w", key, err)
	}
	query := `INSERT INTO cluster_state (key, node_id, value, updated_at) VALUES (?, '', ?, ?) ON CONFLICT(key, node_id) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(query), key, string(encoded), time.Now().UTC())
		return err
	})
}

func (s *Store) DeleteClusterStateString(ctx context.Context, key string) error {
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM cluster_state WHERE key = ? AND node_id = ''`), key)
		return err
	})
}

func (s *Store) SaveClusterNode(ctx context.Context, node ClusterNode) error {
	if node.ID == "" || node.Hostname == "" {
		return errors.New("cluster node identity is incomplete")
	}
	if node.DisplayName == "" {
		node.DisplayName = node.Hostname
	}
	if len(node.SystemInfo) == 0 {
		node.SystemInfo = json.RawMessage(`{}`)
	}
	if !json.Valid(node.SystemInfo) {
		return errors.New("cluster node system information is invalid JSON")
	}
	if node.Status == "" {
		node.Status = "healthy"
	}
	if node.JoinedAt.IsZero() {
		node.JoinedAt = time.Now().UTC()
	}
	if node.LastHeartbeat.IsZero() {
		node.LastHeartbeat = time.Now().UTC()
	}
	query := `INSERT INTO cluster_nodes (id, display_name, hostname, ip_address, public_url, version, commit_hash, status, last_heartbeat, joined_at, system_info, installation_secret_version, server_security_encryption_key_version, cookie_signing_key_version, csrf_token_secret_version, learned_origins_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET display_name=excluded.display_name, hostname=excluded.hostname, ip_address=excluded.ip_address, public_url=excluded.public_url, version=excluded.version, commit_hash=excluded.commit_hash, status=excluded.status, last_heartbeat=excluded.last_heartbeat, system_info=excluded.system_info, installation_secret_version=excluded.installation_secret_version, server_security_encryption_key_version=excluded.server_security_encryption_key_version, cookie_signing_key_version=excluded.cookie_signing_key_version, csrf_token_secret_version=excluded.csrf_token_secret_version, learned_origins_version=excluded.learned_origins_version`
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(query), node.ID, node.DisplayName, node.Hostname, node.IPAddress, node.PublicURL, node.Version, node.CommitHash, node.Status, node.LastHeartbeat.UTC(), node.JoinedAt.UTC(), string(node.SystemInfo), node.InstallationSecretVersion, node.EncryptionKeyVersion, node.CookieSigningKeyVersion, node.CSRFTokenSecretVersion, node.LearnedOriginsVersion)
		return err
	})
}

func (s *Store) ClusterNode(ctx context.Context, id string) (ClusterNode, error) {
	var node ClusterNode
	var systemInfo string
	var learned sql.NullTime
	query := `SELECT id, display_name, hostname, ip_address, public_url, version, commit_hash, status, last_heartbeat, joined_at, system_info, installation_secret_version, server_security_encryption_key_version, cookie_signing_key_version, csrf_token_secret_version, learned_origins_version FROM cluster_nodes WHERE id = ?`
	err := s.serverRead().QueryRowContext(ctx, s.Bind(query), id).Scan(&node.ID, &node.DisplayName, &node.Hostname, &node.IPAddress, &node.PublicURL, &node.Version, &node.CommitHash, &node.Status, &node.LastHeartbeat, &node.JoinedAt, &systemInfo, &node.InstallationSecretVersion, &node.EncryptionKeyVersion, &node.CookieSigningKeyVersion, &node.CSRFTokenSecretVersion, &learned)
	if err != nil {
		return ClusterNode{}, err
	}
	node.SystemInfo = json.RawMessage(systemInfo)
	if learned.Valid {
		learnedAt := learned.Time.UTC()
		node.LearnedOriginsVersion = &learnedAt
	}
	return node, nil
}

func (s *Store) ClusterNodes(ctx context.Context) ([]ClusterNode, error) {
	query := `SELECT id, display_name, hostname, ip_address, public_url, version, commit_hash, status, last_heartbeat, joined_at, system_info, installation_secret_version, server_security_encryption_key_version, cookie_signing_key_version, csrf_token_secret_version, learned_origins_version FROM cluster_nodes ORDER BY id`
	rows, err := s.serverRead().QueryContext(ctx, s.Bind(query))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	nodes := make([]ClusterNode, 0)
	for rows.Next() {
		var node ClusterNode
		var systemInfo string
		var learned sql.NullTime
		if err := rows.Scan(&node.ID, &node.DisplayName, &node.Hostname, &node.IPAddress, &node.PublicURL, &node.Version, &node.CommitHash, &node.Status, &node.LastHeartbeat, &node.JoinedAt, &systemInfo, &node.InstallationSecretVersion, &node.EncryptionKeyVersion, &node.CookieSigningKeyVersion, &node.CSRFTokenSecretVersion, &learned); err != nil {
			return nil, err
		}
		node.SystemInfo = json.RawMessage(systemInfo)
		if learned.Valid {
			learnedAt := learned.Time.UTC()
			node.LearnedOriginsVersion = &learnedAt
		}
		nodes = append(nodes, node)
	}
	return nodes, rows.Err()
}

func (s *Store) DeleteClusterNode(ctx context.Context, id string) error {
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM cluster_nodes WHERE id = ?`), id)
		return err
	})
}

func (s *Store) CreateClusterJoinToken(ctx context.Context, token ClusterJoinToken) error {
	if token.ID == "" || token.TokenHash == "" || token.CreatedBy == "" || token.Hostname == "" || !token.ExpiresAt.After(token.CreatedAt) {
		return errors.New("cluster join token is invalid")
	}
	query := `INSERT INTO cluster_join_tokens (id, token_hash, created_by, hostname, label, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)`
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(query), token.ID, token.TokenHash, token.CreatedBy, strings.ToLower(token.Hostname), token.Label, token.CreatedAt.UTC(), token.ExpiresAt.UTC())
		return err
	})
}

func (s *Store) ConsumeClusterJoinToken(ctx context.Context, tokenHash, nodeID string, now time.Time) error {
	if tokenHash == "" || nodeID == "" {
		return errors.New("cluster join token is invalid")
	}
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		query := `UPDATE cluster_join_tokens SET used_at = ?, used_by = ?, lockout_until = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`
		result, err := tx.ExecContext(ctx, s.Bind(query), now.UTC(), nodeID, now.UTC().Add(90*24*time.Hour), tokenHash, now.UTC())
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return errors.New("cluster join token is expired, already used, or unknown")
		}
		return nil
	})
}

func (s *Store) RegisterClusterNodeWithToken(ctx context.Context, tokenHash string, node ClusterNode, now time.Time) error {
	if tokenHash == "" || node.ID == "" || node.Hostname == "" {
		return errors.New("cluster join request is incomplete")
	}
	if node.DisplayName == "" {
		node.DisplayName = node.Hostname
	}
	if len(node.SystemInfo) == 0 {
		node.SystemInfo = json.RawMessage(`{}`)
	}
	if !json.Valid(node.SystemInfo) {
		return errors.New("cluster node system information is invalid JSON")
	}
	node.Status = "healthy"
	node.JoinedAt = now.UTC()
	node.LastHeartbeat = now.UTC()
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		var duplicates int
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM cluster_nodes WHERE id = ? OR LOWER(hostname) = LOWER(?)`), node.ID, node.Hostname).Scan(&duplicates); err != nil {
			return err
		}
		if duplicates != 0 {
			return errors.New("cluster node ID or hostname is already registered")
		}
		query := `UPDATE cluster_join_tokens SET used_at = ?, used_by = ?, lockout_until = ? WHERE token_hash = ? AND LOWER(hostname) = LOWER(?) AND used_at IS NULL AND expires_at > ?`
		result, err := tx.ExecContext(ctx, s.Bind(query), now.UTC(), node.ID, now.UTC().Add(90*24*time.Hour), tokenHash, node.Hostname, now.UTC())
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return errors.New("cluster join token is expired, already used, or unknown")
		}
		upsert := `INSERT INTO cluster_nodes (id, display_name, hostname, ip_address, public_url, version, commit_hash, status, last_heartbeat, joined_at, system_info, installation_secret_version, server_security_encryption_key_version, cookie_signing_key_version, csrf_token_secret_version, learned_origins_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET display_name=excluded.display_name, hostname=excluded.hostname, ip_address=excluded.ip_address, public_url=excluded.public_url, version=excluded.version, commit_hash=excluded.commit_hash, status=excluded.status, last_heartbeat=excluded.last_heartbeat, system_info=excluded.system_info, installation_secret_version=excluded.installation_secret_version, server_security_encryption_key_version=excluded.server_security_encryption_key_version, cookie_signing_key_version=excluded.cookie_signing_key_version, csrf_token_secret_version=excluded.csrf_token_secret_version, learned_origins_version=excluded.learned_origins_version`
		_, err = tx.ExecContext(ctx, s.Bind(upsert), node.ID, node.DisplayName, node.Hostname, node.IPAddress, node.PublicURL, node.Version, node.CommitHash, node.Status, node.LastHeartbeat, node.JoinedAt, string(node.SystemInfo), node.InstallationSecretVersion, node.EncryptionKeyVersion, node.CookieSigningKeyVersion, node.CSRFTokenSecretVersion, node.LearnedOriginsVersion)
		return err
	})
}

func (s *Store) CountClusterNodes(ctx context.Context) (int, error) {
	var count int
	if err := s.serverRead().QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM cluster_nodes`)).Scan(&count); err != nil {
		return 0, fmt.Errorf("count cluster nodes: %w", err)
	}
	return count, nil
}

// HasDegradedClusterNode reports whether any registered node currently reports degraded health.
func (s *Store) HasDegradedClusterNode(ctx context.Context) (bool, error) {
	var count int
	now := time.Now().UTC()
	if err := s.serverRead().QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM cluster_nodes WHERE status = ? OR (status <> ? AND last_heartbeat < ? AND last_heartbeat >= ?)`), "degraded", "offline", now.Add(-90*time.Second), now.Add(-5*time.Minute)).Scan(&count); err != nil {
		return false, fmt.Errorf("check degraded cluster nodes: %w", err)
	}
	return count > 0, nil
}

// RefreshClusterNodeHeartbeat records the node's current liveness and encryption-key version.
func (s *Store) RefreshClusterNodeHeartbeat(ctx context.Context, node ClusterNode, now time.Time) error {
	if node.ID == "" || node.Hostname == "" || node.EncryptionKeyVersion < 1 {
		return errors.New("cluster heartbeat identity and encryption-key version are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	if node.DisplayName == "" {
		node.DisplayName = node.Hostname
	}
	if node.Status == "" {
		node.Status = "healthy"
	}
	if node.Status != "healthy" && node.Status != "degraded" && node.Status != "offline" {
		return errors.New("cluster heartbeat status is invalid")
	}
	if len(node.SystemInfo) == 0 {
		node.SystemInfo = json.RawMessage(`{}`)
	}
	if !json.Valid(node.SystemInfo) {
		return errors.New("cluster heartbeat system information is invalid JSON")
	}
	if node.JoinedAt.IsZero() {
		node.JoinedAt = now
	}
	query := `INSERT INTO cluster_nodes (id, display_name, hostname, ip_address, public_url, version, commit_hash, status, last_heartbeat, joined_at, system_info, server_security_encryption_key_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET display_name=excluded.display_name, hostname=excluded.hostname, ip_address=excluded.ip_address, public_url=excluded.public_url, version=excluded.version, commit_hash=excluded.commit_hash, status=excluded.status, last_heartbeat=excluded.last_heartbeat, system_info=excluded.system_info, server_security_encryption_key_version=excluded.server_security_encryption_key_version`
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(query), node.ID, node.DisplayName, node.Hostname, node.IPAddress, node.PublicURL, node.Version, node.CommitHash, node.Status, now, node.JoinedAt, string(node.SystemInfo), node.EncryptionKeyVersion)
		return err
	})
}

// RetireClusterEncryptionKeyHandoff removes the handoff after all live members report its key version.
func (s *Store) RetireClusterEncryptionKeyHandoff(ctx context.Context, now time.Time) (bool, error) {
	if !s.ConfigSyncEnabled() {
		return false, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var retired bool
	err := s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		var version int64
		if err := tx.QueryRowContext(ctx, s.Bind(fmt.Sprintf(`SELECT version FROM secrets WHERE %s = ?`, configKeyIdentifier(s.driver))), "server.security.encryption_key_rotation").Scan(&version); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return fmt.Errorf("read cluster encryption key handoff version: %w", err)
		}
		rows, err := tx.QueryContext(ctx, s.Bind(`SELECT status, last_heartbeat, server_security_encryption_key_version FROM cluster_nodes`))
		if err != nil {
			return fmt.Errorf("read cluster heartbeat versions: %w", err)
		}
		for rows.Next() {
			var status string
			var heartbeat time.Time
			var nodeVersion int64
			if err := rows.Scan(&status, &heartbeat, &nodeVersion); err != nil {
				_ = rows.Close()
				return err
			}
			if status != "offline" && now.Sub(heartbeat) <= 5*time.Minute && nodeVersion < version {
				_ = rows.Close()
				return nil
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, s.Bind(fmt.Sprintf(`DELETE FROM secrets WHERE %s = ? AND version = ?`, configKeyIdentifier(s.driver))), "server.security.encryption_key_rotation", version)
		if err != nil {
			return fmt.Errorf("retire acknowledged cluster encryption key handoff: %w", err)
		}
		if affected, _ := result.RowsAffected(); affected > 0 {
			if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE secrets_meta SET version = version + 1, updated_at = CURRENT_TIMESTAMP WHERE id = 1`)); err != nil {
				return fmt.Errorf("advance shared secret version after handoff retirement: %w", err)
			}
			retired = true
		}
		return nil
	})
	return retired, err
}
