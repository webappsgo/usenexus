package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

const learnedOriginRetention = 30 * 24 * time.Hour

func (s *Store) LearnTrustedOrigin(ctx context.Context, host string, observedAt time.Time) error {
	return s.LearnTrustedOriginWithScheme(ctx, host, "https", observedAt)
}

func (s *Store) LearnTrustedOriginWithScheme(ctx context.Context, host, scheme string, observedAt time.Time) error {
	host, err := canonicalLearnedOriginHost(host)
	if err != nil {
		return err
	}
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	if scheme != "http" && scheme != "https" {
		return errors.New("trusted proxy origin scheme is invalid")
	}
	now := observedAt.UTC().Unix()
	threshold := observedAt.Add(-time.Minute).UTC().Unix()
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		query := s.Bind(`INSERT INTO learned_origins (host, scheme, first_seen, observed_at, source) VALUES (?, ?, ?, ?, 'trusted_proxy') ON CONFLICT (host) DO UPDATE SET scheme = CASE WHEN learned_origins.observed_at <= ? THEN excluded.scheme ELSE learned_origins.scheme END, observed_at = CASE WHEN learned_origins.observed_at <= ? THEN excluded.observed_at ELSE learned_origins.observed_at END`)
		if _, err := tx.ExecContext(ctx, query, host, scheme, now, now, threshold, threshold); err != nil {
			return fmt.Errorf("record trusted proxy origin: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM learned_origins WHERE observed_at < ?`), observedAt.Add(-learnedOriginRetention).UTC().Unix()); err != nil {
			return fmt.Errorf("prune expired trusted proxy origins: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM learned_origins WHERE host NOT IN (SELECT host FROM learned_origins ORDER BY observed_at DESC, host ASC LIMIT 1000)`)); err != nil {
			return fmt.Errorf("bound trusted proxy origin list: %w", err)
		}
		return nil
	})
}

func (s *Store) LatestLearnedOriginScheme(ctx context.Context, now time.Time) (string, error) {
	var scheme string
	err := s.serverRead().QueryRowContext(ctx, s.Bind(`SELECT scheme FROM learned_origins WHERE observed_at >= ? ORDER BY observed_at DESC, host ASC LIMIT 1`), now.Add(-learnedOriginRetention).UTC().Unix()).Scan(&scheme)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read latest trusted proxy scheme: %w", err)
	}
	return scheme, nil
}

func (s *Store) LearnedOrigins(ctx context.Context, now time.Time) ([]string, error) {
	rows, err := s.serverRead().QueryContext(ctx, s.Bind(`SELECT host FROM learned_origins WHERE observed_at >= ? ORDER BY host`), now.Add(-learnedOriginRetention).UTC().Unix())
	if err != nil {
		return nil, fmt.Errorf("list trusted proxy origins: %w", err)
	}
	defer func() { _ = rows.Close() }()
	hosts := make([]string, 0)
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			return nil, fmt.Errorf("read trusted proxy origin: %w", err)
		}
		hosts = append(hosts, host)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate trusted proxy origins: %w", err)
	}
	return hosts, nil
}

func canonicalLearnedOriginHost(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || strings.ContainsAny(value, "/\\?#\r\n\t\x00") {
		return "", errors.New("trusted proxy origin host is invalid")
	}
	host, port := value, ""
	if strings.HasSuffix(value, "]") || strings.Contains(value, "[") {
		return "", errors.New("trusted proxy origin host must be a DNS name")
	}
	if index := strings.LastIndexByte(value, ':'); index >= 0 {
		host, port = value[:index], value[index+1:]
		parsedPort, err := strconv.Atoi(port)
		if err != nil || parsedPort < 1 || parsedPort > 65535 || parsedPort == 443 {
			return "", errors.New("trusted proxy origin port is invalid")
		}
	}
	if net.ParseIP(host) != nil || len(host) > 253 || strings.HasSuffix(host, ".") {
		return "", errors.New("trusted proxy origin host must be a DNS name")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("trusted proxy origin host is invalid")
		}
		for _, character := range label {
			valid := character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-'
			if !valid {
				return "", errors.New("trusted proxy origin host is invalid")
			}
		}
	}
	if port != "" {
		return host + ":" + port, nil
	}
	return host, nil
}
