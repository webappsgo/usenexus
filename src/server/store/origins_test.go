package store

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestLearnedOriginsAreThrottledBoundedAndExpire(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "origins.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	now := time.Now().UTC().Truncate(time.Second)
	if err := database.LearnTrustedOrigin(ctx, "News.Example.test", now); err != nil {
		t.Fatal(err)
	}
	if err := database.LearnTrustedOrigin(ctx, "news.example.test", now.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	var observed int64
	if err := database.serverRead().QueryRowContext(ctx, `SELECT observed_at FROM learned_origins WHERE host = 'news.example.test'`).Scan(&observed); err != nil {
		t.Fatal(err)
	}
	if observed != now.Unix() {
		t.Fatalf("observed_at changed within one minute: %d, want %d", observed, now.Unix())
	}
	if err := database.LearnTrustedOrigin(ctx, "news.example.test", now.Add(61*time.Second)); err != nil {
		t.Fatal(err)
	}
	hosts, err := database.LearnedOrigins(ctx, now.Add(61*time.Second))
	if err != nil || len(hosts) != 1 || hosts[0] != "news.example.test" {
		t.Fatalf("learned origins = %v, %v", hosts, err)
	}
	if expired, err := database.LearnedOrigins(ctx, now.Add(31*24*time.Hour)); err != nil || len(expired) != 0 {
		t.Fatalf("expired origins = %v, %v", expired, err)
	}

	seededAt := now.Add(2 * time.Minute).Unix()
	if err := database.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		for index := 0; index < 1000; index++ {
			if _, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO learned_origins (host, first_seen, observed_at, source) VALUES (?, ?, ?, 'trusted_proxy')`), fmt.Sprintf("host-%04d.example.test", index), seededAt, seededAt); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := database.LearnTrustedOrigin(ctx, "last.example.test", now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := database.serverRead().QueryRowContext(ctx, `SELECT COUNT(*) FROM learned_origins`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1000 {
		t.Fatalf("learned origin count = %d, want maximum 1000", count)
	}
}

func TestLearnedOriginsRejectInvalidHosts(t *testing.T) {
	database, err := Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "invalid-origins.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	for _, host := range []string{"", "127.0.0.1", "bad host.example", "example.test/path", "-bad.example", "bad_.example"} {
		if err := database.LearnTrustedOrigin(context.Background(), host, time.Now()); err == nil {
			t.Errorf("LearnTrustedOrigin(%q) unexpectedly succeeded", host)
		}
	}
}
