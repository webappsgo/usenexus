package store

import (
	"context"
	"strconv"
	"testing"
	"time"
)

func TestUserActivityDateExpressionsSupportDatabaseDrivers(t *testing.T) {
	tests := []struct {
		driver string
		want   string
	}{
		{driver: "sqlite", want: `COALESCE(strftime('%Y-%m-%d', occurred_at), substr(CAST(occurred_at AS TEXT), 1, 10))`},
		{driver: "libsql", want: `COALESCE(strftime('%Y-%m-%d', occurred_at), substr(CAST(occurred_at AS TEXT), 1, 10))`},
		{driver: "pgx", want: `to_char(occurred_at, 'YYYY-MM-DD')`},
		{driver: "mysql", want: `DATE_FORMAT(occurred_at, '%Y-%m-%d')`},
		{driver: "sqlserver", want: `CONVERT(varchar(10), occurred_at, 23)`},
	}
	for _, test := range tests {
		got, err := userActivityDateExpression(test.driver)
		if err != nil || got != test.want {
			t.Errorf("userActivityDateExpression(%q) = %q, %v; want %q", test.driver, got, err, test.want)
		}
	}
	if _, err := userActivityDateExpression("unknown"); err == nil {
		t.Fatal("unsupported driver unexpectedly returned a date expression")
	}
}

func TestUserAPIDailyActivityAggregatesByDate(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE user_activity (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, event_type TEXT NOT NULL, occurred_at TIMESTAMP NOT NULL, result TEXT NOT NULL DEFAULT '')`); err != nil {
			return err
		}
		for index, occurredAt := range []time.Time{
			time.Date(2026, 11, 30, 1, 0, 0, 0, time.UTC),
			time.Date(2026, 11, 30, 14, 0, 0, 0, time.UTC),
			time.Date(2026, 12, 1, 4, 0, 0, 0, time.UTC),
		} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO user_activity (id, user_id, event_type, occurred_at, result) VALUES (?, ?, 'api_request', ?, 'success')`, strconv.Itoa(index), "user-a", occurredAt); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	days, err := database.UserAPIDailyActivity(ctx, "user-a", time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if len(days) != 2 || days[0] != (UserActivityDay{Date: "2026-12-01", Count: 1}) || days[1] != (UserActivityDay{Date: "2026-11-30", Count: 2}) {
		t.Fatalf("daily user activity = %#v", days)
	}
}
