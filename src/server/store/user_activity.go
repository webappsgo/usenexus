package store

import (
	"context"
	"errors"
	"time"
)

type UserActivityDay struct {
	Date  string
	Count int
}

func userActivityDateExpression(driver string) (string, error) {
	switch normalizeDriver(driver) {
	case "sqlite", "libsql":
		return `COALESCE(strftime('%Y-%m-%d', occurred_at), substr(CAST(occurred_at AS TEXT), 1, 10))`, nil
	case "pgx":
		return `to_char(occurred_at, 'YYYY-MM-DD')`, nil
	case "mysql":
		return `DATE_FORMAT(occurred_at, '%Y-%m-%d')`, nil
	case "sqlserver":
		return `CONVERT(varchar(10), occurred_at, 23)`, nil
	default:
		return "", errors.New("unsupported database driver for user activity aggregation")
	}
}

func (s *Store) UserAPIDailyActivity(ctx context.Context, userID string, since time.Time) ([]UserActivityDay, error) {
	dateExpression, err := userActivityDateExpression(s.driver)
	if err != nil {
		return nil, err
	}
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT `+dateExpression+`, COUNT(*) FROM user_activity WHERE user_id = ? AND event_type = 'api_request' AND occurred_at >= ? GROUP BY `+dateExpression+` ORDER BY `+dateExpression+` DESC`), userID, since)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var days []UserActivityDay
	for rows.Next() {
		var day UserActivityDay
		if err := rows.Scan(&day.Date, &day.Count); err != nil {
			return nil, err
		}
		days = append(days, day)
	}
	return days, rows.Err()
}
