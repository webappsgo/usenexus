package store

import (
	"context"
	"fmt"
)

func (s *Store) AdminNotificationRecipients(ctx context.Context) ([]Admin, error) {
	recipients := []Admin{}
	err := s.Read(ctx, UsersOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		rows, err := db.QueryContext(ctx, s.Bind(`SELECT id, username, email FROM admins ORDER BY id`))
		if err != nil {
			return fmt.Errorf("list administrator notification recipients: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var recipient Admin
			if err := rows.Scan(&recipient.ID, &recipient.Username, &recipient.Email); err != nil {
				return fmt.Errorf("read administrator notification recipient: %w", err)
			}
			recipients = append(recipients, recipient)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate administrator notification recipients: %w", err)
		}
		return nil
	})
	return recipients, err
}
