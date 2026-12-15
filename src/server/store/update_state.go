package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type UpdateCheckState struct {
	Channel        string
	CurrentVersion string
	LatestVersion  string
	Available      bool
	CheckedAt      time.Time
}

func (s *Store) SaveUpdateCheckState(ctx context.Context, state UpdateCheckState) error {
	if state.Channel == "" || state.CurrentVersion == "" || state.LatestVersion == "" || state.CheckedAt.IsZero() {
		return errors.New("update check state fields are required")
	}
	available := 0
	if state.Available {
		available = 1
	}
	_, err := s.execWriteServer(ctx, s.Bind(`INSERT INTO update_check_state (id, channel, current_version, latest_version, available, checked_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET channel = excluded.channel, current_version = excluded.current_version, latest_version = excluded.latest_version, available = excluded.available, checked_at = excluded.checked_at`), "server", state.Channel, state.CurrentVersion, state.LatestVersion, available, state.CheckedAt.UTC().Unix())
	return err
}

func (s *Store) ReadUpdateCheckState(ctx context.Context) (UpdateCheckState, bool, error) {
	var state UpdateCheckState
	var available int
	var checkedAt int64
	err := s.serverRead().QueryRowContext(ctx, s.Bind(`SELECT channel, current_version, latest_version, available, checked_at FROM update_check_state WHERE id = ?`), "server").Scan(&state.Channel, &state.CurrentVersion, &state.LatestVersion, &available, &checkedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return UpdateCheckState{}, false, nil
	}
	if err != nil {
		return UpdateCheckState{}, false, err
	}
	state.Available = available != 0
	state.CheckedAt = time.Unix(checkedAt, 0).UTC()
	return state, true, nil
}
