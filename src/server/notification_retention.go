package server

import "context"

func (a *App) cleanupNotifications(ctx context.Context) error {
	retentionDays := a.configSnapshot().Server.Notifications.RetentionDays
	return a.Store.PruneNotifications(ctx, retentionDays)
}
