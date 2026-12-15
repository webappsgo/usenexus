package server

import "context"

func (a *App) HasBlocklists() bool {
	return a.blocklists != nil
}

func (a *App) UpdateMissingBlocklists(ctx context.Context) error {
	if a.blocklists == nil {
		return nil
	}
	return a.blocklists.UpdateMissing(ctx)
}

func (a *App) UpdateBlocklists(ctx context.Context) error {
	if a.blocklists == nil || !a.configSnapshot().Server.Security.Blocklists.AutoUpdate {
		return nil
	}
	return a.blocklists.UpdateAll(ctx)
}
