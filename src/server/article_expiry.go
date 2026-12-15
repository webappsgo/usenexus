package server

import (
	"context"
	"errors"
	"strings"
	"time"
)

func (a *App) expireArticles(ctx context.Context) error {
	if a.Store == nil {
		return errors.New("article expiry database is unavailable")
	}
	if strings.TrimSpace(a.ArticleSpoolDir) == "" {
		return errors.New("article expiry spool directory is unavailable")
	}
	count, err := a.Store.ExpireGroupArticles(ctx, a.ArticleSpoolDir, time.Now().UTC())
	if err != nil {
		return err
	}
	if count > 0 {
		a.Logger.Info("expired retained group articles", "count", count)
	}
	return nil
}
