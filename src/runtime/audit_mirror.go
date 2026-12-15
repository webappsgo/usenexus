package runtime

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/logdelivery"
	"github.com/webappsgo/usenexus/src/logfile"
	"github.com/webappsgo/usenexus/src/server/store"
)

func runtimeAuditMirror(localLogs *logfile.Files, remoteLogs *logdelivery.Delivery, databaseState *atomic.Pointer[store.Store], cfg *config.Config, logger *slog.Logger) audit.MirrorFunc {
	return func(mirrorCtx context.Context, entry audit.Entry) error {
		createdAt, err := time.Parse(time.RFC3339Nano, entry.Time)
		if err != nil {
			return err
		}
		if entry.Details == nil {
			entry.Details = map[string]any{}
		}
		entry.Details["audit_id"] = entry.ID
		category := "audit"
		if entry.Category == "security" {
			category = "security"
			if writeErr := localLogs.WriteEvent(category, entry.Severity, entry.Event, createdAt, map[string]any{"event_id": entry.ID, "actor": entry.Actor.ID, "result": entry.Result}); writeErr != nil {
				logger.Error("write security log entry", "error", writeErr)
			}
		}
		remoteLogs.SendLogAt(category, entry.Severity, entry.Event, createdAt, map[string]any{
			"audit_category": entry.Category, "event_id": entry.ID, "actor": entry.Actor,
			"target": entry.Target, "details": entry.Details, "result": entry.Result,
			"node_id": entry.NodeID, "reason": entry.Reason, "source": entry.Source,
		})
		db := databaseState.Load()
		if db == nil {
			return nil
		}
		details, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		actorID := entry.Actor.ID
		resourceID := ""
		if entry.Target != nil {
			if value, ok := entry.Target["id"].(string); ok {
				resourceID = value
			}
		}
		insert := func() error {
			return db.Write(mirrorCtx, store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
				_, execErr := tx.ExecContext(ctx, db.Bind(`INSERT INTO audit_log (actor_id, event, resource_type, resource_id, details, created_at) VALUES (?, ?, ?, ?, ?, ?)`), actorID, entry.Event, entry.Category, resourceID, string(details), createdAt)
				return execErr
			})
		}
		insertErr := insert()
		if isMissingAuditMirrorTable(insertErr) {
			if schemaErr := ensureAuditMirrorSchema(mirrorCtx, db, cfg.Database.Driver); schemaErr == nil {
				insertErr = insert()
			}
		}
		return insertErr
	}
}
