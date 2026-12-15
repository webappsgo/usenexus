package store

import (
	"context"
	"database/sql"
	"fmt"
)

func ensureSecurityReportCVEColumn(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "security_reports", "cve_id")
	if err != nil {
		return fmt.Errorf("inspect security_reports.cve_id: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := db.ExecContext(ctx, addColumnSQL(driver, "security_reports", "cve_id", "VARCHAR(32)")); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("add security_reports.cve_id: %w", err)
	}
	return nil
}
