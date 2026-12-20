package store

import (
	"context"
	"database/sql/driver"
	"errors"
	"sync"
	"time"
)

type DBMetricObserver func(string, time.Duration, error, *int64)

type dbMetricObserver struct {
	mu sync.RWMutex
	f  DBMetricObserver
}

func (o *dbMetricObserver) set(observer DBMetricObserver) {
	o.mu.Lock()
	o.f = observer
	o.mu.Unlock()
}

func (o *dbMetricObserver) observe(query string, started time.Time, err error, rowsAffected *int64) {
	o.mu.RLock()
	observer := o.f
	o.mu.RUnlock()
	if observer != nil && !errors.Is(err, driver.ErrSkip) {
		observer(query, time.Since(started), err, rowsAffected)
	}
}

type metricsConnector struct {
	driver.Connector
	observer *dbMetricObserver
}

func (c metricsConnector) Connect(ctx context.Context) (driver.Conn, error) {
	connection, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return metricsConn{Conn: connection, observer: c.observer}, nil
}

func (c metricsConnector) Driver() driver.Driver {
	return metricsDriver{Driver: c.Connector.Driver(), observer: c.observer}
}

type metricsDriver struct {
	driver.Driver
	observer *dbMetricObserver
}

func (d metricsDriver) Open(name string) (driver.Conn, error) {
	connection, err := d.Driver.Open(name)
	if err != nil {
		return nil, err
	}
	return metricsConn{Conn: connection, observer: d.observer}, nil
}

type metricsConn struct {
	driver.Conn
	observer *dbMetricObserver
}

func (c metricsConn) Unwrap() driver.Conn { return c.Conn }

func (c metricsConn) Prepare(query string) (driver.Stmt, error) {
	started := time.Now()
	statement, err := c.Conn.Prepare(query)
	if err != nil {
		c.observer.observe(query, started, err, nil)
		return nil, err
	}
	return metricsStmt{Stmt: statement, query: query, observer: c.observer}, nil
}

func (c metricsConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	started := time.Now()
	var statement driver.Stmt
	var err error
	if preparer, ok := c.Conn.(driver.ConnPrepareContext); ok {
		statement, err = preparer.PrepareContext(ctx, query)
	} else {
		statement, err = c.Conn.Prepare(query)
	}
	if err != nil {
		c.observer.observe(query, started, err, nil)
		return nil, err
	}
	return metricsStmt{Stmt: statement, query: query, observer: c.observer}, nil
}

func (c metricsConn) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	if beginner, ok := c.Conn.(driver.ConnBeginTx); ok {
		return beginner.BeginTx(ctx, options)
	}
	if options.Isolation != driver.IsolationLevel(0) || options.ReadOnly {
		return nil, errors.New("driver does not support transaction options")
	}
	//lint:ignore SA1019 driver.Conn requires Begin as the compatibility fallback when ConnBeginTx is absent.
	//nolint:staticcheck // This legacy method is required by the database/sql driver interface.
	return c.Conn.Begin()
}

func (c metricsConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	started := time.Now()
	execer, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	result, err := execer.ExecContext(ctx, query, args)
	c.observer.observe(query, started, err, rowsAffected(result))
	return result, err
}

func (c metricsConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	started := time.Now()
	queryer, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	rows, err := queryer.QueryContext(ctx, query, args)
	c.observer.observe(query, started, err, nil)
	return rows, err
}

func (c metricsConn) Ping(ctx context.Context) error {
	if pinger, ok := c.Conn.(driver.Pinger); ok {
		return pinger.Ping(ctx)
	}
	return nil
}

func (c metricsConn) ResetSession(ctx context.Context) error {
	if resetter, ok := c.Conn.(driver.SessionResetter); ok {
		return resetter.ResetSession(ctx)
	}
	return nil
}

func (c metricsConn) IsValid() bool {
	if validator, ok := c.Conn.(driver.Validator); ok {
		return validator.IsValid()
	}
	return true
}

func (c metricsConn) CheckNamedValue(value *driver.NamedValue) error {
	if checker, ok := c.Conn.(driver.NamedValueChecker); ok {
		return checker.CheckNamedValue(value)
	}
	return driver.ErrSkip
}

type metricsStmt struct {
	driver.Stmt
	query    string
	observer *dbMetricObserver
}

func (s metricsStmt) Exec(args []driver.Value) (driver.Result, error) {
	started := time.Now()
	//lint:ignore SA1019 driver.Stmt requires Exec as its compatibility method.
	//nolint:staticcheck // This legacy method is required by the database/sql driver interface.
	result, err := s.Stmt.Exec(args)
	s.observer.observe(s.query, started, err, rowsAffected(result))
	return result, err
}

func (s metricsStmt) Query(args []driver.Value) (driver.Rows, error) {
	started := time.Now()
	//lint:ignore SA1019 driver.Stmt requires Query as its compatibility method.
	//nolint:staticcheck // This legacy method is required by the database/sql driver interface.
	rows, err := s.Stmt.Query(args)
	s.observer.observe(s.query, started, err, nil)
	return rows, err
}

func (s metricsStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	execer, ok := s.Stmt.(driver.StmtExecContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	result, err := execer.ExecContext(ctx, args)
	s.observer.observe(s.query, started, err, rowsAffected(result))
	return result, err
}

func (s metricsStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	queryer, ok := s.Stmt.(driver.StmtQueryContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	rows, err := queryer.QueryContext(ctx, args)
	s.observer.observe(s.query, started, err, nil)
	return rows, err
}

func rowsAffected(result driver.Result) *int64 {
	if result == nil {
		return nil
	}
	count, err := result.RowsAffected()
	if err != nil {
		return nil
	}
	return &count
}
