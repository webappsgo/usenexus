package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"strings"
	"sync"
	"testing"
)

func TestConfigSyncEnabledOnlyForClusterSQLDrivers(t *testing.T) {
	for _, test := range []struct {
		driver  string
		enabled bool
	}{{"sqlite", false}, {"libsql", false}, {"pgx", true}, {"mysql", true}, {"sqlserver", true}} {
		if got := (&Store{driver: test.driver}).ConfigSyncEnabled(); got != test.enabled {
			t.Errorf("ConfigSyncEnabled() for %s = %t, want %t", test.driver, got, test.enabled)
		}
	}
}

func TestWriteConfigChangesRequiresDefaultsInsteadOfDeletingSharedKeys(t *testing.T) {
	shared := &Store{driver: "pgx"}
	expected := ConfigSnapshot{Values: map[string]ConfigValue{
		"branding.title": {Key: "branding.title", Value: `"UseNexus"`, Revision: 1},
	}}
	err := shared.WriteConfigChanges(context.Background(), expected, map[string]string{}, "node:node-1")
	if err == nil || !strings.Contains(err.Error(), "reset it to its default value") {
		t.Fatalf("deleting a shared key error = %v, want reset-to-default rejection", err)
	}
}

func TestConfigInitializationLockReleasesSessionForEveryClusterDriver(t *testing.T) {
	for _, dialect := range []string{"pgx", "mysql", "sqlserver"} {
		t.Run(dialect, func(t *testing.T) {
			state := &lockDriverState{}
			database := sql.OpenDB(lockConnector{state: state})
			t.Cleanup(func() {
				if err := database.Close(); err != nil {
					t.Errorf("close lock test database: %v", err)
				}
			})
			connection, err := database.Conn(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := connection.Close(); err != nil {
					t.Errorf("close lock test connection: %v", err)
				}
			})
			release, err := acquireConfigInitializationLock(context.Background(), connection, dialect)
			if err != nil {
				t.Fatal(err)
			}
			if err := release(); err != nil {
				t.Fatalf("release initialization lock: %v", err)
			}
			state.mu.Lock()
			defer state.mu.Unlock()
			if !state.acquired || !state.released {
				t.Fatalf("lock lifecycle acquired=%t released=%t", state.acquired, state.released)
			}
		})
	}
}

type lockDriverState struct {
	mu       sync.Mutex
	acquired bool
	released bool
}

type lockConnector struct{ state *lockDriverState }

func (c lockConnector) Connect(context.Context) (driver.Conn, error) {
	return lockConn(c), nil
}
func (lockConnector) Driver() driver.Driver { return lockDriver{} }

type lockDriver struct{ state *lockDriverState }

func (d lockDriver) Open(string) (driver.Conn, error) { return lockConn(d), nil }

type lockConn struct{ state *lockDriverState }

func (lockConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (lockConn) Close() error                        { return nil }
func (lockConn) Begin() (driver.Tx, error)           { return nil, driver.ErrSkip }
func (c lockConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return nil, driver.ErrSkip
}
func (c lockConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	query = strings.ToLower(query)
	if strings.Contains(query, "pg_advisory_lock") || strings.Contains(query, "pg_advisory_unlock") || strings.Contains(query, "release_lock") || strings.Contains(query, "sp_getapplock") || strings.Contains(query, "sp_releaseapplock") {
		if strings.Contains(query, "release") || strings.Contains(query, "unlock") {
			c.state.released = true
		} else {
			c.state.acquired = true
		}
	}
	return driver.RowsAffected(1), nil
}
func (c lockConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	query = strings.ToLower(query)
	if strings.Contains(query, "release_lock") || strings.Contains(query, "pg_advisory_unlock") || strings.Contains(query, "sp_releaseapplock") {
		c.state.released = true
		return &lockRows{values: [][]driver.Value{{int64(1)}}}, nil
	}
	if strings.Contains(query, "get_lock") || strings.Contains(query, "sp_getapplock") {
		c.state.acquired = true
		return &lockRows{values: [][]driver.Value{{int64(1)}}}, nil
	}
	return &lockRows{values: [][]driver.Value{{int64(0)}}}, nil
}

type lockRows struct{ values [][]driver.Value }

func (*lockRows) Columns() []string { return []string{"result"} }
func (*lockRows) Close() error      { return nil }
func (r *lockRows) Next(dest []driver.Value) error {
	if len(r.values) == 0 {
		return io.EOF
	}
	copy(dest, r.values[0])
	r.values = r.values[1:]
	return nil
}
