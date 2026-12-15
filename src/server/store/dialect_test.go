package store

import "testing"

func TestRemoteDriverAliases(t *testing.T) {
	cases := map[string]string{
		"sqlite3": "sqlite", "turso": "libsql", "postgresql": "pgx",
		"mariadb": "mysql", "mssql": "sqlserver",
	}
	for input, expected := range cases {
		if actual := normalizeDriver(input); actual != expected {
			t.Errorf("normalizeDriver(%q) = %q, want %q", input, actual, expected)
		}
	}
}

func TestRemoteBindingRewritesOwnershipAndParameters(t *testing.T) {
	cases := []struct{ driver, want string }{
		{"pgx", `SELECT * FROM srv_groups JOIN usr_users ON usr_users.id = srv_groups.id WHERE srv_groups.name = $1 AND srv_groups.note = '?'`},
		{"mysql", `SELECT * FROM srv_groups JOIN usr_users ON usr_users.id = srv_groups.id WHERE srv_groups.name = ? AND srv_groups.note = '?'`},
		{"sqlserver", `SELECT * FROM srv_groups JOIN usr_users ON usr_users.id = srv_groups.id WHERE srv_groups.name = @p1 AND srv_groups.note = '?'`},
		{"libsql", `SELECT * FROM srv_groups JOIN usr_users ON usr_users.id = srv_groups.id WHERE srv_groups.name = ? AND srv_groups.note = '?'`},
	}
	for _, test := range cases {
		store := &Store{driver: test.driver}
		got := store.Bind(`SELECT * FROM groups JOIN users ON users.id = groups.id WHERE groups.name = ? AND groups.note = '?'`)
		if got != test.want {
			t.Errorf("%s binding = %q, want %q", test.driver, got, test.want)
		}
	}
}

func TestDialectSchemaUsesNativeTypes(t *testing.T) {
	schema := `CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, note BLOB, created_at INTEGER DEFAULT (strftime('%s', 'now')))`
	cases := map[string][]string{
		"pgx":       {"BIGSERIAL PRIMARY KEY", "BYTEA", "EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)"},
		"mysql":     {"AUTO_INCREMENT PRIMARY KEY", "LONGBLOB", "UNIX_TIMESTAMP()"},
		"sqlserver": {"IDENTITY(1,1) PRIMARY KEY", "VARBINARY(MAX)", "DATEDIFF_BIG"},
		"libsql":    {"AUTOINCREMENT", "BLOB", "strftime"},
	}
	for dialect, snippets := range cases {
		got := dialectSchema(schema, dialect)
		for _, snippet := range snippets {
			if !containsSQL(got, snippet) {
				t.Errorf("%s schema %q does not include %q", dialect, got, snippet)
			}
		}
	}
}

func TestSchemaTableNameHandlesCompositeIndexes(t *testing.T) {
	statement := `CREATE INDEX IF NOT EXISTS idx_custom_domains_owner ON custom_domains(owner_type, owner_id)`
	if got := schemaTableName(statement); got != "custom_domains" {
		t.Fatalf("schemaTableName(%q) = %q, want custom_domains", statement, got)
	}
}

func TestMySQLAndMSSQLConflictSyntax(t *testing.T) {
	mysqlQuery := rewriteConflictSyntax(`INSERT INTO srv_names (name, value) VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value`, "mysql")
	if mysqlQuery != `INSERT INTO srv_names (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)` {
		t.Errorf("MySQL conflict rewrite = %q", mysqlQuery)
	}
	mssqlQuery := rewriteConflictSyntax(`INSERT INTO usr_name_registry (name, owner_type, owner_id) VALUES (?, 'user', ?) ON CONFLICT (name) DO NOTHING`, "sqlserver")
	if !containsSQL(mssqlQuery, "MERGE usr_name_registry WITH (HOLDLOCK)") || !containsSQL(mssqlQuery, "WHEN NOT MATCHED THEN INSERT") {
		t.Errorf("MSSQL conflict rewrite = %q", mssqlQuery)
	}
}

func containsSQL(query, fragment string) bool {
	return len(query) >= len(fragment) && indexSQL(query, fragment) >= 0
}
func indexSQL(query, fragment string) int {
	for index := 0; index+len(fragment) <= len(query); index++ {
		if query[index:index+len(fragment)] == fragment {
			return index
		}
	}
	return -1
}
