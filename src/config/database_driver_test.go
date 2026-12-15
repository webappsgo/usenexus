package config

import "testing"

func TestDatabaseDriverForScheme(t *testing.T) {
	tests := []struct {
		scheme string
		want   string
	}{
		{scheme: "file", want: "sqlite"},
		{scheme: "libsql", want: "libsql"},
		{scheme: "https", want: "libsql"},
		{scheme: "http", want: "libsql"},
		{scheme: "postgres", want: "pgx"},
		{scheme: "postgresql", want: "pgx"},
		{scheme: "mysql", want: "mysql"},
		{scheme: "mariadb", want: "mysql"},
		{scheme: "sqlserver", want: "sqlserver"},
		{scheme: "mssql", want: "sqlserver"},
		{scheme: "mongodb", want: "mongodb"},
		{scheme: "mongodb+srv", want: "mongodb"},
		{scheme: "unknown"},
	}
	for _, test := range tests {
		t.Run(test.scheme, func(t *testing.T) {
			if got := databaseDriverForScheme(test.scheme); got != test.want {
				t.Fatalf("databaseDriverForScheme(%q) = %q, want %q", test.scheme, got, test.want)
			}
		})
	}
}
