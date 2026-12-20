package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestOptionalDatabaseSecret(t *testing.T) {
	for _, test := range []struct {
		name      string
		input     string
		want      string
		wantClear bool
		wantErr   bool
	}{
		{name: "omitted keeps current", input: "", want: "stored"},
		{name: "empty keeps current", input: `""`, want: "stored"},
		{name: "null clears", input: "null", wantClear: true},
		{name: "new value replaces", input: `"replacement"`, want: "replacement"},
		{name: "wrong type rejected", input: `true`, want: "stored", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, clear, err := optionalDatabaseSecret(json.RawMessage(test.input), "stored")
			if (err != nil) != test.wantErr || got != test.want || clear != test.wantClear {
				t.Fatalf("optionalDatabaseSecret() = (%q, %v, %v), want (%q, %v, error=%v)", got, clear, err, test.want, test.wantClear, test.wantErr)
			}
		})
	}
}

func TestDatabaseSettingsRequestKeepsWriteOnlySecrets(t *testing.T) {
	request := databaseSettingsRequest{Driver: "postgres", Password: json.RawMessage(`""`), Token: json.RawMessage("null")}
	current := config.DatabaseConfig{Driver: "sqlite", Password: "keep-password", Token: "old-token"}
	got, _, clearPassword, clearToken, err := databaseSettingsFromRequest(request, current)
	if err != nil {
		t.Fatal(err)
	}
	if got.Password != "keep-password" || got.Token != "" || clearPassword || !clearToken {
		t.Fatalf("unexpected secret handling: password retained=%t token cleared=%t flags=(%t,%t)", got.Password == "keep-password", got.Token == "", clearPassword, clearToken)
	}
}

func TestDecodeDatabaseSettingsRejectsUnknownFieldsAndTrailingJSON(t *testing.T) {
	for _, body := range []string{`{"driver":"sqlite","password":"do-not-return","unknown":true}`, `{"driver":"sqlite"} {"driver":"mysql"}`} {
		t.Run(body, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest("PUT", "/settings/database", strings.NewReader(body))
			if _, err := decodeDatabaseSettingsRequest(recorder, request); err == nil {
				t.Fatal("decodeDatabaseSettingsRequest() accepted invalid JSON request")
			}
		})
	}
}

func TestDatabaseSettingsValidationRejectsUnsupportedDriver(t *testing.T) {
	err := validateDatabaseSettings(config.DatabaseConfig{Driver: "unsupported"}, t.TempDir()+"/config.yml")
	if err == nil || !strings.Contains(err.Error(), "database driver") {
		t.Fatalf("validateDatabaseSettings() error = %v, want driver validation error", err)
	}
}

func TestPendingDatabaseSettingsDoNotChangeLiveConfiguration(t *testing.T) {
	app := &App{Config: config.Default()}
	currentDriver := app.configSnapshot().Database.Driver
	pending := app.configSnapshot().Database
	pending.Driver = "pgx"
	app.setPendingDatabaseSettings(pending)
	if got := app.configSnapshot().Database.Driver; got != currentDriver {
		t.Fatalf("pending database settings changed the live driver to %q", got)
	}
	if got := app.databaseSettingsForAdmin().Driver; got != "pgx" {
		t.Fatalf("admin pending driver = %q, want pgx", got)
	}
}
