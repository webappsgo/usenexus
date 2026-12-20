package mode

import "testing"

func TestNormalizeModeAliases(t *testing.T) {
	for _, test := range []struct {
		input string
		want  AppMode
	}{
		{input: "", want: AppModeProduction},
		{input: "prod", want: AppModeProduction},
		{input: "production", want: AppModeProduction},
		{input: "dev", want: AppModeDevelopment},
		{input: "devel", want: AppModeDevelopment},
		{input: "development", want: AppModeDevelopment},
		{input: "debug", want: AppModeDebug},
	} {
		got, err := NormalizeAppMode(test.input)
		if err != nil || got != test.want {
			t.Errorf("NormalizeAppMode(%q) = %q, %v; want %q", test.input, got, err, test.want)
		}
	}
	if _, err := NormalizeAppMode("testing"); err == nil {
		t.Fatal("unsupported mode was accepted")
	}
}

func TestModeLabelShowsDebugFlag(t *testing.T) {
	for _, test := range []struct {
		mode  string
		debug bool
		want  string
	}{
		{mode: "production", want: "production"},
		{mode: "development", debug: true, want: "development [debugging]"},
		{mode: "debug", want: "debug"},
		{mode: "debug", debug: true, want: "debug [debugging]"},
		{debug: true, want: "production [debugging]"},
	} {
		if got := FormatAppModeLabel(test.mode, test.debug); got != test.want {
			t.Errorf("Label(%q, %t) = %q; want %q", test.mode, test.debug, got, test.want)
		}
	}
}

func TestResolveModePriority(t *testing.T) {
	for _, test := range []struct {
		name             string
		cli, env, config string
		want             AppMode
	}{
		{name: "CLI wins", cli: "debug", env: "dev", config: "prod", want: AppModeDebug},
		{name: "invalid CLI falls through to environment", cli: "invalid", env: "dev", config: "production", want: AppModeDevelopment},
		{name: "invalid CLI and environment fall through to config", cli: "invalid", env: "also-invalid", config: "debug", want: AppModeDebug},
		{name: "invalid CLI falls through to production default", cli: "invalid", want: AppModeProduction},
		{name: "environment wins", env: "dev", config: "production", want: AppModeDevelopment},
		{name: "invalid environment falls through", env: "invalid", config: "debug", want: AppModeDebug},
		{name: "invalid configuration falls through", config: "invalid", want: AppModeProduction},
		{name: "config fallback", config: "debug", want: AppModeDebug},
		{name: "default", want: AppModeProduction},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := ResolveAppMode(test.cli, test.env, test.config)
			if err != nil || got != test.want {
				t.Errorf("Resolve() = %q, %v; want %q", got, err, test.want)
			}
		})
	}
	if got, err := ResolveAppMode("invalid", "debug", "production"); err != nil || got != AppModeDebug {
		t.Fatalf("invalid CLI mode should fall through to MODE: got %q, %v", got, err)
	}
}

func TestDebugFlagAndEnvironmentPriority(t *testing.T) {
	for _, test := range []struct {
		name     string
		cliSet   bool
		cliValue bool
		env      string
		mode     AppMode
		want     bool
	}{
		{name: "CLI true", cliSet: true, cliValue: true, env: "false", mode: AppModeProduction, want: true},
		{name: "CLI false overrides environment", cliSet: true, env: "true", mode: AppModeDebug},
		{name: "truthy environment", env: " YES ", mode: AppModeProduction, want: true},
		{name: "extended truthy environment", env: "affirmative", mode: AppModeProduction, want: true},
		{name: "localized truthy environment", env: "oui", mode: AppModeProduction, want: true},
		{name: "false environment overrides debug mode", env: "false", mode: AppModeDebug},
		{name: "debug mode default", mode: AppModeDebug, want: true},
		{name: "empty environment is unset", env: " ", mode: AppModeDebug, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := IsDebugFlagEnabled(test.cliSet, test.cliValue, test.env, test.mode); got != test.want {
				t.Errorf("DebugEnabled() = %t; want %t", got, test.want)
			}
		})
	}
}
