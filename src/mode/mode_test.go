package mode

import "testing"

func TestNormalizeModeAliases(t *testing.T) {
	for _, test := range []struct {
		input string
		want  Mode
	}{
		{input: "", want: Production},
		{input: "prod", want: Production},
		{input: "production", want: Production},
		{input: "dev", want: Development},
		{input: "devel", want: Development},
		{input: "development", want: Development},
		{input: "debug", want: Debug},
	} {
		got, err := Normalize(test.input)
		if err != nil || got != test.want {
			t.Errorf("Normalize(%q) = %q, %v; want %q", test.input, got, err, test.want)
		}
	}
	if _, err := Normalize("testing"); err == nil {
		t.Fatal("unsupported mode was accepted")
	}
}

func TestResolveModePriority(t *testing.T) {
	for _, test := range []struct {
		name             string
		cli, env, config string
		want             Mode
	}{
		{name: "CLI wins", cli: "debug", env: "dev", config: "prod", want: Debug},
		{name: "environment wins", env: "dev", config: "production", want: Development},
		{name: "config fallback", config: "debug", want: Debug},
		{name: "default", want: Production},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := Resolve(test.cli, test.env, test.config)
			if err != nil || got != test.want {
				t.Errorf("Resolve() = %q, %v; want %q", got, err, test.want)
			}
		})
	}
}

func TestDebugFlagAndEnvironmentPriority(t *testing.T) {
	for _, test := range []struct {
		name     string
		cliSet   bool
		cliValue bool
		env      string
		mode     Mode
		want     bool
	}{
		{name: "CLI true", cliSet: true, cliValue: true, env: "false", mode: Production, want: true},
		{name: "CLI false overrides environment", cliSet: true, env: "true", mode: Debug},
		{name: "truthy environment", env: " YES ", mode: Production, want: true},
		{name: "false environment overrides debug mode", env: "false", mode: Debug},
		{name: "debug mode default", mode: Debug, want: true},
		{name: "empty environment is unset", env: " ", mode: Debug, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := DebugEnabled(test.cliSet, test.cliValue, test.env, test.mode); got != test.want {
				t.Errorf("DebugEnabled() = %t; want %t", got, test.want)
			}
		})
	}
}
