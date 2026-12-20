package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveShellName(t *testing.T) {
	t.Setenv("SHELL", "/usr/bin/zsh")
	if actual, err := resolveShellName(""); err != nil || actual != "zsh" {
		t.Fatalf("detected shell = %q, %v", actual, err)
	}
	for _, shellName := range []string{"bash", "zsh", "fish", "sh", "dash", "ksh", "powershell", "pwsh"} {
		if actual, err := resolveShellName(shellName); err != nil || actual != shellName {
			t.Errorf("resolveShellName(%q) = %q, %v", shellName, actual, err)
		}
	}
	if _, err := resolveShellName("unknown"); err == nil || !strings.Contains(err.Error(), "unsupported shell") {
		t.Fatalf("unsupported shell error = %v", err)
	}
}

func TestShellCompletionScripts(t *testing.T) {
	for _, test := range []struct {
		shellName string
		contains  string
	}{
		{shellName: "bash", contains: "complete -W"},
		{shellName: "zsh", contains: "#compdef"},
		{shellName: "fish", contains: "complete -c"},
		{shellName: "powershell", contains: "Register-ArgumentCompleter"},
		{shellName: "pwsh", contains: "Register-ArgumentCompleter"},
	} {
		t.Run(test.shellName, func(t *testing.T) {
			contents, err := shellCompletionScript("renamed-usenexus", test.shellName)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(contents, test.contains) || !strings.Contains(contents, "--maintenance") || !strings.Contains(contents, "renamed-usenexus") {
				t.Fatalf("completion script is incomplete: %q", contents)
			}
		})
	}
	for _, shellName := range []string{"sh", "dash", "ksh"} {
		if _, err := shellCompletionScript("usenexus", shellName); err == nil {
			t.Errorf("%s unexpectedly accepted programmable completion", shellName)
		}
	}
}

func TestRunShellCommandInitAndValidation(t *testing.T) {
	originalStdout := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	if err := runShellCommand("renamed-usenexus", "init", []string{"bash"}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = originalStdout
	contents, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = reader.Close()
	if !strings.Contains(string(contents), `"renamed-usenexus" --shell completions bash`) {
		t.Fatalf("shell init output = %q", contents)
	}
	if err := runShellCommand("usenexus", "completions", []string{"bash", "extra"}); err == nil {
		t.Fatal("extra shell argument was accepted")
	}
	if err := runShellCommand("usenexus", "missing", nil); err == nil {
		t.Fatal("unknown shell operation was accepted")
	}
	if err := runShellCommand("usenexus", "init", []string{"sh"}); err != nil {
		t.Fatalf("POSIX shell init failed: %v", err)
	}
}

func TestShellHelpUsesCurrentBinaryName(t *testing.T) {
	if help := shellHelp(filepath.Base("renamed-usenexus")); !strings.Contains(help, "renamed-usenexus --shell init") || strings.Contains(help, "\n  usenexus --shell init") {
		t.Fatalf("shell help did not use the renamed binary: %s", help)
	}
	if help := maintenanceHelp("renamed-usenexus"); !strings.Contains(help, "renamed-usenexus --maintenance backup") {
		t.Fatalf("maintenance help did not use the renamed binary: %s", help)
	}
	if help := updateHelp("renamed-usenexus"); !strings.Contains(help, "renamed-usenexus --update check") {
		t.Fatalf("update help did not use the renamed binary: %s", help)
	}
}

func TestMaintenanceHelpUsesRequestedLanguage(t *testing.T) {
	previous := maintenanceHelpLanguage
	t.Cleanup(func() { maintenanceHelpLanguage = previous })
	maintenanceHelpLanguage = "es"
	help := maintenanceHelp("usenexus")
	if !strings.Contains(help, "Inicializa la configuración") {
		t.Fatalf("maintenance help was not translated: %s", help)
	}
}

func TestRequestedMaintenanceLanguage(t *testing.T) {
	for _, test := range []struct {
		arguments []string
		want      string
	}{
		{arguments: []string{"--lang", "fr", "--maintenance", "--help"}, want: "fr"},
		{arguments: []string{"--maintenance", "--help", "--lang=de"}, want: "de"},
		{arguments: []string{"--lang", "unsupported"}, want: "en"},
	} {
		if got := requestedMaintenanceLanguage(test.arguments); got != test.want {
			t.Errorf("requestedMaintenanceLanguage(%q) = %q, want %q", test.arguments, got, test.want)
		}
	}
}
