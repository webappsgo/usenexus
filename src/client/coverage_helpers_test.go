package main

import (
	"errors"
	"flag"
	"io"
	"os"
	"strings"
	"testing"
)

func TestCLIHelperErrorUsageAndTerminalDetection(t *testing.T) {
	cause := errors.New("cause")
	if got := (&cliError{code: 2, err: cause}).Unwrap(); !errors.Is(got, cause) {
		t.Fatalf("CLI error cause = %v", got)
	}
	if isTerminalInputOutput() {
		t.Fatal("go test input and output unexpectedly report terminal devices")
	}
	flags := flag.NewFlagSet("usenexus-cli", flag.ContinueOnError)
	flags.String("server", "", "server URL")
	output := captureClientStdout(t, func() { printUsage("renamed-cli", flags, "es") })
	if !strings.Contains(output, "renamed-cli") || !strings.Contains(output, "Uso:") {
		t.Fatalf("localized CLI usage = %q", output)
	}
	if got := languageForHelp("es", ""); got != "es" {
		t.Fatalf("languageForHelp = %q", got)
	}
}

func captureClientStdout(t *testing.T, action func()) string {
	t.Helper()
	original := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	defer func() { os.Stdout = original }()
	action()
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = original
	contents, err := io.ReadAll(reader)
	_ = reader.Close()
	if err != nil {
		t.Fatal(err)
	}
	return string(contents)
}
