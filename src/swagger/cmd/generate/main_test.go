package main

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/usenexus/src/swagger"
)

func TestMainGeneratesOutputFromFlag(t *testing.T) {
	output := filepath.Join(t.TempDir(), "openapi.json")
	originalArgs := os.Args
	originalFlags := flag.CommandLine
	defer func() {
		os.Args = originalArgs
		flag.CommandLine = originalFlags
	}()
	os.Args = []string{"openapi-generate", "-output", output}
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ContinueOnError)

	main()

	if _, err := os.Stat(output); err != nil {
		t.Fatalf("main did not generate the requested output: %v", err)
	}
}

func TestGenerateWritesReplacesAndSkipsCurrentOutput(t *testing.T) {
	output := filepath.Join(t.TempDir(), "openapi.json")
	if err := generate(output); err != nil {
		t.Fatal(err)
	}
	want, err := swagger.GenerateJSON()
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(output)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("generated output differs: read error=%v", err)
	}
	if err := os.Chmod(output, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := generate(output); err != nil {
		t.Fatalf("unchanged output was not left in place: %v", err)
	}
	if err := os.Chmod(output, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(output, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := generate(output); err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(output)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("replaced output differs: read error=%v", err)
	}
}

func TestGenerateRejectsInvalidOutputTargets(t *testing.T) {
	if err := generate(""); err == nil {
		t.Fatal("empty output path was accepted")
	}
	if err := generate(filepath.Join(t.TempDir(), "missing", "openapi.json")); err == nil {
		t.Fatal("output in a missing directory was accepted")
	}
	if err := generate(t.TempDir()); err == nil {
		t.Fatal("directory output target was accepted")
	}
}

func TestCloseFileReportsRepeatedClose(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "openapi-*")
	if err != nil {
		t.Fatal(err)
	}
	if err := closeFile(file); err != nil {
		t.Fatalf("close open file: %v", err)
	}
	if err := closeFile(file); err == nil {
		t.Fatal("closing an already closed file did not report an error")
	}
}
