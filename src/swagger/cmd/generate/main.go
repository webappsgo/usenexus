package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/webappsgo/usenexus/src/swagger"
)

func main() {
	output := flag.String("output", "openapi.json", "path for the generated OpenAPI JSON")
	flag.Parse()
	if err := generate(*output); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func generate(output string) (returnErr error) {
	if output == "" {
		return fmt.Errorf("output path is required")
	}
	data, err := swagger.GenerateJSON()
	if err != nil {
		return fmt.Errorf("generate OpenAPI JSON: %w", err)
	}
	existing, readErr := os.ReadFile(output)
	if readErr == nil && string(existing) == string(data) {
		return nil
	}
	if readErr != nil && !errors.Is(readErr, fs.ErrNotExist) {
		return fmt.Errorf("read existing OpenAPI JSON: %w", readErr)
	}
	directory := filepath.Dir(output)
	file, err := os.CreateTemp(directory, ".openapi-*.tmp")
	if err != nil {
		return fmt.Errorf("create generated OpenAPI file: %w", err)
	}
	tempPath := file.Name()
	defer func() {
		if err := os.Remove(tempPath); err != nil && !errors.Is(err, fs.ErrNotExist) && returnErr == nil {
			returnErr = fmt.Errorf("remove temporary OpenAPI file: %w", err)
		}
	}()
	if err := file.Chmod(0o644); err != nil {
		return errors.Join(fmt.Errorf("set generated OpenAPI permissions: %w", err), closeFile(file))
	}
	if _, err := file.Write(data); err != nil {
		return errors.Join(fmt.Errorf("write generated OpenAPI JSON: %w", err), closeFile(file))
	}
	if err := file.Sync(); err != nil {
		return errors.Join(fmt.Errorf("sync generated OpenAPI JSON: %w", err), closeFile(file))
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close generated OpenAPI JSON: %w", err)
	}
	if err := os.Rename(tempPath, output); err != nil {
		return fmt.Errorf("replace generated OpenAPI JSON: %w", err)
	}
	return nil
}

func closeFile(file *os.File) error {
	if err := file.Close(); err != nil {
		return fmt.Errorf("close temporary OpenAPI file: %w", err)
	}
	return nil
}
