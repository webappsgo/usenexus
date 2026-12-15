package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	graphqlapi "github.com/webappsgo/usenexus/src/graphql"
	"github.com/webappsgo/usenexus/src/swagger"
)

func main() {
	outputPath := flag.String("output", "", "path for the generated GraphQL schema candidate")
	flag.Parse()
	if *outputPath == "" {
		fmt.Fprintln(os.Stderr, "-output is required")
		os.Exit(2)
	}
	openAPI, err := swagger.GenerateJSON()
	if err != nil {
		fail(err)
	}
	var document map[string]any
	if err := json.Unmarshal(openAPI, &document); err != nil {
		fail(err)
	}
	schema, err := graphqlapi.SchemaSDL(document)
	if err != nil {
		fail(err)
	}
	if err := os.MkdirAll(filepath.Dir(*outputPath), 0o700); err != nil {
		fail(err)
	}
	if err := os.WriteFile(*outputPath, schema, 0o600); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
