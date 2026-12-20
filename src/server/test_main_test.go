package server

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	if err := os.Setenv("DOMAIN", "example.com"); err != nil {
		os.Exit(1)
	}
	os.Exit(m.Run())
}
