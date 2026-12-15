package config

import "testing"

func TestRandomAvailableConfigPortUsesConfiguredRange(t *testing.T) {
	port, err := randomAvailableConfigPort()
	if err != nil {
		t.Fatal(err)
	}
	if port < 64000 || port > 64999 {
		t.Fatalf("random port = %d, outside 64000-64999", port)
	}
}
