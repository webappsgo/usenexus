package server

import "testing"

func TestValidClusterHostname(t *testing.T) {
	for _, test := range []struct {
		hostname string
		valid    bool
	}{
		{hostname: "node-two.example.test", valid: true},
		{hostname: "node_two.example.test"},
		{hostname: "node.example.test:443"},
		{hostname: "https://node.example.test"},
		{hostname: "-node.example.test"},
		{hostname: "node-.example.test"},
		{hostname: "node..example.test"},
		{hostname: ""},
	} {
		if got := validClusterHostname(test.hostname); got != test.valid {
			t.Errorf("validClusterHostname(%q) = %v, want %v", test.hostname, got, test.valid)
		}
	}
}
