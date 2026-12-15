package config

import "testing"

func TestNormalizeAllowlistEntryCanonicalizesAddressesAndCIDRs(t *testing.T) {
	for input, expected := range map[string]string{"192.0.2.1": "192.0.2.1/32", "2001:db8::1": "2001:db8::1/128", "192.0.2.129/24": "192.0.2.0/24"} {
		entry, err := NormalizeAllowlistEntry(IPAllowlistEntry{CIDR: input})
		if err != nil || entry.CIDR != expected {
			t.Errorf("NormalizeAllowlistEntry(%q) = %+v, %v; want %q", input, entry, err, expected)
		}
	}
}

func TestNormalizeAllowlistEntryRejectsBroadRangesAndLongDescriptions(t *testing.T) {
	for _, entry := range []IPAllowlistEntry{{CIDR: "0.0.0.0/7"}, {CIDR: "::/15"}, {CIDR: "192.0.2.1", Description: string(make([]byte, 201))}} {
		if _, err := NormalizeAllowlistEntry(entry); err == nil {
			t.Errorf("invalid allowlist entry was accepted: %+v", entry)
		}
	}
}
