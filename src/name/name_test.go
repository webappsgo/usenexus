package name

import "testing"

func TestReservedNamesNormalizationAndExtensions(t *testing.T) {
	for _, value := range []string{"admin", "ADMIN", "@admin", "admin1", "root42", "_internal", ".well-known", "picture.png", "ＡＤＭＩＮ", "peers"} {
		if !IsReserved(value) {
			t.Errorf("IsReserved(%q) = false", value)
		}
	}
	for _, value := range []string{"usenexus", "news-team", "administered", "rooted", "news123"} {
		if IsReserved(value) {
			t.Errorf("IsReserved(%q) = true", value)
		}
	}
}

func TestValidSlug(t *testing.T) {
	for _, value := range []string{"ab", "news-team", "team2"} {
		if !ValidSlug(value) {
			t.Errorf("ValidSlug(%q) = false", value)
		}
	}
	for _, value := range []string{"a", "-team", "team-", "news--team", "admin", "bad_name", "name.json"} {
		if ValidSlug(value) {
			t.Errorf("ValidSlug(%q) = true", value)
		}
	}
}
