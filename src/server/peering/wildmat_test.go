package peering

import "testing"

func TestMatchWildmatIncludesAndExclusions(t *testing.T) {
	for _, test := range []struct {
		filter string
		value  string
		want   bool
	}{
		{"comp.*", "comp.lang.go", true},
		{"comp.*,alt.*", "alt.test", true},
		{"comp.*,!comp.binaries.*", "comp.lang.go", true},
		{"comp.*,!comp.binaries.*", "comp.binaries.test", false},
		{"!comp.binaries.*", "comp.lang.go", true},
		{"!comp.binaries.*", "comp.binaries.test", false},
		{"!comp.*,!alt.*", "misc.test", true},
		{"!comp.*,comp.lang.*", "comp.lang.go", false},
	} {
		if got := MatchWildmat(test.filter, test.value); got != test.want {
			t.Errorf("MatchWildmat(%q, %q) = %t, want %t", test.filter, test.value, got, test.want)
		}
	}
}

func TestMatchWildmatQuestionClassesRangesAndEscapes(t *testing.T) {
	for _, test := range []struct {
		filter string
		value  string
		want   bool
	}{
		{"comp.?ang.go", "comp.lang.go", true},
		{"comp.[a-c]ang.go", "comp.bang.go", true},
		{"comp.[!a-c]ang.go", "comp.aang.go", false},
		{"comp.[^a-c]ang.go", "comp.cang.go", false},
		{"literal\\*.group", "literal*.group", true},
		{"name\\,with\\,commas", "name,with,commas", true},
		{"[\\]]group", "]group", true},
		{"[a-]group", "-group", true},
	} {
		if got := MatchWildmat(test.filter, test.value); got != test.want {
			t.Errorf("MatchWildmat(%q, %q) = %t, want %t", test.filter, test.value, got, test.want)
		}
	}
}

func TestMatchWildmatRejectsMalformedAndOversizedFilters(t *testing.T) {
	for _, filter := range []string{"", ",", "comp.* ,", "abc\\", "[abc", "[z-a]"} {
		if MatchWildmat(filter, "comp.test") {
			t.Errorf("malformed filter %q matched", filter)
		}
	}
	if MatchWildmat("*", string(make([]byte, maxWildmatLength+1))) {
		t.Fatal("oversized value matched")
	}
	if MatchWildmat(string(make([]byte, maxWildmatLength+1)), "comp.test") {
		t.Fatal("oversized filter matched")
	}
}
