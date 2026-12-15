package httputil

import "testing"

func TestStripTagsRemovesMarkupAndCollapsesWhitespace(t *testing.T) {
	if got := stripTags("<p>Hello &amp; goodbye</p>\nworld\t!"); got != "Hello & goodbye world !" {
		t.Fatalf("stripTags = %q", got)
	}
}
