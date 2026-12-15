package server

import (
	"strings"
	"testing"
)

func TestRenderSafeMarkdownShiftsHeadingsAndSanitizesHTML(t *testing.T) {
	rendered := string(renderSafeMarkdown("# Main title\n\n## Section\n\n| Name | Value |\n| --- | --- |\n| groups | public |\n\n<script>alert(1)</script><iframe src=\"https://evil.example\"></iframe>"))
	for _, expected := range []string{"<h3>Main title</h3>", "<h4>Section</h4>", "<table>", "<td>groups</td>"} {
		if !strings.Contains(rendered, expected) {
			t.Errorf("sanitized markdown missing %q: %s", expected, rendered)
		}
	}
	for _, forbidden := range []string{"<h1", "<script", "<iframe", "alert(1)"} {
		if strings.Contains(rendered, forbidden) {
			t.Errorf("sanitized markdown retained %q: %s", forbidden, rendered)
		}
	}
}

func TestRenderSafeMarkdownStripsUnsafeLinkSchemes(t *testing.T) {
	rendered := string(renderSafeMarkdown("[safe](https://example.test) [unsafe](javascript:alert(1))"))
	if !strings.Contains(rendered, `href="https://example.test"`) || strings.Contains(rendered, "javascript:") {
		t.Fatalf("markdown link sanitization failed: %s", rendered)
	}
}
