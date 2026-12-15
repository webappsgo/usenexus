package httputil

import (
	"strings"
	"testing"
)

func TestHTML2TextConverterPreservesStructureAndSkipsInteractiveContent(t *testing.T) {
	got := HTML2TextConverter(`<!doctype html><html><head><title>Page</title><style>.hidden{}</style></head><body>
<h1>Example Page</h1><h2>Summary</h2><p>A readable <strong>formatted</strong> paragraph with enough words to wrap.</p>
<ul><li>First item</li><li>Second item</li></ul><ol><li>One</li><li>Two</li></ol>
<p><a href="/docs">Documentation</a> <code>usenexus</code></p><pre>first\nsecond</pre>
<table><tr><th>Name</th><th>State</th></tr><tr><td>db</td><td>healthy</td></tr></table>
<blockquote>Quoted status</blockquote><hr><form><button>Submit</button><input value="hidden"></form>
<script>secret()</script></body></html>`, 48)
	for _, want := range []string{"EXAMPLE PAGE", "─── Summary ───", "*formatted*", "• First item", "1. One", "Documentation [/docs]", "`usenexus`", "Name", "healthy", "│ Quoted status"} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q:\n%s", want, got)
		}
	}
	for _, unwanted := range []string{"Submit", "hidden", "secret()", ".hidden"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("output contains skipped content %q:\n%s", unwanted, got)
		}
	}
	if !strings.HasSuffix(got, "\n") {
		t.Errorf("output must end with one newline: %q", got)
	}
}

func TestNoJSHTMLRemovesExecutableScriptsAndKeepsServerRenderedContent(t *testing.T) {
	got := NoJSHTML(`<!doctype html><html><body><main><h1>Groups</h1><form method="post" action="/groups"><button>Join</button></form><a href="javascript:run()" onclick="run()">Unsafe</a><script>fetch('/api')</script></main></body></html>`)
	if strings.Contains(got, "<script") || strings.Contains(got, "fetch(") || strings.Contains(got, "onclick") || strings.Contains(got, "javascript:") {
		t.Fatalf("no-JS response contains executable script: %s", got)
	}
	for _, want := range []string{"<h1>Groups</h1>", `method="post"`, "Join"} {
		if !strings.Contains(got, want) {
			t.Errorf("no-JS response is missing %q: %s", want, got)
		}
	}
}
