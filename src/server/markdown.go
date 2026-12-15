package server

import (
	"bytes"
	"html"
	"html/template"

	"github.com/microcosm-cc/bluemonday"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"
)

const maxRenderedMarkdownBytes = 256 * 1024

type shiftMarkdownHeadings struct{}

func (shiftMarkdownHeadings) Transform(document *ast.Document, _ text.Reader, _ parser.Context) {
	_ = ast.Walk(document, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		if heading, ok := node.(*ast.Heading); ok {
			heading.Level += 2
			if heading.Level > 6 {
				heading.Level = 6
			}
		}
		return ast.WalkContinue, nil
	})
}

var safeMarkdownRenderer = goldmark.New(
	goldmark.WithExtensions(extension.Table),
	goldmark.WithParserOptions(parser.WithASTTransformers(util.Prioritized(shiftMarkdownHeadings{}, 100))),
)

func safeMarkdownPolicy() *bluemonday.Policy {
	policy := bluemonday.NewPolicy()
	policy.AllowElements("p", "br", "span", "div", "strong", "b", "em", "i", "u", "s", "small")
	policy.AllowElements("h2", "h3", "h4", "h5", "h6", "ul", "ol", "li")
	policy.AllowElements("table", "thead", "tbody", "tr", "th", "td", "pre", "code", "blockquote", "hr", "dl", "dt", "dd", "sup", "sub")
	policy.AllowAttrs("href", "title", "target", "rel").OnElements("a")
	policy.RequireNoReferrerOnLinks(true)
	policy.AllowURLSchemes("https")
	policy.AllowRelativeURLs(true)
	return policy
}

var renderedMarkdownPolicy = safeMarkdownPolicy()

// renderSafeMarkdown renders CommonMark without raw HTML and applies the page allow-list.
func renderSafeMarkdown(source string) template.HTML {
	if len(source) > maxRenderedMarkdownBytes {
		return template.HTML(html.EscapeString(source))
	}
	var rendered bytes.Buffer
	if err := safeMarkdownRenderer.Convert([]byte(source), &rendered); err != nil {
		return template.HTML(html.EscapeString(source))
	}
	return template.HTML(renderedMarkdownPolicy.SanitizeBytes(rendered.Bytes()))
}
