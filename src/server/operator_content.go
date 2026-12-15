package server

import (
	"bytes"
	stdhtml "html"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/microcosm-cc/bluemonday"
	"github.com/webappsgo/usenexus/src/config"
	xhtml "golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

var operatorHeadingPattern = regexp.MustCompile(`(?i)^h([1-6])$`)
var operatorParagraphPattern = regexp.MustCompile(`\n\s*\n`)

func operatorContentPolicy(includeDocumentElements bool) *bluemonday.Policy {
	policy := bluemonday.NewPolicy()
	policy.AllowElements("p", "br", "span", "div", "strong", "b", "em", "i", "u", "s", "small")
	policy.AllowElements("h2", "h3", "h4", "h5", "h6", "ul", "ol", "li")
	policy.AllowAttrs("href", "title", "target", "rel").OnElements("a")
	policy.AllowAttrs("src", "alt", "title", "width", "height").OnElements("img")
	policy.AllowAttrs("class", "id").Globally()
	policy.AllowURLSchemes("https")
	policy.AllowRelativeURLs(true)
	policy.RequireNoReferrerOnLinks(true)
	if includeDocumentElements {
		policy.AllowElements("table", "thead", "tbody", "tr", "th", "td", "pre", "code", "blockquote", "hr", "dl", "dt", "dd", "sup", "sub")
	}
	return policy
}

var operatorStrictPolicy = operatorContentPolicy(false)
var operatorPagePolicy = operatorContentPolicy(true)

func (a *App) operatorHTML(request *http.Request, name string) template.HTML {
	format, body, usable := a.operatorContentSource(request, name)
	if !usable || (name == "footer" && strings.TrimSpace(body) == "") {
		return ""
	}
	for variable, value := range a.operatorContentVariables() {
		body = strings.ReplaceAll(body, "{"+variable+"}", stdhtml.EscapeString(value))
	}
	return renderOperatorContent(name, format, body)
}

func (a *App) operatorContentSource(request *http.Request, name string) (string, string, bool) {
	if request == nil {
		return "", "", false
	}
	branding := a.configSnapshot().Server.Branding.Content
	var content config.BrandingPageContentConfig
	switch name {
	case "header":
		content = branding.Header
	case "about":
		content = branding.About
	case "privacy":
		content = branding.Privacy
	case "footer":
		content = branding.Footer
	case "terms":
		content = branding.Terms
	default:
		return "", "", false
	}
	if config.ValidateBrandingPageContent(name, content) != nil {
		return "", "", false
	}
	body := config.LocalizedBrandingPageBody(content, requestLanguage(request))
	for variable, value := range a.operatorContentVariables() {
		body = strings.ReplaceAll(body, "{"+variable+"}", value)
	}
	return content.Format, body, true
}

func (a *App) operatorContentVariables() map[string]string {
	version := nonempty(a.version, "devel")
	buildDate := ""
	if parsed, err := time.Parse(time.RFC3339, a.buildDate); err == nil {
		buildDate = parsed.Local().Format("January 02, 2006 at 15:04:05 MST")
	}
	onionAddress, i2pAddress := "", ""
	if a.overlayManager != nil {
		tor, i2p := a.overlayManager.Snapshot()
		if a.configSnapshot().Server.Tor.Expose && tor.Enabled && tor.Running {
			onionAddress = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(tor.Hostname)), ".")
		}
		if i2p.Enabled && i2p.Running {
			i2pAddress = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(i2p.Hostname)), ".")
		}
	}
	return map[string]string{
		"current_year":    time.Now().Format("2006"),
		"project_name":    "usenexus",
		"project_org":     "webappsgo",
		"project_version": version,
		"build_datetime":  buildDate,
		"onion_address":   onionAddress,
		"i2p_address":     i2pAddress,
	}
}

func renderOperatorContent(name, format, source string) template.HTML {
	if strings.TrimSpace(source) == "" {
		return ""
	}
	var rendered string
	switch format {
	case "md":
		rendered = string(renderSafeMarkdown(source))
	case "html":
		rendered = source
	case "txt":
		var paragraphs []string
		for _, paragraph := range operatorParagraphPattern.Split(strings.TrimSpace(source), -1) {
			paragraph = strings.TrimSpace(paragraph)
			if paragraph != "" {
				paragraphs = append(paragraphs, "<p>"+stdhtml.EscapeString(paragraph)+"</p>")
			}
		}
		rendered = strings.Join(paragraphs, "")
	default:
		return ""
	}
	if format != "md" {
		rendered = shiftOperatorHeadingsAndRemoveContactLinks(rendered)
	} else {
		rendered = removeOperatorContactLinks(rendered)
	}
	policy := operatorPagePolicy
	if name == "header" || name == "footer" {
		policy = operatorStrictPolicy
	}
	return template.HTML(policy.SanitizeBytes([]byte(rendered)))
}

func shiftOperatorHeadingsAndRemoveContactLinks(source string) string {
	return transformOperatorFragment(source, true)
}

func removeOperatorContactLinks(source string) string {
	return transformOperatorFragment(source, false)
}

func transformOperatorFragment(source string, shiftHeadings bool) string {
	context := &xhtml.Node{Type: xhtml.ElementNode, Data: "div", DataAtom: atom.Div}
	nodes, err := xhtml.ParseFragment(strings.NewReader(source), context)
	if err != nil {
		return stdhtml.EscapeString(source)
	}
	var output bytes.Buffer
	for _, node := range nodes {
		transformOperatorNode(node, shiftHeadings)
		if err := xhtml.Render(&output, node); err != nil {
			return stdhtml.EscapeString(source)
		}
	}
	return output.String()
}

func transformOperatorNode(node *xhtml.Node, shiftHeadings bool) {
	if node.Type == xhtml.ElementNode {
		if match := operatorHeadingPattern.FindStringSubmatch(node.Data); shiftHeadings && match != nil {
			level := int(match[1][0] - '0')
			if level < 5 {
				level += 2
			} else {
				level = 6
			}
			node.Data = "h" + string(rune('0'+level))
			node.DataAtom = atom.Lookup([]byte(node.Data))
		}
		if node.Data == "a" {
			for index := range node.Attr {
				if node.Attr[index].Key == "href" && isAdminContactPath(node.Attr[index].Val) {
					node.Attr = append(node.Attr[:index], node.Attr[index+1:]...)
					break
				}
			}
		}
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		transformOperatorNode(child, shiftHeadings)
	}
}

func isAdminContactPath(value string) bool {
	parsed, err := url.Parse(strings.TrimSpace(value))
	return err == nil && strings.EqualFold(strings.TrimSuffix(parsed.Path, "/"), "/server/contact")
}
