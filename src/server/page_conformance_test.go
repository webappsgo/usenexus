package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"golang.org/x/net/html"
)

func checkPublicPageConformance(t *testing.T, router chi.Router, pagePath, body string) {
	t.Helper()
	document, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parse rendered page: %v", err)
	}
	var mains, headings, publicHeaders, publicFooters int
	var publicNavigations, navigationSkipLinks int
	var toastContainers, runtimeStylesheets int
	var labelsByID = make(map[string]bool)
	var controlsInsideLabels = make(map[*html.Node]bool)
	var controls []*html.Node
	var forms []*html.Node
	var tables []*html.Node
	var images []*html.Node
	var scripts []*html.Node
	var styles []*html.Node
	var links []*html.Node
	var cards []*html.Node
	var breadcrumbs []*html.Node
	var bodyNode *html.Node
	var main *html.Node
	var header *html.Node
	var walk func(*html.Node, bool, bool)
	walk = func(node *html.Node, inTableWrapper, inLabel bool) {
		if node.Type == html.ElementNode {
			attrs := htmlAttributes(node)
			switch node.Data {
			case "body":
				bodyNode = node
			case "main":
				mains++
				main = node
				if !hasClass(attrs["class"], "site-main") {
					t.Error("main landmark does not use site-main")
				}
			case "h1":
				headings++
			case "header":
				if strings.Contains(attrs["class"], "site-header") {
					publicHeaders++
					header = node
				}
			case "footer":
				if hasClass(attrs["class"], "site-footer") {
					publicFooters++
				}
			case "label":
				if attrs["for"] != "" {
					labelsByID[attrs["for"]] = true
				}
			case "input", "select", "textarea":
				if attrs["type"] != "hidden" {
					controls = append(controls, node)
					if inLabel {
						controlsInsideLabels[node] = true
					}
				}
			case "form":
				forms = append(forms, node)
			case "section":
				if hasClass(attrs["class"], "section-card") {
					cards = append(cards, node)
				}
			case "nav":
				if attrs["id"] == "navigation" {
					publicNavigations++
				}
				if hasClass(attrs["class"], "breadcrumb") {
					breadcrumbs = append(breadcrumbs, node)
				}
			case "table":
				tables = append(tables, node)
			case "img":
				images = append(images, node)
			case "script":
				scripts = append(scripts, node)
			case "style":
				styles = append(styles, node)
			case "a":
				links = append(links, node)
				if attrs["href"] == "#navigation" {
					navigationSkipLinks++
				}
			case "div":
				if attrs["id"] == "toast-container" {
					toastContainers++
				}
			}
			if node.Data == "link" && strings.Contains(attrs["href"], "/static/css/runtime.css") {
				runtimeStylesheets++
			}
			if _, exists := attrs["style"]; exists {
				t.Errorf("inline style attribute on <%s>", node.Data)
			}
			for name := range attrs {
				if strings.HasPrefix(strings.ToLower(name), "on") {
					t.Errorf("inline event attribute %q on <%s>", name, node.Data)
				}
			}
			inTableWrapper = inTableWrapper || node.Data == "div" && hasClass(attrs["class"], "table-wrapper")
			inLabel = inLabel || node.Data == "label"
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child, inTableWrapper, inLabel)
		}
	}
	walk(document, false, false)
	if mains != 1 || main == nil {
		t.Errorf("rendered page has %d main landmarks, want one", mains)
	}
	if headings != 1 {
		t.Errorf("rendered page has %d h1 headings, want one", headings)
	}
	if toastContainers != 1 {
		t.Errorf("rendered page has %d toast containers, want one", toastContainers)
	}
	if runtimeStylesheets != 1 {
		t.Errorf("rendered page has %d runtime stylesheets, want one", runtimeStylesheets)
	}
	if publicNavigations != 1 || navigationSkipLinks != 1 {
		t.Errorf("public page has %d #navigation landmarks and %d skip links to it, want one each", publicNavigations, navigationSkipLinks)
	}
	if publicHeaders != 1 || header == nil {
		t.Errorf("rendered page has %d public headers, want one", publicHeaders)
	} else {
		children := elementChildren(header)
		want := []string{"a:site-brand", "nav:nav-links", "label:nav-toggle", "div:site-header-actions"}
		if len(children) < len(want) {
			t.Errorf("public header has %d elements, want at least %d", len(children), len(want))
		} else {
			for index, expected := range want {
				attrs := htmlAttributes(children[index])
				actual := children[index].Data + ":" + attrs["class"]
				if index == 2 {
					actual = children[index].Data + ":" + attrs["for"]
				}
				if actual != expected {
					t.Errorf("public header element %d is %q, want %q", index+1, actual, expected)
				}
			}
		}
	}
	if publicFooters != 1 {
		t.Errorf("rendered page has %d public footers, want one", publicFooters)
	}
	if bodyNode != nil {
		focusable := firstFocusableElements(bodyNode, 2)
		if len(focusable) != 2 || !hasClass(htmlAttributes(focusable[0])["class"], "skip-link") || htmlAttributes(focusable[0])["href"] != "#main-content" || !hasClass(htmlAttributes(focusable[1])["class"], "skip-link") || htmlAttributes(focusable[1])["href"] != "#navigation" {
			t.Error("skip links are not the first focusable elements in the required order")
		}
		bodyChildren := elementChildren(bodyNode)
		footerIndex, trackingIndex, trackingCount := -1, -1, 0
		for index, child := range bodyChildren {
			attrs := htmlAttributes(child)
			if child.Data == "footer" && hasClass(attrs["class"], "site-footer") {
				footerIndex = index
			}
			if child.Data == "noscript" {
				trackingIndex = index
				trackingCount++
			}
		}
		if trackingCount > 1 {
			t.Errorf("body has %d direct noscript elements, want at most one tracking pixel", trackingCount)
		}
		if trackingCount == 1 && (footerIndex < 0 || trackingIndex <= footerIndex) {
			t.Error("tracking noscript is not after the public footer")
		}
	}
	if main != nil {
		pageTitle := false
		var findTitle func(*html.Node)
		findTitle = func(node *html.Node) {
			if node.Type == html.ElementNode && node.Data == "h1" && hasClass(htmlAttributes(node)["class"], "page-title") {
				pageTitle = true
			}
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				findTitle(child)
			}
		}
		findTitle(main)
		if !pageTitle {
			t.Error("main landmark has no h1.page-title")
		}
	}
	for _, control := range controls {
		attrs := htmlAttributes(control)
		id := attrs["id"]
		if id == "" && !controlsInsideLabels[control] || id != "" && !labelsByID[id] && !controlsInsideLabels[control] {
			t.Errorf("<%s> control %q has no associated label", control.Data, attrs["name"])
		}
	}
	for _, form := range forms {
		attrs := htmlAttributes(form)
		if strings.EqualFold(attrs["method"], http.MethodPost) && !formHasCSRF(form) {
			t.Errorf("POST form %q has no csrf_token", attrs["action"])
		}
	}
	for _, card := range cards {
		attrs := htmlAttributes(card)
		labelID := attrs["aria-labelledby"]
		if labelID == "" || !hasHeadingID(card, labelID) {
			t.Errorf("section-card %q has no matching h2 heading", attrs["id"])
		}
	}
	for _, table := range tables {
		if !hasDescendantElement(table, "thead") {
			t.Error("table has no thead")
		}
		if !hasAncestorClass(table, "table-wrapper") {
			t.Error("table is not inside .table-wrapper")
		}
	}
	for _, image := range images {
		if _, exists := htmlAttributes(image)["alt"]; !exists {
			t.Error("image has no alt attribute")
		}
	}
	for _, script := range scripts {
		attrs := htmlAttributes(script)
		if attrs["type"] == "application/ld+json" || attrs["src"] != "" {
			continue
		}
		if strings.TrimSpace(textContent(script)) != "" {
			t.Error("page contains an executable inline script")
		}
	}
	if len(styles) > 0 {
		t.Error("page contains a style element")
	}
	expectedHub := ""
	if strings.HasPrefix(pagePath, "/server/preferences/") {
		expectedHub = "/server/preferences"
	} else if strings.HasPrefix(pagePath, "/server/help/") {
		expectedHub = "/server/help"
	}
	if expectedHub == "" && len(breadcrumbs) != 0 {
		t.Errorf("hub or top-level page %q has a breadcrumb", pagePath)
	}
	if expectedHub != "" {
		if len(breadcrumbs) != 1 {
			t.Errorf("subpage %q has %d breadcrumb navs, want one", pagePath, len(breadcrumbs))
		} else {
			breadcrumbLinks := elementChildren(breadcrumbs[0])
			if len(breadcrumbLinks) != 1 || breadcrumbLinks[0].Data != "a" || htmlAttributes(breadcrumbLinks[0])["href"] != expectedHub {
				t.Errorf("subpage %q breadcrumb does not link only to %q", pagePath, expectedHub)
			}
		}
	}
	for _, link := range links {
		href := htmlAttributes(link)["href"]
		parsed, err := url.Parse(href)
		if err != nil || href == "" || parsed.IsAbs() || parsed.Path == "" || strings.HasPrefix(parsed.Path, "//") {
			continue
		}
		if strings.HasPrefix(parsed.Path, "/static/") || parsed.Path == "/" {
			continue
		}
		if !router.Match(chi.NewRouteContext(), http.MethodGet, parsed.Path) {
			t.Errorf("internal link %q does not resolve to a GET route", href)
		}
	}
}

func checkAdminPageConformance(t *testing.T, pagePath, body string) {
	t.Helper()
	document, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parse rendered admin page: %v", err)
	}
	var main, header, sidebar, footer *html.Node
	var mainCount, headerCount, sidebarCount, footerCount int
	var toastContainers, runtimeStylesheets int
	var headings int
	var styles []*html.Node
	var scripts []*html.Node
	var cards []*html.Node
	var focusRoot *html.Node
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode {
			attrs := htmlAttributes(node)
			switch node.Data {
			case "body":
				focusRoot = node
			case "main":
				if attrs["id"] == "main-content" {
					mainCount++
					main = node
					if !hasClass(attrs["class"], "site-main") {
						t.Error("admin main landmark does not use site-main")
					}
				}
			case "header":
				if hasClass(attrs["class"], "topbar") {
					headerCount++
					header = node
				}
			case "nav":
				if hasClass(attrs["class"], "sidebar") {
					sidebarCount++
					sidebar = node
				}
			case "footer":
				if hasClass(attrs["class"], "admin-footer") {
					footerCount++
					footer = node
				}
			case "h1":
				headings++
				if !hasClass(attrs["class"], "page-title") {
					t.Error("admin page h1 does not use page-title")
				}
			case "section":
				if hasClass(attrs["class"], "section-card") {
					cards = append(cards, node)
				}
			case "style":
				styles = append(styles, node)
			case "script":
				scripts = append(scripts, node)
			case "div":
				if attrs["id"] == "toast-container" {
					toastContainers++
				}
			case "link":
				if strings.Contains(attrs["href"], "/static/css/runtime.css") {
					runtimeStylesheets++
				}
			}
			if _, exists := attrs["style"]; exists {
				t.Errorf("inline style attribute on admin <%s>", node.Data)
			}
			for name := range attrs {
				if strings.HasPrefix(strings.ToLower(name), "on") {
					t.Errorf("inline event attribute %q on admin <%s>", name, node.Data)
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(document)
	if mainCount != 1 || main == nil {
		t.Errorf("admin page has %d main#main-content landmarks, want one", mainCount)
	}
	if headerCount != 1 || sidebarCount != 1 || footerCount != 1 || header == nil || sidebar == nil || footer == nil {
		t.Errorf("admin chrome landmark counts are header=%d sidebar=%d footer=%d, want one each", headerCount, sidebarCount, footerCount)
	}
	if headings != 1 {
		t.Errorf("admin page has %d h1 headings, want one", headings)
	}
	for _, card := range cards {
		attrs := htmlAttributes(card)
		labelID := attrs["aria-labelledby"]
		if labelID == "" || !hasHeadingID(card, labelID) {
			content := strings.TrimSpace(textContent(card))
			if len(content) > 120 {
				content = content[:120]
			}
			t.Errorf("admin page %s section-card %q has no matching h2 heading; content begins %q", pagePath, attrs["id"], content)
		}
	}
	if toastContainers != 1 {
		t.Errorf("admin page has %d toast containers, want one", toastContainers)
	}
	if runtimeStylesheets != 1 {
		t.Errorf("admin page has %d runtime stylesheets, want one", runtimeStylesheets)
	}
	if focusRoot != nil {
		focusable := firstFocusableElements(focusRoot, 2)
		if len(focusable) != 2 || !hasClass(htmlAttributes(focusable[0])["class"], "skip-link") || htmlAttributes(focusable[0])["href"] != "#main-content" || !hasClass(htmlAttributes(focusable[1])["class"], "skip-link") || htmlAttributes(focusable[1])["href"] != "#admin-navigation" {
			t.Error("admin skip links are not the first focusable elements in the required order")
		}
	}
	if len(styles) > 0 {
		t.Error("admin page contains a style element")
	}
	for _, script := range scripts {
		attrs := htmlAttributes(script)
		if attrs["type"] != "application/ld+json" && attrs["src"] == "" && strings.TrimSpace(textContent(script)) != "" {
			t.Error("admin page contains an executable inline script")
		}
	}
}

func elementChildren(node *html.Node) []*html.Node {
	var elements []*html.Node
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode {
			elements = append(elements, child)
		}
	}
	return elements
}

func firstFocusableElements(root *html.Node, limit int) []*html.Node {
	var elements []*html.Node
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if len(elements) >= limit {
			return
		}
		if node.Type == html.ElementNode {
			attrs := htmlAttributes(node)
			focusable := node.Data == "a" && attrs["href"] != "" || node.Data == "button" || node.Data == "select" || node.Data == "textarea" || node.Data == "input" && attrs["type"] != "hidden" || attrs["tabindex"] != "" && attrs["tabindex"] != "-1"
			if focusable && attrs["disabled"] == "" && attrs["aria-hidden"] != "true" && attrs["hidden"] == "" {
				elements = append(elements, node)
			}
		}
		for child := node.FirstChild; child != nil && len(elements) < limit; child = child.NextSibling {
			walk(child)
		}
	}
	walk(root)
	return elements
}

func hasHeadingID(node *html.Node, id string) bool {
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode && (child.Data == "h2" || child.Data == "h3") && htmlAttributes(child)["id"] == id {
			return true
		}
		if hasHeadingID(child, id) {
			return true
		}
	}
	return false
}

func htmlAttributes(node *html.Node) map[string]string {
	attrs := make(map[string]string, len(node.Attr))
	for _, attr := range node.Attr {
		attrs[attr.Key] = attr.Val
	}
	return attrs
}

func hasClass(classes, expected string) bool {
	for _, className := range strings.Fields(classes) {
		if className == expected {
			return true
		}
	}
	return false
}

func formHasCSRF(form *html.Node) bool {
	var found bool
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "input" {
			if htmlAttributes(node)["name"] == "csrf_token" {
				found = true
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(form)
	return found
}

func hasDescendantElement(node *html.Node, name string) bool {
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode && child.Data == name || hasDescendantElement(child, name) {
			return true
		}
	}
	return false
}

func hasAncestorClass(node *html.Node, className string) bool {
	for parent := node.Parent; parent != nil; parent = parent.Parent {
		if parent.Type == html.ElementNode && hasClass(htmlAttributes(parent)["class"], className) {
			return true
		}
	}
	return false
}

func textContent(node *html.Node) string {
	var content strings.Builder
	var walk func(*html.Node)
	walk = func(current *html.Node) {
		if current.Type == html.TextNode {
			content.WriteString(current.Data)
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(node)
	return content.String()
}
