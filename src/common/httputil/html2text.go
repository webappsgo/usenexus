package httputil

import (
	"bytes"
	"fmt"
	"html"
	"strings"
	"unicode"

	xhtml "golang.org/x/net/html"
)

// NoJSHTML returns the server-rendered HTML with executable scripts removed.
func NoJSHTML(htmlSrc string) string {
	doc, err := xhtml.Parse(strings.NewReader(htmlSrc))
	if err != nil {
		return htmlSrc
	}
	var removeScripts func(*xhtml.Node)
	removeScripts = func(parent *xhtml.Node) {
		for child := parent.FirstChild; child != nil; {
			next := child.NextSibling
			if child.Type == xhtml.ElementNode && strings.EqualFold(child.Data, "script") {
				parent.RemoveChild(child)
			} else {
				if child.Type == xhtml.ElementNode {
					attributes := child.Attr[:0]
					for _, attr := range child.Attr {
						key, value := strings.ToLower(attr.Key), strings.TrimSpace(strings.ToLower(attr.Val))
						if strings.HasPrefix(key, "on") || ((key == "href" || key == "src") && strings.HasPrefix(value, "javascript:")) {
							continue
						}
						attributes = append(attributes, attr)
					}
					child.Attr = attributes
				}
				removeScripts(child)
			}
			child = next
		}
	}
	removeScripts(doc)
	var out bytes.Buffer
	if err := xhtml.Render(&out, doc); err != nil {
		return htmlSrc
	}
	return out.String()
}

// HTML2TextConverter converts rendered HTML to readable terminal text.
func HTML2TextConverter(htmlSrc string, width int) string {
	if width < 20 {
		width = 80
	}
	doc, err := xhtml.Parse(strings.NewReader(htmlSrc))
	if err != nil {
		return strings.TrimSpace(stripTags(htmlSrc))
	}
	var out strings.Builder
	convertNode(&out, doc, width, 0)
	return strings.TrimSpace(collapseBlankLines(out.String())) + "\n"
}

func convertNode(out *strings.Builder, n *xhtml.Node, width, indent int) {
	if n.Type == xhtml.ElementNode {
		switch n.Data {
		case "head", "title", "meta", "link", "script", "style", "form", "input", "button", "select", "textarea", "noscript":
			return
		case "h1":
			text := nodeText(n)
			line := strings.Repeat("═", width)
			out.WriteString(line + "\n" + centerText(strings.ToUpper(text), width) + "\n" + line + "\n\n")
			return
		case "h2":
			out.WriteString("─── " + nodeText(n) + " ───\n\n")
			return
		case "h3":
			out.WriteString("► " + nodeText(n) + "\n\n")
			return
		case "p":
			writeWrapped(out, nodeInlineText(n), width-indent)
			out.WriteString("\n\n")
			return
		case "ul", "ol":
			convertList(out, n, width, indent, n.Data == "ol")
			return
		case "a":
			text := nodeText(n)
			href := attribute(n, "href")
			if href != "" {
				out.WriteString(text + " [" + href + "]")
			} else {
				out.WriteString(text)
			}
			return
		case "strong", "b":
			out.WriteString("*" + nodeText(n) + "*")
			return
		case "em", "i":
			out.WriteString("_" + nodeText(n) + "_")
			return
		case "code":
			out.WriteString("`" + nodeText(n) + "`")
			return
		case "pre":
			for _, line := range strings.Split(nodeRawText(n), "\n") {
				out.WriteString("    " + strings.TrimRight(line, " \t") + "\n")
			}
			out.WriteString("\n")
			return
		case "table":
			convertTable(out, n, width)
			return
		case "hr":
			out.WriteString(strings.Repeat("─", width) + "\n\n")
			return
		case "blockquote":
			for _, line := range strings.Split(nodeText(n), "\n") {
				out.WriteString("│ " + line + "\n")
			}
			out.WriteString("\n")
			return
		case "br":
			out.WriteByte('\n')
			return
		case "li":
			out.WriteString(strings.Repeat(" ", indent) + "• " + nodeText(n) + "\n")
			return
		}
	}
	if n.Type == xhtml.TextNode {
		text := strings.Join(strings.Fields(n.Data), " ")
		if text != "" {
			if out.Len() > 0 && !strings.HasSuffix(out.String(), "\n") && !strings.HasSuffix(out.String(), " ") {
				out.WriteByte(' ')
			}
			out.WriteString(text)
		}
		return
	}
	for child := n.FirstChild; child != nil; child = child.NextSibling {
		convertNode(out, child, width, indent)
	}
}

func convertList(out *strings.Builder, n *xhtml.Node, width, indent int, ordered bool) {
	index := 1
	for child := n.FirstChild; child != nil; child = child.NextSibling {
		if child.Type != xhtml.ElementNode || child.Data != "li" {
			continue
		}
		prefix := strings.Repeat(" ", indent) + "• "
		if ordered {
			prefix = fmt.Sprintf("%s%d. ", strings.Repeat(" ", indent), index)
		}
		lines := wrapWords(nodeText(child), width-runeWidth(prefix))
		if len(lines) > 0 {
			out.WriteString(prefix + lines[0] + "\n")
			for _, line := range lines[1:] {
				out.WriteString(strings.Repeat(" ", runeWidth(prefix)) + line + "\n")
			}
		}
		index++
	}
	out.WriteByte('\n')
}

func convertTable(out *strings.Builder, table *xhtml.Node, width int) {
	rows := make([][]string, 0)
	var walk func(*xhtml.Node)
	walk = func(n *xhtml.Node) {
		if n.Type == xhtml.ElementNode && n.Data == "tr" {
			row := make([]string, 0)
			for cell := n.FirstChild; cell != nil; cell = cell.NextSibling {
				if cell.Type == xhtml.ElementNode && (cell.Data == "td" || cell.Data == "th") {
					row = append(row, nodeText(cell))
				}
			}
			if len(row) != 0 {
				rows = append(rows, row)
			}
			return
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(table)
	if len(rows) == 0 {
		return
	}
	cols := 0
	for _, row := range rows {
		if len(row) > cols {
			cols = len(row)
		}
	}
	widths := make([]int, cols)
	for _, row := range rows {
		for i, value := range row {
			if n := runeWidth(value); n > widths[i] {
				widths[i] = n
			}
		}
	}
	for i := range widths {
		if widths[i] < 1 {
			widths[i] = 1
		}
	}
	for rowIndex, row := range rows {
		out.WriteString("│")
		for i, colWidth := range widths {
			value := ""
			if i < len(row) {
				value = row[i]
			}
			out.WriteString(" " + value + strings.Repeat(" ", colWidth-runeWidth(value)+1) + "│")
		}
		out.WriteByte('\n')
		if rowIndex == 0 {
			out.WriteString("├")
			for i, colWidth := range widths {
				if i > 0 {
					out.WriteString("┼")
				}
				out.WriteString(strings.Repeat("─", colWidth+2))
			}
			out.WriteString("┤\n")
		}
	}
	_ = width
	out.WriteByte('\n')
}

func nodeText(n *xhtml.Node) string {
	var out strings.Builder
	var walk func(*xhtml.Node)
	walk = func(current *xhtml.Node) {
		if current.Type == xhtml.TextNode {
			out.WriteString(current.Data)
			out.WriteByte(' ')
			return
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(n)
	return strings.Join(strings.Fields(out.String()), " ")
}

func nodeInlineText(n *xhtml.Node) string {
	var out strings.Builder
	var walk func(*xhtml.Node)
	walk = func(current *xhtml.Node) {
		if current.Type == xhtml.TextNode {
			out.WriteString(current.Data)
			return
		}
		if current.Type == xhtml.ElementNode {
			switch current.Data {
			case "script", "style", "form", "input", "button", "select", "textarea", "noscript":
				return
			case "a":
				var text strings.Builder
				for child := current.FirstChild; child != nil; child = child.NextSibling {
					var part strings.Builder
					writeInline(&part, child)
					text.WriteString(part.String())
				}
				label := strings.Join(strings.Fields(text.String()), " ")
				href := attribute(current, "href")
				if href != "" {
					out.WriteString(label + " [" + href + "]")
				} else {
					out.WriteString(label)
				}
				return
			case "strong", "b":
				out.WriteString("*")
				for child := current.FirstChild; child != nil; child = child.NextSibling {
					walk(child)
				}
				out.WriteString("*")
				return
			case "em", "i":
				out.WriteString("_")
				for child := current.FirstChild; child != nil; child = child.NextSibling {
					walk(child)
				}
				out.WriteString("_")
				return
			case "code":
				out.WriteString("`")
				for child := current.FirstChild; child != nil; child = child.NextSibling {
					walk(child)
				}
				out.WriteString("`")
				return
			case "br":
				out.WriteByte(' ')
				return
			}
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(n)
	return strings.Join(strings.Fields(out.String()), " ")
}

func writeInline(out *strings.Builder, n *xhtml.Node) {
	if n.Type == xhtml.TextNode {
		out.WriteString(n.Data)
		return
	}
	for child := n.FirstChild; child != nil; child = child.NextSibling {
		writeInline(out, child)
	}
}

func nodeRawText(n *xhtml.Node) string {
	var out strings.Builder
	var walk func(*xhtml.Node)
	walk = func(current *xhtml.Node) {
		if current.Type == xhtml.TextNode {
			out.WriteString(current.Data)
			return
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(n)
	return out.String()
}

func attribute(n *xhtml.Node, name string) string {
	for _, attr := range n.Attr {
		if attr.Key == name {
			return attr.Val
		}
	}
	return ""
}

func writeWrapped(out *strings.Builder, text string, width int) {
	for _, line := range wrapWords(text, width) {
		out.WriteString(line + "\n")
	}
}

func wrapWords(text string, width int) []string {
	if width < 1 {
		width = 80
	}
	words := strings.Fields(text)
	lines := make([]string, 0)
	line := ""
	for _, word := range words {
		if line != "" && runeWidth(line)+1+runeWidth(word) > width {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

func centerText(text string, width int) string {
	padding := (width - runeWidth(text)) / 2
	if padding < 0 {
		padding = 0
	}
	return strings.Repeat(" ", padding) + text
}

func runeWidth(text string) int {
	return len([]rune(text))
}

func collapseBlankLines(text string) string {
	lines := strings.Split(text, "\n")
	result := make([]string, 0, len(lines))
	blanks := 0
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			blanks++
			if blanks > 2 {
				continue
			}
		} else {
			blanks = 0
		}
		result = append(result, strings.TrimRightFunc(line, unicode.IsSpace))
	}
	return strings.Join(result, "\n")
}

func stripTags(source string) string {
	var out strings.Builder
	inside := false
	for _, r := range source {
		switch r {
		case '<':
			inside = true
		case '>':
			inside = false
		case '\n', '\r', '\t':
			if !inside {
				out.WriteByte(' ')
			}
		default:
			if !inside {
				out.WriteRune(r)
			}
		}
	}
	return html.UnescapeString(strings.Join(strings.Fields(out.String()), " "))
}
