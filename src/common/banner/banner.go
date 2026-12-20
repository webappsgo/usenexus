package banner

import (
	"io"
	"os"
	"strings"

	"charm.land/lipgloss/v2"
	commonoutput "github.com/webappsgo/usenexus/src/common/output"
	"golang.org/x/term"
)

// Line describes the plain and decorated forms of one banner line.
type Line struct {
	Icon  string
	Plain string
	Fancy string
}

func (line Line) fancy() string {
	if line.Fancy != "" {
		return line.Fancy
	}
	if line.Icon != "" {
		return line.Icon + " " + line.Plain
	}
	return line.Plain
}

// Banner contains ordered groups and disclosures rendered by any binary.
type Banner struct {
	Groups          [][]Line
	Micro           string
	MicroName       string
	MicroURL        string
	MicroToken      string
	After           []string
	ForcePlain      bool
	ConfiguredEmoji *bool
	ColorOverride   *bool
	ConfiguredColor *bool
}

func Render(b Banner) string {
	fd := int(os.Stdout.Fd())
	width, _, sizeErr := term.GetSize(fd)
	plain := b.ForcePlain || !commonoutput.EmojiEnabled(b.ConfiguredEmoji) || sizeErr != nil
	value := renderAtWidth(b, width, plain)
	if commonoutput.ColorEnabled(b.ColorOverride, b.ConfiguredColor) {
		return "\x1b[36m" + value + "\x1b[0m"
	}
	return value
}

// Print writes a banner to stdout as one console write.
func Print(b Banner) error {
	return PrintTo(os.Stdout, b)
}

// PrintTo writes the complete banner as one console write.
func PrintTo(output io.Writer, b Banner) error {
	value := Render(b)
	commonoutput.ConsoleMu.Lock()
	defer commonoutput.ConsoleMu.Unlock()
	written, err := io.WriteString(output, value)
	if err == nil && written != len(value) {
		return io.ErrShortWrite
	}
	return err
}

func renderAtWidth(b Banner, width int, plain bool) string {
	var output strings.Builder
	writeLines := func(fancy bool) {
		for _, group := range b.Groups {
			for _, line := range group {
				value := line.Plain
				if fancy {
					value = line.fancy()
				}
				writeWrapped(&output, value, width)
			}
		}
	}

	switch {
	case plain:
		writeLines(false)
	case width < 40:
		if b.MicroName != "" || b.MicroURL != "" {
			combined := strings.TrimSpace(b.MicroName + " " + b.MicroURL)
			if width > 0 && lipgloss.Width(combined) <= width {
				writeWrapped(&output, combined, width)
			} else {
				if b.MicroName != "" {
					writeWrapped(&output, b.MicroName, width)
				}
				if b.MicroURL != "" {
					writeWrapped(&output, b.MicroURL, width)
				}
			}
		} else {
			writeWrapped(&output, b.Micro, width)
		}
		if b.MicroToken != "" {
			writeWrapped(&output, b.MicroToken, width)
		}
	case width < 60:
		writeLines(false)
	case width < 80:
		writeLines(true)
	default:
		if box, fits := renderBox(b.Groups, width); fits {
			output.WriteString(box)
		} else {
			writeLines(true)
		}
	}
	for _, line := range b.After {
		writeWrapped(&output, line, width)
	}
	return output.String()
}

func renderBox(groups [][]Line, width int) (string, bool) {
	innerWidth := 0
	for _, group := range groups {
		for _, line := range group {
			innerWidth = max(innerWidth, lipgloss.Width(line.fancy()))
		}
	}
	if innerWidth+6 > width {
		return "", false
	}
	bar := strings.Repeat("─", innerWidth+4)
	var output strings.Builder
	output.WriteString("╭" + bar + "╮\n")
	for _, group := range groups {
		for _, line := range group {
			value := line.fancy()
			output.WriteString("│  " + value + strings.Repeat(" ", innerWidth-lipgloss.Width(value)) + "  │\n")
		}
	}
	output.WriteString("╰" + bar + "╯\n")
	return output.String(), true
}

func writeWrapped(output *strings.Builder, value string, width int) {
	if width <= 0 || lipgloss.Width(value) <= width {
		output.WriteString(value)
		output.WriteByte('\n')
		return
	}
	var line strings.Builder
	lineWidth := 0
	for _, character := range value {
		characterWidth := lipgloss.Width(string(character))
		if lineWidth > 0 && lineWidth+characterWidth > width {
			output.WriteString(line.String())
			output.WriteByte('\n')
			line.Reset()
			lineWidth = 0
		}
		line.WriteRune(character)
		lineWidth += characterWidth
	}
	output.WriteString(line.String())
	output.WriteByte('\n')
}
