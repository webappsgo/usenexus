package tui

import (
	"charm.land/lipgloss/v2"
	commontheme "github.com/webappsgo/usenexus/src/common/theme"
)

// TUIStyles contains styles for the client's terminal views.
type TUIStyles struct {
	Base     lipgloss.Style
	Title    lipgloss.Style
	Selected lipgloss.Style
	Error    lipgloss.Style
	Success  lipgloss.Style
	Warning  lipgloss.Style
	Muted    lipgloss.Style
	Border   lipgloss.Style
}

// StylesFromTerminalPalette applies the palette only when terminal color is enabled.
func StylesFromTerminalPalette(p commontheme.TerminalPalette, colorEnabled bool) TUIStyles {
	if !colorEnabled {
		return TUIStyles{
			Base:     lipgloss.NewStyle(),
			Title:    lipgloss.NewStyle().Bold(true),
			Selected: lipgloss.NewStyle(),
			Error:    lipgloss.NewStyle(),
			Success:  lipgloss.NewStyle(),
			Warning:  lipgloss.NewStyle(),
			Muted:    lipgloss.NewStyle(),
			Border:   lipgloss.NewStyle(),
		}
	}
	return TUIStyles{
		Base:     lipgloss.NewStyle().Foreground(lipgloss.Color(p.Foreground)),
		Title:    lipgloss.NewStyle().Foreground(lipgloss.Color(p.Primary)).Bold(true),
		Selected: lipgloss.NewStyle().Reverse(true),
		Error:    lipgloss.NewStyle().Foreground(lipgloss.Color(p.Error)),
		Success:  lipgloss.NewStyle().Foreground(lipgloss.Color(p.Success)),
		Warning:  lipgloss.NewStyle().Foreground(lipgloss.Color(p.Warning)),
		Muted:    lipgloss.NewStyle().Foreground(lipgloss.Color(p.Muted)),
		Border:   lipgloss.NewStyle().BorderForeground(lipgloss.Color(p.Border)),
	}
}
