package output

import (
	"context"
	"log/slog"
	"os"
	"sync"

	"golang.org/x/term"
)

// ConsoleMu serializes log and banner writes to console output.
var ConsoleMu sync.Mutex

// LockedHandler serializes console log writes with other console output.
type LockedHandler struct {
	Next slog.Handler
}

func (h LockedHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.Next.Enabled(ctx, level)
}

func (h LockedHandler) Handle(ctx context.Context, record slog.Record) error {
	ConsoleMu.Lock()
	defer ConsoleMu.Unlock()
	return h.Next.Handle(ctx, record)
}

func (h LockedHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return LockedHandler{Next: h.Next.WithAttrs(attrs)}
}

func (h LockedHandler) WithGroup(name string) slog.Handler {
	return LockedHandler{Next: h.Next.WithGroup(name)}
}

// ColorEnabled applies the shared color priority for the current stdout.
func ColorEnabled(forceColor, configuredColor *bool) bool {
	return ColorAllowed(
		term.IsTerminal(int(os.Stdout.Fd())),
		os.Getenv("NO_COLOR") != "",
		os.Getenv("TERM") == "dumb",
		forceColor,
		configuredColor,
	)
}

// EmojiEnabled applies the shared emoji capability and configuration gates.
func EmojiEnabled(configuredEmoji *bool) bool {
	return EmojiAllowed(
		term.IsTerminal(int(os.Stdout.Fd())),
		os.Getenv("NO_COLOR") != "",
		os.Getenv("TERM") == "dumb",
		configuredEmoji,
	)
}

// ColorAllowed resolves policy independently of process terminal state.
func ColorAllowed(tty, noColor, dumbTerm bool, forceColor, configuredColor *bool) bool {
	if !tty || noColor {
		return false
	}
	if forceColor != nil {
		return *forceColor
	}
	if dumbTerm {
		return false
	}
	return configuredColor == nil || *configuredColor
}

// EmojiAllowed resolves policy independently of process terminal state.
func EmojiAllowed(tty, noColor, dumbTerm bool, configuredEmoji *bool) bool {
	if !tty || noColor || dumbTerm {
		return false
	}
	return configuredEmoji == nil || *configuredEmoji
}
