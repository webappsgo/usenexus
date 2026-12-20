//go:build linux

package banner

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func openBannerPseudoTerminal(t *testing.T) *os.File {
	t.Helper()

	masterFD, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open pseudo-terminal master: %v", err)
	}
	master := os.NewFile(uintptr(masterFD), "banner-pty-master")
	t.Cleanup(func() { _ = master.Close() })
	if err := unix.IoctlSetPointerInt(masterFD, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatalf("unlock pseudo-terminal: %v", err)
	}
	terminalNumber, err := unix.IoctlGetInt(masterFD, unix.TIOCGPTN)
	if err != nil {
		t.Fatalf("read pseudo-terminal number: %v", err)
	}
	slave, err := os.OpenFile(filepath.Join("/dev/pts", strconv.Itoa(terminalNumber)), os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open pseudo-terminal slave: %v", err)
	}
	t.Cleanup(func() { _ = slave.Close() })
	return slave
}

func TestRenderUsesLivePseudoTerminalWidthAndColorPolicy(t *testing.T) {
	slave := openBannerPseudoTerminal(t)
	previousStdout := os.Stdout
	os.Stdout = slave
	t.Cleanup(func() { os.Stdout = previousStdout })
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")

	emojis, colorOff, colorOn := true, false, true
	banner := Banner{
		Groups: [][]Line{{
			{Plain: "usenexus · 1.2.3", Fancy: "🚀 usenexus · 📦 1.2.3"},
			{Icon: "🔧", Plain: "mode: development"},
			{Icon: "📡", Plain: "listening on: https://example.test"},
		}},
		MicroName:       "usenexus",
		MicroURL:        "https://a-long-host-name.example.test",
		After:           []string{"Setup URL: https://example.test/server/setup"},
		ConfiguredEmoji: &emojis,
		ConfiguredColor: &colorOff,
	}
	widths := []struct {
		width       uint16
		want        []string
		unwanted    []string
		wantBox     bool
		wantMicro   bool
		lineMaxSize int
	}{
		{width: 39, want: []string{"usenexus", "https://a-long-host-name.example.test", "Setup URL:"}, unwanted: []string{"mode: development", "🚀", "╭"}, wantMicro: true, lineMaxSize: 39},
		{width: 40, want: []string{"usenexus · 1.2.3", "mode: development", "listening on:"}, unwanted: []string{"🚀", "📡", "╭"}, lineMaxSize: 40},
		{width: 59, want: []string{"mode: development"}, unwanted: []string{"🚀", "╭"}, lineMaxSize: 59},
		{width: 60, want: []string{"🚀 usenexus", "🔧 mode: development", "📡 listening on:"}, unwanted: []string{"╭"}, lineMaxSize: 60},
		{width: 79, want: []string{"🚀 usenexus"}, unwanted: []string{"╭"}, lineMaxSize: 79},
		{width: 80, want: []string{"╭", "╰", "🚀 usenexus"}, unwanted: []string{"├"}, wantBox: true, lineMaxSize: 80},
	}
	for _, test := range widths {
		t.Run(strconv.Itoa(int(test.width))+"_columns", func(t *testing.T) {
			if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Col: test.width, Row: 1}); err != nil {
				t.Fatalf("set pseudo-terminal width: %v", err)
			}
			got := Render(banner)
			for _, value := range test.want {
				if !strings.Contains(got, value) {
					t.Errorf("banner omitted %q: %q", value, got)
				}
			}
			for _, value := range test.unwanted {
				if strings.Contains(got, value) {
					t.Errorf("banner unexpectedly contains %q: %q", value, got)
				}
			}
			if strings.Contains(got, "\x1b[") {
				t.Errorf("configured color-off emitted ANSI codes: %q", got)
			}
			if !strings.HasSuffix(strings.ReplaceAll(got, "\n", ""), "Setup URL: https://example.test/server/setup") {
				t.Errorf("setup URL is not the final disclosure: %q", got)
			}
			for _, line := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
				if width := displayWidth(line); width > test.lineMaxSize {
					t.Errorf("line width %d exceeds %d columns: %q", width, test.lineMaxSize, line)
				}
			}
			if test.wantMicro && strings.Contains(got, "mode:") {
				t.Errorf("small layout rendered detail lines instead of the micro line: %q", got)
			}
			if test.wantBox && !strings.Contains(got, "╭") {
				t.Errorf("x-large layout omitted its fitted box: %q", got)
			}
		})
	}

	if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Col: 100, Row: 24}); err != nil {
		t.Fatalf("set pseudo-terminal width: %v", err)
	}
	banner.ColorOverride = &colorOn
	banner.ConfiguredColor = &colorOn
	got := Render(banner)
	if !strings.Contains(got, "\x1b[") || !strings.Contains(got, "🚀") || !strings.Contains(got, "╭") {
		t.Fatalf("capable TTY did not render configured color, icons, and the box: %q", got)
	}

	t.Setenv("TERM", "dumb")
	got = Render(banner)
	if !strings.Contains(got, "\x1b[") || strings.Contains(got, "🚀") || strings.Contains(got, "╭") {
		t.Fatalf("TERM=dumb color override changed layout or failed to enable ANSI only: %q", got)
	}

	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "1")
	got = Render(banner)
	for _, forbidden := range []string{"\x1b[", "🚀", "╭"} {
		if strings.Contains(got, forbidden) {
			t.Errorf("NO_COLOR output contains %q: %q", forbidden, got)
		}
	}
}
