package banner

import (
	"os"
	"strings"
	"testing"
)

func TestRenderAtWidthLayouts(t *testing.T) {
	banner := Banner{
		Groups: [][]Line{
			{{Plain: "usenexus · 1.2.3", Fancy: "🚀 usenexus · 📦 1.2.3"}},
			{{Icon: "🔧", Plain: "Running in mode: development"}},
			{{Icon: "📡", Plain: "Listening on https://news.example.test"}},
		},
		Micro: "usenexus https://news.example.test",
		After: []string{"Admin token (shown once): adm_abcdefghijklmnopqrstuvwxyzABCDEF"},
	}
	tests := []struct {
		name       string
		width      int
		plain      bool
		contains   []string
		notContain []string
	}{
		{name: "plain", width: 100, plain: true, contains: []string{"usenexus · 1.2.3", "Admin token (shown once)"}, notContain: []string{"🚀", "╭"}},
		{name: "small", width: 39, contains: []string{"usenexus https://news.example.test"}, notContain: []string{"Running in mode", "🚀", "╭"}},
		{name: "medium", width: 59, contains: []string{"usenexus · 1.2.3", "Running in mode"}, notContain: []string{"🚀", "╭"}},
		{name: "large", width: 79, contains: []string{"🚀 usenexus", "🔧 Running in mode"}, notContain: []string{"╭"}},
		{name: "x-large", width: 100, contains: []string{"╭", "├", "╰", "🚀 usenexus"}, notContain: []string{"Admin token (shown once): adm_abcdefghijklmnopqrstuvwxyzABCDEF│"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := renderAtWidth(banner, test.width, test.plain)
			for _, value := range test.contains {
				if !strings.Contains(got, value) {
					t.Errorf("rendered banner omitted %q: %q", value, got)
				}
			}
			for _, value := range test.notContain {
				if strings.Contains(got, value) {
					t.Errorf("rendered banner unexpectedly contains %q: %q", value, got)
				}
			}
			if !strings.HasSuffix(got, "Admin token (shown once): adm_abcdefghijklmnopqrstuvwxyzABCDEF\n") {
				t.Errorf("after-lines were not printed after the banner: %q", got)
			}
		})
	}
}

func TestRenderAtWidthWrapsLongLinesWhenBoxDoesNotFit(t *testing.T) {
	long := "Listening on https://a-very-long-host-name.example.test:8443/path"
	banner := Banner{Groups: [][]Line{{{Icon: "📡", Plain: long}}}}
	got := renderAtWidth(banner, 60, false)
	for _, line := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
		if width := displayWidth(line); width > 60 {
			t.Errorf("wrapped line width = %d, exceeds terminal width: %q", width, line)
		}
	}
}

func TestRenderKeepsPipeOutputPlainWithForcedDecoration(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "")
	originalStdout := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	t.Cleanup(func() {
		os.Stdout = originalStdout
		_ = reader.Close()
		_ = writer.Close()
	})

	enabled := true
	got := Render(Banner{
		Groups: [][]Line{{
			{Icon: "🚀", Plain: "usenexus · 1.2.3"},
			{Icon: "📡", Plain: "Listening on https://news.example.test"},
		}},
		ConfiguredEmoji: &enabled,
		ColorOverride:   &enabled,
		ConfiguredColor: &enabled,
	})
	for _, forbidden := range []string{"\x1b[", "🚀", "📡", "╭", "╮", "╰", "╯"} {
		if strings.Contains(got, forbidden) {
			t.Errorf("forced banner contains %q in pipe mode: %q", forbidden, got)
		}
	}
}

func displayWidth(value string) int {
	width := 0
	for _, character := range value {
		if character >= 0x1F300 && character <= 0x1FAFF {
			width += 2
		} else {
			width++
		}
	}
	return width
}
