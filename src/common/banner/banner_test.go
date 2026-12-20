package banner

import (
	"bytes"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	commonoutput "github.com/webappsgo/usenexus/src/common/output"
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
		{name: "x-large", width: 100, contains: []string{"╭", "╰", "🚀 usenexus"}, notContain: []string{"├", "Admin token (shown once): adm_abcdefghijklmnopqrstuvwxyzABCDEF│"}},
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
			if !strings.HasSuffix(strings.ReplaceAll(got, "\n", ""), "Admin token (shown once): adm_abcdefghijklmnopqrstuvwxyzABCDEF") {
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

func TestRenderAtSmallWidthPrintsGeneratedTokenAlone(t *testing.T) {
	const token = "adm_abcdefghijklmnopqrstuvwxyzABCDEF"
	banner := Banner{Micro: "usenexus https://news.example.test", MicroToken: token}
	got := renderAtWidth(banner, 39, false)
	if got != "usenexus https://news.example.test\n"+token+"\n" {
		t.Fatalf("small banner = %q, want name/URL and raw token on separate lines", got)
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

func TestPrintSerializesWholeBannerBeforeConsoleLogs(t *testing.T) {
	writer := &gatedConsoleWriter{
		firstWrite: make(chan struct{}),
		release:    make(chan struct{}),
		overlap:    make(chan struct{}, 1),
	}
	bannerDone := make(chan error, 1)
	go func() {
		bannerDone <- PrintTo(writer, Banner{Groups: [][]Line{{
			{Plain: "banner first"},
			{Plain: "banner second"},
		}}})
	}()
	select {
	case <-writer.firstWrite:
	case <-time.After(time.Second):
		t.Fatal("banner did not begin writing")
	}

	logger := slog.New(commonoutput.LockedHandler{Next: slog.NewTextHandler(writer, nil)})
	logStarted := make(chan struct{})
	logDone := make(chan struct{})
	go func() {
		close(logStarted)
		logger.Info("after banner")
		close(logDone)
	}()
	<-logStarted
	var overlapped bool
	select {
	case <-writer.overlap:
		overlapped = true
	case <-time.After(50 * time.Millisecond):
	}
	close(writer.release)
	if err := <-bannerDone; err != nil {
		t.Fatalf("write banner: %v", err)
	}
	select {
	case <-logDone:
	case <-time.After(time.Second):
		t.Fatal("console log did not finish after the banner")
	}
	if overlapped {
		t.Fatal("console log overlapped the banner write")
	}

	writer.mu.Lock()
	got := writer.contents.String()
	writes := writer.writes
	writer.mu.Unlock()
	if writes != 2 {
		t.Fatalf("console writes = %d, want one banner write and one log write", writes)
	}
	if !strings.Contains(got, "banner first\nbanner second\n") || strings.Index(got, "after banner") < strings.Index(got, "banner second") {
		t.Fatalf("banner lines were not contiguous before the log: %q", got)
	}
}

type gatedConsoleWriter struct {
	mu         sync.Mutex
	contents   bytes.Buffer
	writes     int
	active     atomic.Int32
	firstWrite chan struct{}
	release    chan struct{}
	overlap    chan struct{}
}

func (writer *gatedConsoleWriter) Write(value []byte) (int, error) {
	if writer.active.Add(1) > 1 {
		select {
		case writer.overlap <- struct{}{}:
		default:
		}
	}
	defer writer.active.Add(-1)

	writer.mu.Lock()
	writeNumber := writer.writes
	writer.writes++
	writer.mu.Unlock()
	if writeNumber == 0 {
		close(writer.firstWrite)
		<-writer.release
	}
	writer.mu.Lock()
	defer writer.mu.Unlock()
	return writer.contents.Write(value)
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
