//go:build linux

package banner

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	commonbanner "github.com/webappsgo/usenexus/src/common/banner"
	"golang.org/x/sys/unix"
)

func openServerBannerPseudoTerminal(t *testing.T) *os.File {
	t.Helper()

	masterFD, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open pseudo-terminal master: %v", err)
	}
	master := os.NewFile(uintptr(masterFD), "server-banner-pty-master")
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

func TestServerBannerLayoutsKeepDisclosureOrderOnPseudoTerminal(t *testing.T) {
	slave := openServerBannerPseudoTerminal(t)
	previousStdout := os.Stdout
	os.Stdout = slave
	t.Cleanup(func() { os.Stdout = previousStdout })
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "")
	const token = "adm_0123456789abcdef0123456789abcdef"
	info := ServerBannerInfo{
		AppName: "usenexus", Version: "1.2.3", AppMode: "production",
		StartupDatetime: "December 05, 2026 at 10:30:00 EST", RunningAs: "usenexus usenexus",
		ListenerAddresses: []string{"203.0.113.10:443"}, URLs: []string{"https://news.example.test"},
		AdminToken: token, SetupURL: "https://news.example.test/server/administration/setup", Lang: "en",
	}
	tests := []struct {
		width     uint16
		contains  []string
		omits     []string
		wantBox   bool
		wantFancy bool
	}{
		{width: 39, contains: []string{"usenexus https://news.example.test", "\n" + token + "\n", "Setup URL:"}, omits: []string{"🚀", "📡", "╭", "token: "}},
		{width: 40, contains: []string{"usenexus: 1.2.3", "token: ", " (shown once)", "Setup URL:"}, omits: []string{"🚀", "📡", "╭"}},
		{width: 60, contains: []string{"🚀", "📡 listening on:", "token: " + token, "Setup URL:"}, omits: []string{"╭"}, wantFancy: true},
		{width: 80, contains: []string{"╭", "╰", "🚀", "📡 listening on:", "token: " + token, "Setup URL:"}, wantBox: true, wantFancy: true},
	}
	for _, test := range tests {
		t.Run(strconv.Itoa(int(test.width))+"_columns", func(t *testing.T) {
			if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Col: test.width, Row: 24}); err != nil {
				t.Fatalf("set pseudo-terminal width: %v", err)
			}
			output := commonbanner.Render(Render(info))
			for _, value := range test.contains {
				if !strings.Contains(output, value) {
					t.Errorf("width %d banner omitted %q: %q", test.width, value, output)
				}
			}
			for _, value := range test.omits {
				if strings.Contains(output, value) {
					t.Errorf("width %d banner contains %q: %q", test.width, value, output)
				}
			}
			if test.wantBox != strings.Contains(output, "╭") {
				t.Errorf("width %d box = %t, want %t", test.width, strings.Contains(output, "╭"), test.wantBox)
			}
			if test.wantFancy != strings.Contains(output, "🚀") {
				t.Errorf("width %d fancy icons = %t, want %t", test.width, strings.Contains(output, "🚀"), test.wantFancy)
			}
			plainOutput := strings.TrimPrefix(output, "\x1b[36m")
			plainOutput = strings.TrimSuffix(plainOutput, "\x1b[0m")
			if !strings.HasSuffix(strings.ReplaceAll(strings.TrimSpace(plainOutput), "\n", ""), info.SetupURL) {
				t.Errorf("width %d setup URL is not the last disclosure: %q", test.width, output)
			}
			if !strings.Contains(strings.ReplaceAll(output, "\n", ""), token) {
				t.Errorf("width %d token disclosure is incomplete: %q", test.width, output)
			}
		})
	}
}
