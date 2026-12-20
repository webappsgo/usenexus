//go:build linux

package tui

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func openTuiPseudoTerminal(t *testing.T) *os.File {
	t.Helper()

	masterFD, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open pseudo-terminal master: %v", err)
	}
	master := os.NewFile(uintptr(masterFD), "tui-pty-master")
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

func TestDashboardViewAppliesTerminalColorPrecedence(t *testing.T) {
	slave := openTuiPseudoTerminal(t)
	previousStdout := os.Stdout
	os.Stdout = slave
	t.Cleanup(func() { os.Stdout = previousStdout })
	t.Setenv("TERM", "xterm-256color")

	for _, test := range []struct {
		name       string
		noColor    string
		forceColor *bool
		configured *bool
		wantColor  bool
	}{
		{name: "default enables color on a capable terminal", configured: boolPointer(true), wantColor: true},
		{name: "CLI off overrides configured on", forceColor: boolPointer(false), configured: boolPointer(true)},
		{name: "configuration off disables automatic color", configured: boolPointer(false)},
		{name: "NO_COLOR defeats CLI and configuration", noColor: "1", forceColor: boolPointer(true), configured: boolPointer(true)},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("NO_COLOR", test.noColor)
			model := newDashboardModel("https://server.example", "", "v1", 0, "dark")
			model.colorOverride = test.forceColor
			model.configuredColor = test.configured
			content := model.View().Content
			gotColor := hasColorSGR(content)
			if gotColor != test.wantColor {
				t.Fatalf("dashboard ANSI color output = %t, want %t: %q", gotColor, test.wantColor, content)
			}
		})
	}
}

func boolPointer(value bool) *bool { return &value }

func hasColorSGR(content string) bool {
	for _, sequence := range strings.Split(content, "\x1b[")[1:] {
		parameters, _, found := strings.Cut(sequence, "m")
		if !found {
			continue
		}
		for _, parameter := range strings.Split(parameters, ";") {
			code, err := strconv.Atoi(parameter)
			if err != nil {
				continue
			}
			if code == 38 || code == 48 || code >= 30 && code <= 37 || code >= 40 && code <= 47 || code >= 90 && code <= 97 || code >= 100 && code <= 107 {
				return true
			}
		}
	}
	return false
}
