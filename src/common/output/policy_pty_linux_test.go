//go:build linux

package output

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

func openPseudoTerminal(t *testing.T) *os.File {
	t.Helper()

	masterFD, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open pseudo-terminal master: %v", err)
	}
	master := os.NewFile(uintptr(masterFD), "pty-master")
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

func TestOutputPolicyDetectsPseudoTerminalAndEnvironmentGates(t *testing.T) {
	slave := openPseudoTerminal(t)

	previousStdout := os.Stdout
	os.Stdout = slave
	t.Cleanup(func() { os.Stdout = previousStdout })
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")

	if !ColorEnabled(nil, nil) {
		t.Fatal("color was disabled while stdout was a capable pseudo-terminal")
	}
	if !EmojiEnabled(nil) {
		t.Fatal("emoji was disabled while stdout was a capable pseudo-terminal")
	}

	t.Setenv("NO_COLOR", "1")
	force := true
	if ColorEnabled(&force, &force) {
		t.Fatal("NO_COLOR did not disable color on a pseudo-terminal")
	}
	if EmojiEnabled(&force) {
		t.Fatal("NO_COLOR did not disable emoji on a pseudo-terminal")
	}

	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "dumb")
	if ColorEnabled(nil, &force) {
		t.Fatal("TERM=dumb did not disable configured color on a pseudo-terminal")
	}
	if !ColorEnabled(&force, nil) {
		t.Fatal("explicit color-on did not enable ANSI on a dumb pseudo-terminal")
	}
	if EmojiEnabled(&force) {
		t.Fatal("TERM=dumb enabled emoji on a pseudo-terminal")
	}
}
