package terminal

import (
	"os"
	"sync/atomic"

	"golang.org/x/term"
)

type SizeMode int

const (
	SizeModeMicro SizeMode = iota
	SizeModeMinimal
	SizeModeCompact
	SizeModeStandard
	SizeModeWide
	SizeModeUltrawide
	SizeModeMassive
)

type TerminalSize struct {
	Cols int
	Rows int
	Mode SizeMode
}

var currentSize atomic.Pointer[TerminalSize]

func GetTerminalSize() TerminalSize {
	if size, err := refreshTerminalSize(os.Stdout); err == nil {
		return size
	}
	if size := currentSize.Load(); size != nil {
		return *size
	}
	return TerminalSize{Cols: 80, Rows: 24, Mode: calculateMode(80, 24)}
}

func refreshTerminalSize(output *os.File) (TerminalSize, error) {
	cols, rows, err := term.GetSize(int(output.Fd()))
	if err != nil {
		return TerminalSize{}, err
	}
	if cols < 1 || rows < 1 {
		return TerminalSize{}, os.ErrInvalid
	}
	size := &TerminalSize{Cols: cols, Rows: rows, Mode: calculateMode(cols, rows)}
	currentSize.Store(size)
	return *size, nil
}

func calculateMode(cols, rows int) SizeMode {
	switch {
	case cols < 40 || rows < 10:
		return SizeModeMicro
	case cols < 60 || rows < 16:
		return SizeModeMinimal
	case cols < 80 || rows < 24:
		return SizeModeCompact
	case cols < 120 || rows < 40:
		return SizeModeStandard
	case cols < 200 || rows < 60:
		return SizeModeWide
	case cols < 400 || rows < 80:
		return SizeModeUltrawide
	default:
		return SizeModeMassive
	}
}

func ModeForSize(cols, rows int) SizeMode {
	return calculateMode(cols, rows)
}

func (mode SizeMode) ShowASCIIArt() bool { return mode >= SizeModeStandard }
func (mode SizeMode) ShowBorders() bool  { return mode >= SizeModeCompact }
func (mode SizeMode) ShowSidebar() bool  { return mode >= SizeModeWide }
func (mode SizeMode) ShowIcons() bool    { return mode >= SizeModeMinimal }

func (mode SizeMode) MaxTableColumns() int {
	switch mode {
	case SizeModeMicro:
		return 2
	case SizeModeMinimal:
		return 3
	case SizeModeCompact:
		return 4
	case SizeModeStandard:
		return 6
	default:
		return 10
	}
}
