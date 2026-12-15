package terminal

import "testing"

func TestGetTerminalSizeProvidesNonzeroFallbacks(t *testing.T) {
	size := GetTerminalSize()
	if size.Cols < 1 || size.Rows < 1 || size.Mode != calculateMode(size.Cols, size.Rows) {
		t.Fatalf("terminal size = %+v", size)
	}
}
