package output

import "testing"

func TestColorAllowedPriority(t *testing.T) {
	on, off := true, false
	tests := []struct {
		name       string
		tty        bool
		noColor    bool
		dumb       bool
		force      *bool
		configured *bool
		want       bool
	}{
		{name: "non tty ignores force", force: &on, want: false},
		{name: "no color wins over force", tty: true, noColor: true, force: &on, want: false},
		{name: "explicit force overrides dumb term", tty: true, dumb: true, force: &on, want: true},
		{name: "explicit off wins", tty: true, force: &off, configured: &on, want: false},
		{name: "dumb term blocks config", tty: true, dumb: true, configured: &on, want: false},
		{name: "configuration can disable", tty: true, configured: &off, want: false},
		{name: "capable terminal defaults on", tty: true, want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := ColorAllowed(test.tty, test.noColor, test.dumb, test.force, test.configured); got != test.want {
				t.Fatalf("ColorAllowed() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestEmojiAllowedCapabilityGates(t *testing.T) {
	on, off := true, false
	if EmojiAllowed(false, false, false, &on) {
		t.Fatal("emoji allowed without a TTY")
	}
	if EmojiAllowed(true, true, false, &on) {
		t.Fatal("emoji allowed when NO_COLOR is set")
	}
	if EmojiAllowed(true, false, true, &on) {
		t.Fatal("emoji allowed with TERM=dumb")
	}
	if EmojiAllowed(true, false, false, &off) {
		t.Fatal("emoji allowed when disabled in configuration")
	}
	if !EmojiAllowed(true, false, false, &on) {
		t.Fatal("emoji disabled on capable TTY")
	}
}

func TestColorAndEmojiPolicyMatrix(t *testing.T) {
	on, off := true, false
	tests := []struct {
		name          string
		tty           bool
		noColor       bool
		dumb          bool
		forceColor    *bool
		configuredCol *bool
		configuredEm  *bool
		wantColor     bool
		wantEmoji     bool
	}{
		{name: "capable terminal defaults on", tty: true, wantColor: true, wantEmoji: true},
		{name: "configured values apply on capable terminal", tty: true, configuredCol: &off, configuredEm: &off},
		{name: "configured values can enable output on capable terminal", tty: true, configuredCol: &on, configuredEm: &on, wantColor: true, wantEmoji: true},
		{name: "color flag off wins over configured color", tty: true, forceColor: &off, configuredCol: &on, configuredEm: &on, wantEmoji: true},
		{name: "color flag on overrides dumb term but not emoji gate", tty: true, dumb: true, forceColor: &on, configuredEm: &on, wantColor: true},
		{name: "dumb term blocks configured output", tty: true, dumb: true, configuredCol: &on, configuredEm: &on},
		{name: "NO_COLOR blocks flags and configured output", tty: true, noColor: true, forceColor: &on, configuredCol: &on, configuredEm: &on},
		{name: "pipe blocks flags and configured output", forceColor: &on, configuredCol: &on, configuredEm: &on},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := ColorAllowed(test.tty, test.noColor, test.dumb, test.forceColor, test.configuredCol); got != test.wantColor {
				t.Errorf("ColorAllowed() = %t, want %t", got, test.wantColor)
			}
			if got := EmojiAllowed(test.tty, test.noColor, test.dumb, test.configuredEm); got != test.wantEmoji {
				t.Errorf("EmojiAllowed() = %t, want %t", got, test.wantEmoji)
			}
		})
	}
}
