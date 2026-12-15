package tui

import (
	"strings"
	"testing"
	"time"
)

func TestTUIInitializationPromptAndNonterminalRun(t *testing.T) {
	setup := newDashboardModelWithOptions(Options{Lang: "es", Timeout: time.Second})
	if setup.Init() == nil {
		t.Fatal("first-run model did not request URL input focus")
	}
	ready := newDashboardModelWithOptions(Options{Lang: "en", Server: "https://example.test", Timeout: time.Second})
	if ready.Init() != nil {
		t.Fatal("ready model unexpectedly requested startup input")
	}
	response, ok := ready.promptError("missing value")().(responseMsg)
	if !ok || response.err == nil || !strings.Contains(response.err.Error(), "missing value") {
		t.Fatalf("prompt error response = %#v", response)
	}
	if err := Run(Options{}, nil); err == nil || !strings.Contains(err.Error(), "requires a terminal") {
		t.Fatalf("nonterminal TUI run error = %v", err)
	}
}
