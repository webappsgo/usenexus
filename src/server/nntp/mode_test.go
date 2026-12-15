package nntp

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestOperatingModesExposeOnlyTheirProtocolCommands(t *testing.T) {
	for _, test := range []struct {
		mode         string
		blocked      string
		allowed      string
		wantBlocked  string
		wantAllowed  string
		capabilities []string
		absent       []string
	}{
		{mode: "reader", blocked: "IHAVE <feed@example.test>", allowed: "MODE READER", wantBlocked: "502 command is unavailable in reader mode", wantAllowed: "200 reader mode", capabilities: []string{"POST", "READER"}, absent: []string{"IHAVE", "STREAMING"}},
		{mode: "feeder", blocked: "GROUP test.group", allowed: "STREAMING", wantBlocked: "502 command is unavailable in feeder mode", wantAllowed: "480 authenticated peer required", capabilities: []string{"IHAVE", "STREAMING"}, absent: []string{"READER", "POST"}},
	} {
		t.Run(test.mode, func(t *testing.T) {
			serverSide, clientSide := net.Pipe()
			protocol := &Server{FQDN: "news.example.test", Mode: test.mode}
			go protocol.handle(context.Background(), serverSide)
			t.Cleanup(func() {
				if err := clientSide.Close(); err != nil {
					t.Errorf("close NNTP test client: %v", err)
				}
			})
			reader := bufio.NewReader(clientSide)
			readLine := func() string {
				t.Helper()
				_ = clientSide.SetReadDeadline(time.Now().Add(3 * time.Second))
				line, err := reader.ReadString('\n')
				if err != nil {
					t.Fatal(err)
				}
				return strings.TrimSpace(line)
			}
			command := func(value string) {
				t.Helper()
				_ = clientSide.SetWriteDeadline(time.Now().Add(3 * time.Second))
				if _, err := clientSide.Write([]byte(value + "\r\n")); err != nil {
					t.Fatal(err)
				}
			}
			if got := readLine(); !strings.HasPrefix(got, "200 ") {
				t.Fatalf("greeting = %q", got)
			}
			command("CAPABILITIES")
			if got := readLine(); !strings.HasPrefix(got, "101 ") {
				t.Fatalf("CAPABILITIES status = %q", got)
			}
			var capabilities []string
			for {
				line := readLine()
				if line == "." {
					break
				}
				capabilities = append(capabilities, line)
			}
			joined := strings.Join(capabilities, "\n")
			for _, expected := range test.capabilities {
				if !strings.Contains(joined, expected) {
					t.Errorf("%s capabilities omit %q: %v", test.mode, expected, capabilities)
				}
			}
			for _, unexpected := range test.absent {
				if strings.Contains(joined, unexpected) {
					t.Errorf("%s capabilities include %q: %v", test.mode, unexpected, capabilities)
				}
			}
			command(test.blocked)
			if got := readLine(); got != test.wantBlocked {
				t.Fatalf("blocked command response = %q, want %q", got, test.wantBlocked)
			}
			command(test.allowed)
			if got := readLine(); got != test.wantAllowed {
				t.Fatalf("allowed command response = %q, want %q", got, test.wantAllowed)
			}
			command("QUIT")
			if got := readLine(); !strings.HasPrefix(got, "205 ") {
				t.Fatalf("QUIT response = %q", got)
			}
		})
	}
}
