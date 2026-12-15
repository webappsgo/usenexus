package nntp

import (
	"errors"
	"net"
	"testing"
	"time"
)

func TestMuxListenerAcceptsConnectionsAndClosesAllListeners(t *testing.T) {
	if _, err := NewMuxListener(); err == nil {
		t.Fatal("mux listener accepted an empty listener set")
	}
	first, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	second, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = first.Close()
		t.Fatal(err)
	}
	mux, err := NewMuxListener(first, second)
	if err != nil {
		t.Fatal(err)
	}
	client, err := net.DialTimeout("tcp", second.Addr().String(), time.Second)
	if err != nil {
		_ = mux.Close()
		t.Fatal(err)
	}
	defer testClose(t, client.Close)()
	accepted, err := mux.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if err := accepted.Close(); err != nil {
		t.Fatalf("close accepted connection: %v", err)
	}
	if mux.Addr().String() != first.Addr().String() {
		t.Fatalf("mux address = %v, want first listener address %v", mux.Addr(), first.Addr())
	}
	if err := mux.Close(); err != nil {
		t.Fatal(err)
	}
	if err := mux.Close(); err != nil {
		t.Fatalf("repeated close returned %v", err)
	}
	if _, err := mux.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("accept after close returned %v", err)
	}
}
