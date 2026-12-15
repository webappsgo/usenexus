package nntp

import (
	"errors"
	"net"
	"sync"
)

// MuxListener presents multiple NNTP listener sockets as one connection pool.
type MuxListener struct {
	listeners   []net.Listener
	connections chan net.Conn
	errors      chan error
	closed      chan struct{}
	once        sync.Once
}

func NewMuxListener(listeners ...net.Listener) (*MuxListener, error) {
	if len(listeners) == 0 {
		return nil, errors.New("at least one NNTP listener is required")
	}
	mux := &MuxListener{listeners: listeners, connections: make(chan net.Conn), errors: make(chan error, len(listeners)), closed: make(chan struct{})}
	for _, listener := range listeners {
		go mux.accept(listener)
	}
	return mux, nil
}

func (m *MuxListener) accept(listener net.Listener) {
	for {
		connection, err := listener.Accept()
		if err != nil {
			select {
			case m.errors <- err:
			case <-m.closed:
			}
			return
		}
		select {
		case m.connections <- connection:
		case <-m.closed:
			_ = connection.Close()
			return
		}
	}
}

func (m *MuxListener) Accept() (net.Conn, error) {
	select {
	case connection := <-m.connections:
		return connection, nil
	case err := <-m.errors:
		select {
		case <-m.closed:
			return nil, net.ErrClosed
		default:
		}
		return nil, err
	case <-m.closed:
		return nil, net.ErrClosed
	}
}

func (m *MuxListener) Close() error {
	var firstErr error
	m.once.Do(func() {
		close(m.closed)
		for _, listener := range m.listeners {
			if err := listener.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	})
	return firstErr
}

func (m *MuxListener) Addr() net.Addr { return m.listeners[0].Addr() }
