package server

import (
	"net"
	"sync"
)

type trackedListener struct {
	net.Listener
	metrics *metricsState
}

type trackedConnection struct {
	net.Conn
	metrics *metricsState
	once    sync.Once
}

func (a *App) TrackListener(listener net.Listener) net.Listener {
	if listener == nil || a.metricsState == nil {
		return listener
	}
	return trackedListener{Listener: listener, metrics: a.metricsState}
}

func (listener trackedListener) Accept() (net.Conn, error) {
	connection, err := listener.Listener.Accept()
	if err != nil {
		return nil, err
	}
	listener.metrics.activeConnections.Add(1)
	return &trackedConnection{Conn: connection, metrics: listener.metrics}, nil
}

func (connection *trackedConnection) Close() error {
	err := connection.Conn.Close()
	connection.once.Do(func() { connection.metrics.activeConnections.Add(-1) })
	return err
}
