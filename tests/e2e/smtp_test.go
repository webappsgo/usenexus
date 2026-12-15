//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

type smtpTestServer struct {
	listener    net.Listener
	mu          sync.Mutex
	messages    [][]byte
	notify      chan struct{}
	closed      chan struct{}
	previous    map[string]string
	connections map[net.Conn]struct{}
}

func startTestSMTP() (*smtpTestServer, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("start local SMTP test server: %w", err)
	}
	server := &smtpTestServer{
		listener:    listener,
		notify:      make(chan struct{}, 1),
		closed:      make(chan struct{}),
		previous:    make(map[string]string),
		connections: make(map[net.Conn]struct{}),
	}
	port := listener.Addr().(*net.TCPAddr).Port
	for key, value := range map[string]string{
		"SMTP_HOST":       "127.0.0.1",
		"SMTP_PORT":       fmt.Sprint(port),
		"SMTP_TLS":        "none",
		"SMTP_FROM_NAME":  "usenexus E2E",
		"SMTP_FROM_EMAIL": "no-reply@usenexus.test",
	} {
		server.previous[key] = os.Getenv(key)
		if err := os.Setenv(key, value); err != nil {
			_ = listener.Close()
			for restoredKey, previous := range server.previous {
				if previous == "" {
					_ = os.Unsetenv(restoredKey)
				} else {
					_ = os.Setenv(restoredKey, previous)
				}
			}
			return nil, fmt.Errorf("configure local SMTP test server: %w", err)
		}
	}
	go server.accept()
	return server, nil
}

func (server *smtpTestServer) accept() {
	defer close(server.closed)
	for {
		connection, err := server.listener.Accept()
		if err != nil {
			return
		}
		server.mu.Lock()
		server.connections[connection] = struct{}{}
		server.mu.Unlock()
		go server.serve(connection)
	}
}

func (server *smtpTestServer) serve(connection net.Conn) {
	defer func() {
		_ = connection.Close()
		server.mu.Lock()
		delete(server.connections, connection)
		server.mu.Unlock()
	}()
	_ = connection.SetDeadline(time.Now().Add(30 * time.Second))
	reader := bufio.NewReader(connection)
	writer := bufio.NewWriter(connection)
	write := func(response string) bool {
		if _, err := fmt.Fprint(writer, response+"\r\n"); err != nil {
			return false
		}
		return writer.Flush() == nil
	}
	if !write("220 usenexus-e2e.test ESMTP ready") {
		return
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		command := strings.ToUpper(fields[0])
		switch command {
		case "EHLO":
			if !write("250-usenexus-e2e.test") || !write("250 PIPELINING") {
				return
			}
		case "HELO", "MAIL", "RCPT", "RSET", "NOOP":
			if !write("250 OK") {
				return
			}
		case "DATA":
			if !write("354 End data with <CR><LF>.<CR><LF>") {
				return
			}
			var message bytes.Buffer
			for {
				dataLine, readErr := reader.ReadString('\n')
				if readErr != nil {
					return
				}
				if dataLine == ".\r\n" || dataLine == ".\n" {
					break
				}
				if strings.HasPrefix(dataLine, "..") {
					dataLine = dataLine[1:]
				}
				_, _ = message.WriteString(dataLine)
			}
			server.mu.Lock()
			server.messages = append(server.messages, append([]byte(nil), message.Bytes()...))
			server.mu.Unlock()
			select {
			case server.notify <- struct{}{}:
			default:
			}
			if !write("250 Message accepted") {
				return
			}
		case "STARTTLS":
			if !write("454 TLS is disabled in the isolated E2E SMTP sink") {
				return
			}
		case "QUIT":
			_ = write("221 Bye")
			return
		default:
			if !write("502 Command not implemented") {
				return
			}
		}
	}
}

func (server *smtpTestServer) waitForMessage(address string, timeout time.Duration) ([]byte, bool) {
	return server.waitForMatchingMessage(address, nil, timeout)
}

func (server *smtpTestServer) waitForMessageContaining(address, content string, timeout time.Duration) ([]byte, bool) {
	return server.waitForMatchingMessage(address, []byte(strings.ToLower(content)), timeout)
}

func (server *smtpTestServer) waitForMatchingMessage(address string, content []byte, timeout time.Duration) ([]byte, bool) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	needle := []byte("to: " + strings.ToLower(address))
	for {
		server.mu.Lock()
		for index, message := range server.messages {
			lowerMessage := bytes.ToLower(message)
			if bytes.Contains(lowerMessage, needle) && (len(content) == 0 || bytes.Contains(lowerMessage, content)) {
				selected := append([]byte(nil), message...)
				server.messages = append(server.messages[:index], server.messages[index+1:]...)
				server.mu.Unlock()
				return selected, true
			}
		}
		server.mu.Unlock()
		select {
		case <-server.notify:
		case <-deadline.C:
			return nil, false
		case <-server.closed:
			return nil, false
		}
	}
}

func (server *smtpTestServer) Close() {
	if server == nil {
		return
	}
	_ = server.listener.Close()
	<-server.closed
	server.mu.Lock()
	for connection := range server.connections {
		_ = connection.Close()
	}
	server.mu.Unlock()
	for key, previous := range server.previous {
		if previous == "" {
			_ = os.Unsetenv(key)
		} else {
			_ = os.Setenv(key, previous)
		}
	}
}
