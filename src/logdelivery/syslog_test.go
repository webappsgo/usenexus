package logdelivery

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
)

func TestSyslogTCPUsesOctetCounting(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close syslog TCP listener: %v", err)
		}
	}()
	settings := config.DefaultRemoteLogsConfig().Syslog
	settings.Address = listener.Addr().String()
	settings.Transport = "tcp"
	sender, err := makeSyslogSender(settings, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan string, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			result <- acceptErr.Error()
			return
		}
		defer func() {
			if err := connection.Close(); err != nil {
				t.Errorf("close syslog TCP connection: %v", err)
			}
		}()
		reader := bufio.NewReader(connection)
		countText, readErr := reader.ReadString(' ')
		if readErr != nil {
			result <- readErr.Error()
			return
		}
		count, parseErr := strconv.Atoi(strings.TrimSpace(countText))
		if parseErr != nil {
			result <- parseErr.Error()
			return
		}
		data := make([]byte, count)
		if _, readErr := io.ReadFull(reader, data); readErr != nil {
			result <- readErr.Error()
			return
		}
		result <- string(data)
	}()
	if err := sender(context.Background(), []event{{Time: time.Now(), Level: "INFO", Message: "tcp"}}); err != nil {
		t.Fatal(err)
	}
	select {
	case message := <-result:
		if !strings.Contains(message, `"msg":"tcp"`) {
			t.Fatalf("octet-counted syslog message = %q", message)
		}
	case <-time.After(time.Second):
		t.Fatal("syslog TCP message was not received")
	}
}

func TestSyslogTLSVerifiesPeerAndUsesPrivateClientKey(t *testing.T) {
	directory := t.TempDir()
	sslDir := filepath.Join(directory, "ssl")
	if err := os.Mkdir(sslDir, 0700); err != nil {
		t.Fatal(err)
	}
	certificatePEM, keyPEM := testCertificate(t)
	if err := os.WriteFile(filepath.Join(sslDir, "ca.pem"), certificatePEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sslDir, "client.crt"), certificatePEM, 0600); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(sslDir, "client.key")
	if err := os.WriteFile(keyPath, keyPEM, 0644); err != nil {
		t.Fatal(err)
	}
	settings := config.DefaultRemoteLogsConfig().Syslog
	settings.Transport = "tls"
	settings.Address = "127.0.0.1:6514"
	settings.TLS.CAFile = "ca.pem"
	settings.TLS.ClientCertFile = "client.crt"
	settings.TLS.ClientKeyFile = "client.key"
	if _, err := makeSyslogSender(settings, directory); err == nil {
		t.Fatal("client private key with mode 0644 was accepted")
	}
	if err := os.Chmod(keyPath, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := makeSyslogSender(settings, directory); err != nil {
		t.Fatalf("valid TLS settings rejected: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close syslog TLS listener: %v", err)
		}
	}()
	settings.Address = listener.Addr().String()
	sender, err := makeSyslogSender(settings, directory)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	clientPool := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	clientPool.AddCert(parsed)
	tlsListener := tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientPool, MinVersion: tls.VersionTLS12})
	result := make(chan error, 1)
	go func() {
		connection, acceptErr := tlsListener.Accept()
		if acceptErr != nil {
			result <- acceptErr
			return
		}
		defer func() {
			if err := connection.Close(); err != nil {
				t.Errorf("close syslog TLS connection: %v", err)
			}
		}()
		reader := bufio.NewReader(connection)
		countText, readErr := reader.ReadString(' ')
		if readErr != nil {
			result <- readErr
			return
		}
		count, parseErr := strconv.Atoi(strings.TrimSpace(countText))
		if parseErr != nil {
			result <- parseErr
			return
		}
		data := make([]byte, count)
		_, readErr = io.ReadFull(reader, data)
		result <- readErr
	}()
	if err := sender(context.Background(), []event{{Time: time.Now(), Level: "INFO", Message: "tls"}}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("TLS syslog frame failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("TLS syslog frame was not received")
	}
}

func TestSyslogAddressDefaultsAndSeverityMapping(t *testing.T) {
	for _, test := range []struct {
		address, transport, want string
	}{
		{"collector.example", "udp", "collector.example:514"},
		{"collector.example", "tls", "collector.example:6514"},
		{"[2001:db8::1]", "tcp", "[2001:db8::1]:514"},
		{"collector.example:1514", "tcp", "collector.example:1514"},
	} {
		got, err := syslogAddress(test.address, test.transport)
		if err != nil || got != test.want {
			t.Errorf("syslogAddress(%q, %q) = %q, %v; want %q", test.address, test.transport, got, err, test.want)
		}
	}
	for level, want := range map[string]int{"ERROR": 3, "WARN": 4, "INFO": 6, "DEBUG": 7, "TRACE": 7} {
		if got := syslogSeverity(level); got != want {
			t.Errorf("syslogSeverity(%q) = %d, want %d", level, got, want)
		}
	}
}

func TestSyslogTLSRejectsSymlinkedSSLDirectories(t *testing.T) {
	directory := t.TempDir()
	sslDir := filepath.Join(directory, "ssl")
	outsideDir := filepath.Join(directory, "outside")
	if err := os.Mkdir(sslDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(outsideDir, 0700); err != nil {
		t.Fatal(err)
	}
	certificatePEM, _ := testCertificate(t)
	if err := os.WriteFile(filepath.Join(outsideDir, "ca.pem"), certificatePEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(sslDir, "linked")); err != nil {
		t.Fatal(err)
	}
	settings := config.DefaultRemoteLogsConfig().Syslog
	settings.Transport = "tls"
	settings.Address = "collector.example:6514"
	settings.TLS.CAFile = filepath.Join("linked", "ca.pem")
	if _, err := makeSyslogSender(settings, directory); err == nil {
		t.Fatal("TLS CA file behind a symlinked directory was accepted")
	}
}

func testCertificate(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}
