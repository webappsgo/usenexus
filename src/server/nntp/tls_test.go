package nntp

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
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestNNTPSCertificateDiscoveryAndHandshake(t *testing.T) {
	ctx := context.Background()
	configDir := t.TempDir()
	certPath, keyPath, certificate := writeTestCertificate(t, configDir, "news.example.test")
	resolvedCert, resolvedKey, err := ResolveCertificate(configDir, "", "", "news.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if resolvedCert != certPath || resolvedKey != keyPath {
		t.Fatalf("resolved certificate paths = %q, %q", resolvedCert, resolvedKey)
	}
	if err := ValidateCertificate(certPath, keyPath, "news.example.test"); err != nil {
		t.Fatalf("valid certificate rejected: %v", err)
	}
	if err := ValidateCertificate(certPath, keyPath, "other.example.test"); err == nil {
		t.Fatal("certificate for another host was accepted")
	}
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateGroup(context.Background(), store.Group{Name: "test.reader", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", Peering: true}); err != nil {
		t.Fatal(err)
	}
	peerKey := make([]byte, 32)
	peerCiphertext, err := service.EncryptSecret(peerKey, []byte("valid-peer-password"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreatePeer(ctx, store.Peer{Hostname: "peer.example.test", Port: 563, Direction: "in", AuthUser: "feed-peer", CredentialCiphertext: peerCiphertext, Wildmat: "test.*", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	passwordHash, err := service.HashPassword("valid-user-password-for-nntp")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO users (id, username, email, password_hash, verified, suspended) VALUES (?, ?, ?, ?, 1, 0)`, "user-1", "newsreader", "reader@example.test", passwordHash)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	secureListener := TLSListener(listener, certPath, keyPath, "news.example.test", "TLS1.2")
	ctx, cancel := context.WithCancel(ctx)
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- (&Server{Store: database, Articles: &service.ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool"), ServerPath: "news.example.test"}, FQDN: "news.example.test", RequireReadAuth: true, RequirePostAuth: true, PeerCredentialKey: peerKey}).Serve(ctx, secureListener)
	}()
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	connection, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "news.example.test"})
	if err != nil {
		cancel()
		_ = secureListener.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := connection.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("close NNTP TLS test connection: %v", err)
		}
	})
	reader := bufio.NewReader(connection)
	writer := bufio.NewWriter(connection)
	readLine := func() string {
		t.Helper()
		_ = connection.SetReadDeadline(time.Now().Add(3 * time.Second))
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			t.Fatal(readErr)
		}
		return strings.TrimSpace(line)
	}
	command := func(value string) {
		t.Helper()
		if _, writeErr := writer.WriteString(value + "\r\n"); writeErr != nil {
			t.Fatal(writeErr)
		}
		if writeErr := writer.Flush(); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	if greeting := readLine(); !strings.HasPrefix(greeting, "200 news.example.test") {
		cancel()
		_ = secureListener.Close()
		t.Fatalf("NNTPS greeting = %q", greeting)
	}
	command("LIST")
	if response := readLine(); !strings.HasPrefix(response, "480 ") {
		t.Fatalf("unauthenticated TLS read = %q", response)
	}
	command("AUTHINFO USER newsreader")
	if response := readLine(); !strings.HasPrefix(response, "381 ") {
		t.Fatalf("AUTHINFO USER = %q", response)
	}
	command("AUTHINFO PASS valid-user-password-for-nntp")
	if response := readLine(); !strings.HasPrefix(response, "281 ") {
		t.Fatalf("AUTHINFO PASS = %q", response)
	}
	command("GROUP test.reader")
	if response := readLine(); !strings.HasPrefix(response, "211 0 0 0 test.reader") {
		t.Fatalf("authenticated GROUP = %q", response)
	}
	command("STREAMING")
	if response := readLine(); !strings.HasPrefix(response, "480 ") {
		t.Fatalf("regular user feed access = %q", response)
	}
	command("QUIT")
	if response := readLine(); !strings.HasPrefix(response, "205 ") {
		t.Fatalf("QUIT = %q", response)
	}
	_ = connection.Close()
	peerConnection, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "news.example.test"})
	if err != nil {
		cancel()
		_ = secureListener.Close()
		t.Fatal(err)
	}
	peerReader := bufio.NewReader(peerConnection)
	peerWriter := bufio.NewWriter(peerConnection)
	peerReadLine := func() string {
		t.Helper()
		_ = peerConnection.SetReadDeadline(time.Now().Add(3 * time.Second))
		line, readErr := peerReader.ReadString('\n')
		if readErr != nil {
			t.Fatal(readErr)
		}
		return strings.TrimSpace(line)
	}
	peerCommand := func(value string) {
		t.Helper()
		if _, writeErr := peerWriter.WriteString(value + "\r\n"); writeErr != nil {
			t.Fatal(writeErr)
		}
		if writeErr := peerWriter.Flush(); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	if greeting := peerReadLine(); !strings.HasPrefix(greeting, "200 ") {
		t.Fatalf("peer greeting = %q", greeting)
	}
	peerCommand("AUTHINFO USER feed-peer")
	if response := peerReadLine(); !strings.HasPrefix(response, "381 ") {
		t.Fatalf("peer AUTHINFO USER = %q", response)
	}
	peerCommand("AUTHINFO PASS valid-peer-password")
	if response := peerReadLine(); !strings.HasPrefix(response, "281 peer authentication") {
		t.Fatalf("peer AUTHINFO PASS = %q", response)
	}
	peerCommand("STREAMING")
	if response := peerReadLine(); !strings.HasPrefix(response, "203 ") {
		t.Fatalf("authenticated peer STREAMING = %q", response)
	}
	peerCommand("CHECK <tls-peer@example.test>")
	if response := peerReadLine(); !strings.HasPrefix(response, "238 ") {
		t.Fatalf("peer CHECK = %q", response)
	}
	peerCommand("TAKETHIS <tls-peer@example.test>")
	if _, err := peerConnection.Write([]byte("From: peer@example.test\r\nSubject: streamed peer article\r\nNewsgroups: test.reader\r\nMessage-ID: <tls-peer@example.test>\r\nDate: Tue, 24 Nov 2026 12:01:00 +0000\r\n\r\nstreamed body\r\n.\r\n")); err != nil {
		t.Fatal(err)
	}
	if response := peerReadLine(); !strings.HasPrefix(response, "239 ") {
		t.Fatalf("peer TAKETHIS = %q", response)
	}
	peerCommand("QUIT")
	if response := peerReadLine(); !strings.HasPrefix(response, "205 ") {
		t.Fatalf("peer QUIT = %q", response)
	}
	_ = peerConnection.Close()
	cancel()
	_ = secureListener.Close()
	if err := <-serveDone; err != nil {
		t.Fatalf("NNTPS shutdown: %v", err)
	}
}

func TestResolveCertificateConfiguredPaths(t *testing.T) {
	configDir := t.TempDir()
	absolute := filepath.Join(configDir, "outside", "cert.pem")
	certPath, keyPath, err := ResolveCertificate(configDir, "custom/cert.pem", "ssl/custom/key.pem", "news.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if certPath != filepath.Join(configDir, "ssl", "custom", "cert.pem") || keyPath != filepath.Join(configDir, "ssl", "custom", "key.pem") {
		t.Fatalf("resolved configured paths = %q, %q", certPath, keyPath)
	}
	certPath, keyPath, err = ResolveCertificate(configDir, absolute, "", "news.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if certPath != filepath.Clean(absolute) || keyPath != filepath.Join(configDir, "ssl") {
		t.Fatalf("resolved absolute paths = %q, %q", certPath, keyPath)
	}
	if _, _, err := ResolveCertificate(configDir, "", "", ""); err == nil {
		t.Fatal("automatic certificate lookup accepted an empty FQDN")
	}
}

func TestNNTPStartTLSUpgrade(t *testing.T) {
	configDir := t.TempDir()
	certPath, keyPath, certificate := writeTestCertificate(t, configDir, "news.example.test")
	serverSide, clientSide := net.Pipe()
	protocol := &Server{FQDN: "news.example.test", TLSConfig: NewTLSConfig(certPath, keyPath, "news.example.test", "TLS1.2")}
	go protocol.handle(context.Background(), serverSide)
	reader := bufio.NewReader(clientSide)
	writer := bufio.NewWriter(clientSide)
	readLine := func() string {
		t.Helper()
		_ = clientSide.SetReadDeadline(time.Now().Add(3 * time.Second))
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(line)
	}
	writeLine := func(line string) {
		t.Helper()
		if _, err := writer.WriteString(line + "\r\n"); err != nil {
			t.Fatal(err)
		}
		if err := writer.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	if greeting := readLine(); !strings.HasPrefix(greeting, "200 ") {
		t.Fatalf("plain greeting = %q", greeting)
	}
	writeLine("STARTTLS")
	if response := readLine(); !strings.HasPrefix(response, "382 ") {
		t.Fatalf("STARTTLS response = %q", response)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	secure := tls.Client(clientSide, &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "news.example.test"})
	if err := secure.Handshake(); err != nil {
		t.Fatalf("STARTTLS handshake: %v", err)
	}
	reader = bufio.NewReader(secure)
	writer = bufio.NewWriter(secure)
	writeLine("CAPABILITIES")
	if response := readLine(); !strings.HasPrefix(response, "101 ") {
		t.Fatalf("secure capabilities response = %q", response)
	}
	foundAuth := false
	for {
		line := readLine()
		if line == "." {
			break
		}
		if line == "AUTHINFO USER" {
			foundAuth = true
		}
	}
	if !foundAuth {
		t.Fatal("AUTHINFO was not advertised after STARTTLS")
	}
	writeLine("QUIT")
	if response := readLine(); !strings.HasPrefix(response, "205 ") {
		t.Fatalf("secure QUIT = %q", response)
	}
	_ = secure.Close()
}

func writeTestCertificate(t *testing.T, configDir, fqdn string) (string, string, *x509.Certificate) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: fqdn}, DNSNames: []string{fqdn}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(configDir, "ssl", "local", fqdn)
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(directory, "cert.pem")
	keyPath := filepath.Join(directory, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, certificate
}
