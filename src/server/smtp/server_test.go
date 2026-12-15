package smtp

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestSMTPReceivesAndInjectsListArticle(t *testing.T) {
	server, database := newTestSMTPServer(t,
		store.Group{Name: "comp.test", Description: "Test list", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"},
	)
	var callbackSender, callbackMessageID string
	var callbackGroups []string
	server.OnArticle = func(_ context.Context, sender, messageID string, groups []string) {
		callbackSender, callbackMessageID, callbackGroups = sender, messageID, groups
	}
	client := startTestSession(t, server)
	if got := client.command("EHLO mx.example.test"); !strings.Contains(got, "250 8BITMIME") {
		t.Fatalf("EHLO response = %q", got)
	}
	if got := client.command("MAIL FROM:<sender@remote.test>"); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("MAIL response = %q", got)
	}
	if got := client.command("RCPT TO:<list+comp.test@example.test>"); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("RCPT response = %q", got)
	}
	if got := client.command("DATA"); !strings.HasPrefix(got, "354 ") {
		t.Fatalf("DATA response = %q", got)
	}
	message := "From: Sender <sender@remote.test>\r\nSubject: SMTP injected post\r\nMessage-ID: <smtp-1@remote.test>\r\n\r\nA message\r\n..dot-stuffed line\r\n.\r\n"
	if _, err := client.connection.Write([]byte(message)); err != nil {
		t.Fatal(err)
	}
	if got := client.response(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("DATA completion = %q", got)
	}
	article, body, err := database.PublicArticle(context.Background(), "<smtp-1@remote.test>")
	if err != nil {
		t.Fatal(err)
	}
	if article.Group != "comp.test" || !strings.Contains(string(body), "Newsgroups: comp.test") || !strings.Contains(string(body), "Received:") || !strings.Contains(string(body), "\r\n.dot-stuffed line\r\n") {
		t.Fatalf("stored article does not reflect the SMTP transaction: %+v\n%s", article, body)
	}
	if callbackSender != "sender@remote.test" || callbackMessageID != "<smtp-1@remote.test>" || len(callbackGroups) != 1 || callbackGroups[0] != "comp.test" {
		t.Fatalf("SMTP article callback = %q %q %v", callbackSender, callbackMessageID, callbackGroups)
	}
	if got := client.command("NOOP"); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("NOOP response = %q", got)
	}
	if got := client.command("RSET"); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("RSET response = %q", got)
	}
	if got := client.command("QUIT"); !strings.HasPrefix(got, "221 ") {
		t.Fatalf("QUIT response = %q", got)
	}
}

func TestAutoResponseSuppressionHeaders(t *testing.T) {
	for _, test := range []struct {
		name string
		raw  string
		want bool
	}{
		{name: "ordinary message", raw: "From: sender@example.test\r\n\r\nbody\r\n"},
		{name: "auto submitted", raw: "From: sender@example.test\r\nAuto-Submitted: auto-generated\r\n\r\nbody\r\n", want: true},
		{name: "bulk precedence", raw: "From: sender@example.test\r\nPrecedence: bulk\r\n\r\nbody\r\n", want: true},
		{name: "malformed message", raw: "not a message", want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := autoResponseSuppressed([]byte(test.raw)); got != test.want {
				t.Fatalf("autoResponseSuppressed() = %v; want %v", got, test.want)
			}
		})
	}
}

func TestSMTPEnforcesTransactionAndRecipientRules(t *testing.T) {
	server, _ := newTestSMTPServer(t,
		store.Group{Name: "comp.public", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"},
		store.Group{Name: "comp.private", Visibility: "private", Posting: "open", NonMemberPolicy: "accept"},
	)
	server.MaxRecipients = 1
	client := startTestSession(t, server)
	if got := client.command("MAIL FROM:<sender@remote.test>"); !strings.HasPrefix(got, "503 ") {
		t.Fatalf("MAIL before greeting = %q", got)
	}
	if got := client.command("HELO mx.example.test"); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("HELO response = %q", got)
	}
	if got := client.command("RCPT TO:<list+comp.public@example.test>"); !strings.HasPrefix(got, "503 ") {
		t.Fatalf("RCPT before MAIL = %q", got)
	}
	if got := client.command("DATA"); !strings.HasPrefix(got, "503 ") {
		t.Fatalf("DATA before MAIL/RCPT = %q", got)
	}
	if got := client.command("MAIL FROM:<>"); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("null MAIL FROM response = %q", got)
	}
	for _, address := range []string{
		"list+unknown@example.test",
		"list+comp.private@example.test",
		"list+comp.public@other.test",
	} {
		if got := client.command("RCPT TO:<" + address + ">"); !strings.HasPrefix(got, "550 ") {
			t.Fatalf("RCPT %q response = %q", address, got)
		}
	}
	if got := client.command("RCPT TO:<list+comp.public@example.test>"); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("valid RCPT response = %q", got)
	}
	if got := client.command("RCPT TO:<list+comp.public@example.test>"); !strings.HasPrefix(got, "452 ") {
		t.Fatalf("excess recipient response = %q", got)
	}
	if got := client.command("DATA"); !strings.HasPrefix(got, "354 ") {
		t.Fatalf("DATA response = %q", got)
	}
	if _, err := client.connection.Write([]byte("From: Sender <sender@remote.test>\r\n\r\ninvalid article\r\n.\r\n")); err != nil {
		t.Fatal(err)
	}
	if got := client.response(); !strings.HasPrefix(got, "554 ") {
		t.Fatalf("invalid message completion = %q", got)
	}
	if got := client.command("RSET"); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("RSET response = %q", got)
	}
	if got := client.command("BOGUS"); !strings.HasPrefix(got, "500 ") {
		t.Fatalf("unknown command response = %q", got)
	}
	if got := client.command("QUIT"); !strings.HasPrefix(got, "221 ") {
		t.Fatalf("QUIT response = %q", got)
	}
}

func TestSMTPRequiresSTARTTLSAndSupportsPLAINAuthentication(t *testing.T) {
	certificate, roots := makeTestCertificate(t)
	authenticated := false
	server, database := newTestSMTPServer(t, store.Group{Name: "comp.test", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"})
	if err := database.CreateUser(context.Background(), store.User{Username: "reader", Email: "reader@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	server.TLSConfig = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
	server.RequireSTARTTLS = true
	server.RequireAuth = true
	server.Authenticate = func(_ context.Context, username, password string) bool {
		authenticated = username == "reader" && password == "correct-password"
		return authenticated
	}
	client := startTestSession(t, server)
	if got := client.command("EHLO mx.example.test"); !strings.Contains(got, "STARTTLS") {
		t.Fatalf("EHLO did not advertise STARTTLS: %q", got)
	}
	if got := client.command("MAIL FROM:<sender@remote.test>"); !strings.HasPrefix(got, "530 ") {
		t.Fatalf("MAIL before TLS = %q", got)
	}
	if got := client.command("STARTTLS"); !strings.HasPrefix(got, "220 ") {
		t.Fatalf("STARTTLS response = %q", got)
	}
	tlsConnection := tls.Client(client.connection, &tls.Config{RootCAs: roots, ServerName: "example.test", MinVersion: tls.VersionTLS12})
	if err := tlsConnection.Handshake(); err != nil {
		t.Fatal(err)
	}
	client.connection = tlsConnection
	client.reader = bufio.NewReader(tlsConnection)
	if got := client.command("EHLO mx.example.test"); !strings.Contains(got, "AUTH PLAIN") || strings.Contains(got, "STARTTLS") {
		t.Fatalf("post-TLS EHLO capabilities = %q", got)
	}
	if got := client.command("MAIL FROM:<sender@remote.test>"); !strings.HasPrefix(got, "530 ") {
		t.Fatalf("MAIL before authentication = %q", got)
	}
	credential := base64.StdEncoding.EncodeToString([]byte("\x00reader\x00correct-password"))
	if got := client.command("AUTH PLAIN " + credential); !strings.HasPrefix(got, "235 ") {
		t.Fatalf("AUTH PLAIN response = %q", got)
	}
	if !authenticated {
		t.Fatal("authenticator did not receive decoded credentials")
	}
	if got := client.command("MAIL FROM:<sender@remote.test>"); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("authenticated MAIL response = %q", got)
	}
	if got := client.command("RCPT TO:<list+comp.test@example.test>"); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("authenticated RCPT response = %q", got)
	}
	if got := client.command("DATA"); !strings.HasPrefix(got, "354 ") {
		t.Fatalf("authenticated DATA response = %q", got)
	}
	article := "From: Moderator <mod@example.test>\r\nSubject: Authenticated post\r\nMessage-ID: <smtp-authenticated@remote.test>\r\n\r\nBody\r\n.\r\n"
	if _, err := client.connection.Write([]byte(article)); err != nil {
		t.Fatal(err)
	}
	if got := client.response(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("authenticated article completion = %q", got)
	}
	user, err := database.UserByUsername(context.Background(), "reader")
	if err != nil {
		t.Fatal(err)
	}
	var authorUserID string
	if err := database.Read(context.Background(), store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, database.Bind(`SELECT author_user_id FROM articles WHERE message_id = ?`), "<smtp-authenticated@remote.test>").Scan(&authorUserID)
	}); err != nil || authorUserID != user.ID {
		t.Fatalf("authenticated SMTP article author = %q, want %q: %v", authorUserID, user.ID, err)
	}
	if got := client.command("MAIL FROM:<sender@remote.test>"); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("MAIL after authentication = %q", got)
	}
	if got := client.command("QUIT"); !strings.HasPrefix(got, "221 ") {
		t.Fatalf("QUIT response = %q", got)
	}
}

func TestSMTPParsingAndDataBounds(t *testing.T) {
	if sender, size, err := parseMailFrom("FROM:<sender@example.test> SIZE=128"); err != nil || sender != "sender@example.test" || size != 128 {
		t.Fatalf("parseMailFrom() = %q, %d, %v", sender, size, err)
	}
	for _, argument := range []string{"FROM:sender@example.test", "FROM:<sender@example.test> UNKNOWN=1", "FROM:<sender@example.test> SIZE=-1"} {
		if _, _, err := parseMailFrom(argument); err == nil {
			t.Errorf("parseMailFrom(%q) succeeded", argument)
		}
	}
	reader := bufio.NewReader(strings.NewReader("line\r\n.\r\n"))
	connection := &deadlineConn{Conn: nil}
	message, err := readMessageData(reader, 64, connection, time.Second)
	if err != nil || string(message) != "line\r\n" {
		t.Fatalf("readMessageData() = %q, %v", message, err)
	}
	reader = bufio.NewReader(strings.NewReader("toolong\r\n.\r\n"))
	if _, err := readMessageData(reader, 3, connection, time.Second); !errors.Is(err, errMessageTooLarge) {
		t.Fatalf("oversize DATA error = %v", err)
	}
}

func TestSMTPEmailCommandRecipientForms(t *testing.T) {
	server, _ := newTestSMTPServer(t,
		store.Group{Name: "comp.test", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"},
		store.Group{Name: "comp.other", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"},
	)
	type receivedCommand struct {
		sender string
		group  string
		line   string
	}
	received := make(chan receivedCommand, 5)
	server.HandleCommand = func(_ context.Context, sender, group, line string) error {
		received <- receivedCommand{sender: sender, group: group, line: line}
		return nil
	}

	cases := []struct {
		address string
		body    string
		group   string
		line    string
	}{
		{"comp.test-request@example.test", "\r\nSUBSCRIBE\r\nignored text\r\n", "comp.test", "SUBSCRIBE"},
		{"commands@example.test", "DIGEST comp.other\r\n", "", "DIGEST comp.other"},
		{"list+commands@example.test", "UNSUBSCRIBE comp.test\r\n", "", "UNSUBSCRIBE comp.test"},
		{"list+comp.test@example.test", "\r\nHELP\r\n", "comp.test", "HELP"},
		{"list+comp.test@example.test", "SUBSCRIBE comp.other extra\r\n", "comp.test", "SUBSCRIBE comp.other extra"},
	}
	for _, testCase := range cases {
		client := startTestSession(t, server)
		if got := client.command("EHLO mx.example.test"); !smtpPositive(got) {
			t.Fatalf("EHLO response = %q", got)
		}
		if got := client.command("MAIL FROM:<reader@example.test>"); !strings.HasPrefix(got, "250 ") {
			t.Fatalf("MAIL response = %q", got)
		}
		if got := client.command("RCPT TO:<" + testCase.address + ">"); !strings.HasPrefix(got, "250 ") {
			t.Fatalf("RCPT %q response = %q", testCase.address, got)
		}
		if got := client.command("DATA"); !strings.HasPrefix(got, "354 ") {
			t.Fatalf("DATA response = %q", got)
		}
		message := "From: Reader <reader@example.test>\r\nSubject: Commands\r\n\r\n" + testCase.body + ".\r\n"
		if _, err := client.connection.Write([]byte(message)); err != nil {
			t.Fatal(err)
		}
		if got := client.response(); !strings.HasPrefix(got, "250 ") {
			t.Fatalf("command completion for %q = %q", testCase.address, got)
		}
		if got := client.command("QUIT"); !strings.HasPrefix(got, "221 ") {
			t.Fatalf("QUIT response = %q", got)
		}
	}
	for index, testCase := range cases {
		got := <-received
		if got.sender != "reader@example.test" || got.group != testCase.group || got.line != testCase.line {
			t.Errorf("command %d = %+v, want sender reader@example.test, group %q, line %q", index, got, testCase.group, testCase.line)
		}
	}
}

func TestSMTPEmailCommandAddressValidationAndIsolation(t *testing.T) {
	server, database := newTestSMTPServer(t,
		store.Group{Name: "comp.test", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"},
		store.Group{Name: "comp.private", Visibility: "private", Posting: "open", NonMemberPolicy: "accept"},
	)
	for _, testCase := range []struct {
		address string
		kind    recipientKind
		group   string
	}{
		{"comp.test-request@example.test", recipientGroupCommand, "comp.test"},
		{"commands@example.test", recipientGlobalCommand, ""},
		{"list+commands@example.test", recipientGlobalCommand, ""},
		{"list+comp.test@example.test", recipientPost, "comp.test"},
	} {
		recipient, err := server.parseRecipient(context.Background(), "TO:<"+testCase.address+">")
		if err != nil || recipient.kind != testCase.kind || recipient.group != testCase.group {
			t.Errorf("parseRecipient(%q) = %+v, %v", testCase.address, recipient, err)
		}
	}
	for _, address := range []string{
		"comp.unknown-request@example.test",
		"comp.private-request@example.test",
		"commands@other.test",
		"other+comp.test@example.test",
	} {
		if _, err := server.parseRecipient(context.Background(), "TO:<"+address+">"); err == nil {
			t.Errorf("parseRecipient(%q) succeeded", address)
		}
	}

	client := startTestSession(t, server)
	for _, command := range []string{
		"EHLO mx.example.test",
		"MAIL FROM:<sender@remote.test>",
		"RCPT TO:<list+comp.test@example.test>",
		"DATA",
	} {
		got := client.command(command)
		if command == "DATA" {
			if !strings.HasPrefix(got, "354 ") {
				t.Fatalf("DATA response = %q", got)
			}
		} else if !smtpPositive(got) {
			t.Fatalf("%s response = %q", command, got)
		}
	}
	message := "From: Sender <sender@remote.test>\r\nSubject: Not a command\r\nMessage-ID: <smtp-not-command@remote.test>\r\n\r\nNOT_A_COMMAND\r\n.\r\n"
	if _, err := client.connection.Write([]byte(message)); err != nil {
		t.Fatal(err)
	}
	if got := client.response(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("ordinary post completion = %q", got)
	}
	if _, _, err := database.PublicArticle(context.Background(), "<smtp-not-command@remote.test>"); err != nil {
		t.Fatalf("unrecognized command text was not delivered as an article: %v", err)
	}
	if got := client.command("QUIT"); !strings.HasPrefix(got, "221 ") {
		t.Fatalf("QUIT response = %q", got)
	}
}

func TestSMTPEmailCommandsCannotMixRecipients(t *testing.T) {
	server, _ := newTestSMTPServer(t, store.Group{Name: "comp.test", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"})
	client := startTestSession(t, server)
	for _, command := range []string{
		"EHLO mx.example.test",
		"MAIL FROM:<reader@example.test>",
		"RCPT TO:<commands@example.test>",
	} {
		if got := client.command(command); !smtpPositive(got) {
			t.Fatalf("%s response = %q", command, got)
		}
	}
	if got := client.command("RCPT TO:<list+comp.test@example.test>"); !strings.HasPrefix(got, "452 ") {
		t.Fatalf("mixed-recipient response = %q", got)
	}
	if got := client.command("RSET"); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("RSET response = %q", got)
	}
	if got := client.command("QUIT"); !strings.HasPrefix(got, "221 ") {
		t.Fatalf("QUIT response = %q", got)
	}
}

type deadlineConn struct{ net.Conn }

func (deadlineConn) SetReadDeadline(time.Time) error  { return nil }
func (deadlineConn) SetWriteDeadline(time.Time) error { return nil }
func (deadlineConn) SetDeadline(time.Time) error      { return nil }

type smtpTestClient struct {
	t          *testing.T
	connection net.Conn
	reader     *bufio.Reader
}

func startTestSession(t *testing.T, server *Server) *smtpTestClient {
	t.Helper()
	serverConnection, clientConnection := net.Pipe()
	client := &smtpTestClient{t: t, connection: clientConnection, reader: bufio.NewReader(clientConnection)}
	done := make(chan struct{})
	go func() {
		server.ServeConn(context.Background(), serverConnection)
		close(done)
	}()
	t.Cleanup(func() {
		_ = client.connection.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("SMTP test session did not close")
		}
	})
	if got := client.response(); !strings.HasPrefix(got, "220 ") {
		t.Fatalf("SMTP greeting = %q", got)
	}
	return client
}

func (c *smtpTestClient) command(command string) string {
	c.t.Helper()
	_ = c.connection.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := fmt.Fprintf(c.connection, "%s\r\n", command); err != nil {
		c.t.Fatal(err)
	}
	return c.response()
}

func (c *smtpTestClient) response() string {
	c.t.Helper()
	_ = c.connection.SetDeadline(time.Now().Add(3 * time.Second))
	var lines []string
	for {
		line, err := c.reader.ReadString('\n')
		if err != nil {
			c.t.Fatal(err)
		}
		line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		lines = append(lines, line)
		if len(line) < 4 || line[3] != '-' {
			break
		}
	}
	return strings.Join(lines, "\n")
}

func newTestSMTPServer(t *testing.T, groups ...store.Group) (*Server, *store.Store) {
	t.Helper()
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	for _, group := range groups {
		if err := database.CreateGroup(context.Background(), group); err != nil {
			t.Fatal(err)
		}
	}
	return &Server{
		Articles: &service.ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool")},
		FQDN:     "example.test",
	}, database
}

func makeTestCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.test"},
		DNSNames:     []string{"example.test"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	certificate, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return certificate, roots
}

func TestFirstBodyLineDecodesPlainTextEmailBodies(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("DIGEST comp.test\nremaining text"))
	cases := []struct {
		name    string
		message string
		want    string
	}{
		{"plain", "Content-Type: text/plain; charset=UTF-8\r\n\r\n\r\nSUBSCRIBE\r\n", "SUBSCRIBE"},
		{"default-content-type", "Subject: commands\r\n\r\nHELP\r\n", "HELP"},
		{"quoted-printable", "Content-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nDIGEST=20comp.test\r\n", "DIGEST comp.test"},
		{"base64", "Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n" + encoded + "\r\n", "DIGEST comp.test"},
		{"html", "Content-Type: text/html\r\n\r\nSUBSCRIBE\r\n", ""},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := firstBodyLine([]byte(testCase.message)); got != testCase.want {
				t.Fatalf("firstBodyLine() = %q, want %q", got, testCase.want)
			}
		})
	}
}

func smtpPositive(response string) bool {
	return strings.HasPrefix(response, "250 ") || strings.HasPrefix(response, "250-")
}
