package service

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"
)

func TestEmailMessageStandards(t *testing.T) {
	sender := EmailSender{Config: SMTPConfig{FromName: "Nexus Café", FromEmail: "no-reply@example.test", FQDN: "example.test"}}
	data, err := sender.message("no-reply@example.test", "user@example.test", EmailMessage{To: "user@example.test", ReplyTo: "notifications@example.test", Subject: "Vérification", Text: "Please verify your account.", Headers: map[string]string{"List-Id": "<comp.test.example.test>"}})
	if err != nil {
		t.Fatal(err)
	}
	message, err := mail.ReadMessage(bufio.NewReader(strings.NewReader(string(data))))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := new(mime.WordDecoder).DecodeHeader(message.Header.Get("Subject")); err != nil || got != "Vérification" {
		t.Fatalf("subject decode = %q, %v", got, err)
	}
	from, err := mail.ParseAddress(message.Header.Get("From"))
	if err != nil {
		t.Fatal(err)
	}
	if from.Name != "Nexus Café" {
		t.Fatalf("from display name = %q", from.Name)
	}
	if message.Header.Get("Reply-To") != "notifications@example.test" {
		t.Fatalf("Reply-To = %q", message.Header.Get("Reply-To"))
	}
	if message.Header.Get("List-Id") != "<comp.test.example.test>" {
		t.Fatalf("List-Id = %q", message.Header.Get("List-Id"))
	}
	for _, key := range []string{"Date", "Message-ID", "MIME-Version", "Auto-Submitted"} {
		if message.Header.Get(key) == "" {
			t.Errorf("missing %s header", key)
		}
	}
	if message.Header.Get("MIME-Version") != "1.0" || message.Header.Get("Auto-Submitted") != "auto-generated" {
		t.Fatal("unexpected required header values")
	}
	_, params, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	reader := multipart.NewReader(message.Body, params["boundary"])
	for _, expected := range []string{"text/plain", "text/html"} {
		part, err := reader.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		mediaType, _, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if err != nil {
			t.Fatal(err)
		}
		if mediaType != expected {
			t.Fatalf("part type = %q, want %q", mediaType, expected)
		}
		body, err := io.ReadAll(part)
		if err != nil {
			t.Fatal(err)
		}
		if len(body) == 0 {
			t.Fatalf("%s part is empty", expected)
		}
	}
}

func TestEmailSenderSignsMatchingEnabledDKIMDomain(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	sender := EmailSender{
		DKIMKeys: []DKIMSigningKey{{Domain: "EXAMPLE.TEST.", Selector: "mail-1", Signer: key, Enabled: true}},
	}
	raw, err := sender.message("no-reply@example.test", "user@example.test", EmailMessage{
		To: "user@example.test", Subject: "List message", Text: "body",
		Headers: map[string]string{
			"List-Unsubscribe":      "<https://example.test/unsubscribe/token>",
			"List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := sender.signMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	message, err := mail.ReadMessage(strings.NewReader(string(signed)))
	if err != nil {
		t.Fatal(err)
	}
	signature := message.Header.Get("DKIM-Signature")
	if signature == "" || !strings.Contains(strings.ToLower(signature), "list-unsubscribe:") || !strings.Contains(strings.ToLower(signature), "list-unsubscribe-post:") {
		t.Fatalf("DKIM signature does not cover both unsubscribe headers: %q", signature)
	}
	publicKey := base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PublicKey(&key.PublicKey))
	verifications, err := dkim.VerifyWithOptions(strings.NewReader(string(signed)), &dkim.VerifyOptions{
		LookupTXT: func(name string) ([]string, error) {
			if name != "mail-1._domainkey.example.test" {
				t.Fatalf("DKIM lookup name = %q", name)
			}
			return []string{"v=DKIM1; k=rsa; p=" + publicKey}, nil
		},
	})
	if err != nil || len(verifications) != 1 || verifications[0].Err != nil {
		t.Fatalf("signed email verification = %#v, %v", verifications, err)
	}
}

func TestUnsignedMailRemovesOneClickPOSTAndHTTPSUnsubscribeURI(t *testing.T) {
	got := withoutHTTPSListUnsubscribeURI("<mailto:list-request@example.test?body=UNSUBSCRIBE>, <https://example.test/users/unsubscribe/token>")
	want := "<mailto:list-request@example.test?body=UNSUBSCRIBE>"
	if got != want {
		t.Fatalf("unsubscribe URI without DKIM = %q, want %q", got, want)
	}
}

func TestEmailSenderDoesNotSignUnmatchedOrDisabledDKIMDomain(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("From: no-reply@example.test\r\nSubject: test\r\n\r\nbody\r\n")
	for _, candidate := range []DKIMSigningKey{
		{Domain: "other.example.test", Selector: "mail", Signer: key, Enabled: true},
		{Domain: "example.test", Selector: "mail", Signer: key, Enabled: false},
	} {
		signed, err := (EmailSender{DKIMKeys: []DKIMSigningKey{candidate}}).signMessage(raw)
		if err != nil {
			t.Fatal(err)
		}
		if string(signed) != string(raw) {
			t.Fatalf("unmatched or disabled DKIM key changed message: %q", signed)
		}
	}
}

func TestEmailHeaderInjectionRejected(t *testing.T) {
	sender := EmailSender{Config: SMTPConfig{Host: "smtp.example.test", Port: 587, TLS: "auto", FromName: "Valid", FromEmail: "noreply@example.test", FQDN: "example.test"}}
	for _, test := range []struct {
		name    string
		message EmailMessage
	}{{"recipient", EmailMessage{To: "victim@example.test\r\nBcc:other@example.test", Subject: "Hi", Text: "body"}}, {"subject", EmailMessage{To: "victim@example.test", Subject: "Hi\r\nBcc:other@example.test", Text: "body"}}, {"reply-to", EmailMessage{To: "victim@example.test", ReplyTo: "safe@example.test\r\nBcc:other@example.test", Subject: "Hi", Text: "body"}}, {"list header", EmailMessage{To: "victim@example.test", Subject: "Hi", Text: "body", Headers: map[string]string{"List-Help": "<mailto:help@example.test>\r\nBcc:other@example.test"}}}} {
		t.Run(test.name, func(t *testing.T) {
			if err := sender.Send(t.Context(), test.message); err == nil {
				t.Fatal("expected header validation error")
			}
		})
	}
	if err := (EmailSender{Config: SMTPConfig{Host: "smtp.example.test", Port: 587, FromName: "Bad\nName", FromEmail: "noreply@example.test"}}).Send(t.Context(), EmailMessage{To: "victim@example.test", Subject: "Hi", Text: "body"}); err == nil {
		t.Fatal("expected display name validation error")
	}
}

func TestEmailSenderRejectsInvalidMessagesBeforeConnecting(t *testing.T) {
	sender := EmailSender{Config: SMTPConfig{Host: "smtp.example.test", Port: 587, TLS: "auto", FromEmail: "noreply@example.test"}}
	cases := []struct {
		name    string
		message EmailMessage
	}{
		{"empty body", EmailMessage{To: "user@example.test", Subject: "Hello"}},
		{"empty subject", EmailMessage{To: "user@example.test", Text: "body"}},
		{"invalid recipient", EmailMessage{To: "not-an-address", Subject: "Hello", Text: "body"}},
		{"invalid reply-to", EmailMessage{To: "user@example.test", ReplyTo: "bad address", Subject: "Hello", Text: "body"}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if err := sender.Send(t.Context(), test.message); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
	if err := (EmailSender{Config: SMTPConfig{Port: 587}}).Test(t.Context()); err == nil {
		t.Fatal("unconfigured SMTP test succeeded")
	}
	if err := (EmailSender{Config: SMTPConfig{Host: "127.0.0.1", Port: 1, TLS: "none", FromEmail: "noreply@example.test"}, Timeout: 100 * time.Millisecond}).Test(t.Context()); err == nil {
		t.Fatal("unreachable SMTP server passed the connection test")
	}
	if !(EmailSender{Config: SMTPConfig{Host: "smtp.example.test", Port: 587, FromEmail: "noreply@example.test"}}).Configured() {
		t.Fatal("configured relay was not recognized")
	}
	if (EmailSender{}).Configured() {
		t.Fatal("empty relay was recognized as configured")
	}
}

func TestPrivateSMTPHostClassification(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "10.1.2.3", "172.17.0.1", "192.168.1.2", "100.64.0.1", "169.254.1.1", "::1", "fc00::1", "fe80::1"} {
		if !privateSMTPHost(host) {
			t.Errorf("private host %q was not classified", host)
		}
	}
	for _, host := range []string{"8.8.8.8", "smtp.example.test"} {
		if privateSMTPHost(host) {
			t.Errorf("public/hostname %q classified private", host)
		}
	}
}

func TestEmailSenderSendsCompleteMessage(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer checkServiceTestClose(t, listener.Close, "SMTP test listener")
	received := make(chan string, 1)
	serverErr := make(chan error, 1)
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer func() {
			if err := conn.Close(); err != nil {
				t.Errorf("close SMTP test connection: %v", err)
			}
		}()
		reader := bufio.NewReader(conn)
		write := func(value string) error { _, err := fmt.Fprint(conn, value+"\r\n"); return err }
		if err := write("220 localhost ESMTP"); err != nil {
			serverErr <- err
			return
		}
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				serverErr <- err
				return
			}
			switch strings.ToUpper(strings.TrimSpace(line)) {
			case "EHLO LOCALHOST":
				_ = write("250 localhost")
			case strings.ToUpper("MAIL FROM:<no-reply@example.test>"):
				_ = write("250 sender accepted")
			case strings.ToUpper("RCPT TO:<user@example.test>"):
				_ = write("250 recipient accepted")
			case "DATA":
				_ = write("354 send data")
				var data strings.Builder
				for {
					row, readErr := reader.ReadString('\n')
					if readErr != nil {
						serverErr <- readErr
						return
					}
					if strings.TrimSpace(row) == "." {
						break
					}
					data.WriteString(row)
				}
				received <- data.String()
				_ = write("250 queued")
			case "QUIT":
				_ = write("221 bye")
				serverErr <- nil
				return
			default:
				_ = write("500 unexpected command: " + strings.TrimSpace(line))
			}
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	sender := EmailSender{Config: SMTPConfig{Host: "127.0.0.1", Port: port, TLS: "none", FromName: "usenexus", FromEmail: "no-reply@example.test", FQDN: "example.test"}}
	if !sender.Configured() {
		t.Fatal("complete SMTP configuration was not recognized")
	}
	if err := sender.Send(t.Context(), EmailMessage{To: "user@example.test", Subject: "Test message", Text: "body"}); err != nil {
		t.Fatal(err)
	}
	select {
	case data := <-received:
		for _, fragment := range []string{"Auto-Submitted: auto-generated", "Content-Type: multipart/alternative", "Subject: Test message", "body"} {
			if !strings.Contains(data, fragment) {
				t.Errorf("message missing %q", fragment)
			}
		}
	case <-time.After(time.Second):
		t.Fatal("SMTP server did not receive message")
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	<-serverDone
}

func TestDetectSMTPUsesCandidatePriorityAndHandshake(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer checkServiceTestClose(t, listener.Close, "SMTP test listener")
	port := listener.Addr().(*net.TCPAddr).Port
	serverErr := make(chan error, 1)
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer func() {
			if err := conn.Close(); err != nil {
				t.Errorf("close SMTP test connection: %v", err)
			}
		}()
		reader := bufio.NewReader(conn)
		if _, err := fmt.Fprint(conn, "220 localhost ESMTP\r\n"); err != nil {
			serverErr <- err
			return
		}
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				serverErr <- err
				return
			}
			switch strings.ToUpper(strings.TrimSpace(line)) {
			case "EHLO LOCALHOST":
				_, err = fmt.Fprint(conn, "250 localhost\r\n")
			case "QUIT":
				_, err = fmt.Fprint(conn, "221 bye\r\n")
				serverErr <- err
				return
			default:
				_, err = fmt.Fprint(conn, "500 unexpected command\r\n")
			}
			if err != nil {
				serverErr <- err
				return
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	detected, ok := DetectSMTP(ctx, SMTPConfig{FromEmail: "no-reply@example.test", TLS: "auto"}, []string{"127.0.0.2", "127.0.0.1"}, []int{1, port})
	if !ok {
		t.Fatal("working SMTP candidate was not detected")
	}
	if detected.Host != "127.0.0.1" || detected.Port != port || detected.TLS != "auto" {
		t.Fatalf("detected config = %+v", detected)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	<-serverDone
}

func checkServiceTestClose(t *testing.T, closeResource func() error, resource string) {
	t.Helper()
	t.Cleanup(func() {
		if err := closeResource(); err != nil {
			t.Errorf("close %s: %v", resource, err)
		}
	})
}
