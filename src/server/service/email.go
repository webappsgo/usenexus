package service

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/netip"
	"net/smtp"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/mailauth"
)

type SMTPConfig struct {
	Host, Username, Password, TLS string
	Port                          int
	FromName, FromEmail, FQDN     string
}

type EmailMessage struct {
	To, Subject, Text, HTML string
	ReplyTo                 string
	Headers                 map[string]string
	Digest                  []DigestArticle
}

type DigestArticle struct {
	Raw []byte
}

type DKIMSigningKey struct {
	Domain, Selector string
	Signer           crypto.Signer
	Enabled          bool
}

type EmailSender struct {
	Config   SMTPConfig
	Timeout  time.Duration
	DKIMKeys []DKIMSigningKey
}

func DetectSMTP(ctx context.Context, base SMTPConfig, hosts []string, ports []int) (SMTPConfig, bool) {
	probe := EmailSender{Config: base, Timeout: 800 * time.Millisecond}
	for _, host := range hosts {
		if strings.TrimSpace(host) == "" {
			continue
		}
		for _, port := range ports {
			probe.Config.Host = host
			probe.Config.Port = port
			if err := probe.Test(ctx); err == nil {
				return probe.Config, true
			}
		}
	}
	return SMTPConfig{}, false
}

func (s EmailSender) Configured() bool {
	return strings.TrimSpace(s.Config.Host) != "" && s.Config.Port > 0 && strings.TrimSpace(s.Config.FromEmail) != ""
}

func (s EmailSender) CanSignConfiguredFrom() bool {
	from, err := parseMailbox(s.Config.FromEmail)
	if err != nil {
		return false
	}
	return s.canSignFromAddress(from)
}

func (s EmailSender) canSignFromAddress(from string) bool {
	_, fromDomain, found := strings.Cut(from, "@")
	if !found {
		return false
	}
	fromDomain, err := mailauth.NormalizeSigningDomain(fromDomain)
	if err != nil {
		return false
	}
	matching := 0
	for _, key := range s.DKIMKeys {
		if !key.Enabled {
			continue
		}
		domain, normalizeErr := mailauth.NormalizeSigningDomain(key.Domain)
		if normalizeErr == nil && domain == fromDomain && key.Selector != "" && key.Signer != nil {
			matching++
		}
	}
	return matching == 1
}

func (s EmailSender) Test(ctx context.Context) error {
	if !s.Configured() {
		return errors.New("SMTP is not configured")
	}
	client, err := s.connect(ctx)
	if err != nil {
		return err
	}
	return client.Quit()
}

func (s EmailSender) Send(ctx context.Context, message EmailMessage) (resultErr error) {
	if !s.Configured() {
		return errors.New("SMTP is not configured")
	}
	if message.Text == "" {
		return errors.New("email text body must not be empty")
	}
	from, err := parseMailbox(s.Config.FromEmail)
	if err != nil {
		return fmt.Errorf("invalid SMTP from email: %w", err)
	}
	if message.Headers["List-Unsubscribe-Post"] != "" && !s.canSignFromAddress(from) {
		delete(message.Headers, "List-Unsubscribe-Post")
		message.Headers["List-Unsubscribe"] = withoutHTTPSListUnsubscribeURI(message.Headers["List-Unsubscribe"])
	}
	to, err := parseMailbox(message.To)
	if err != nil {
		return fmt.Errorf("invalid email recipient: %w", err)
	}
	if message.ReplyTo != "" {
		replyTo, parseErr := parseMailbox(message.ReplyTo)
		if parseErr != nil {
			return fmt.Errorf("invalid email reply-to address: %w", parseErr)
		}
		message.ReplyTo = replyTo
	}
	if hasLineBreak(message.Subject) || hasLineBreak(s.Config.FromName) {
		return errors.New("email headers must not contain line breaks")
	}
	for name, value := range message.Headers {
		if !validEmailHeaderName(name) || hasLineBreak(value) {
			return errors.New("email headers must have valid names and contain no line breaks")
		}
	}
	if message.Subject == "" {
		return errors.New("email subject must not be empty")
	}
	data, err := s.message(from, to, message)
	if err != nil {
		return err
	}
	data, err = s.signMessage(data)
	if err != nil {
		return err
	}
	client, err := s.connect(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if err := client.Quit(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("quit SMTP session: %w", err))
		}
	}()
	if err := client.Mail(from); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err = w.Write(data); err != nil {
		_ = w.Close()
		return err
	}
	return w.Close()
}

func withoutHTTPSListUnsubscribeURI(value string) string {
	parts := strings.Split(value, ",")
	kept := parts[:0]
	for _, part := range parts {
		uri := strings.Trim(strings.TrimSpace(part), "<>")
		parsed, err := url.Parse(uri)
		if err == nil && parsed.Scheme == "https" {
			continue
		}
		kept = append(kept, strings.TrimSpace(part))
	}
	return strings.Join(kept, ", ")
}

func validEmailHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for _, char := range name {
		letter := char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z'
		digit := char >= '0' && char <= '9'
		if !letter && !digit && !strings.ContainsRune("!#$%&'*+-.^_`|~", char) {
			return false
		}
	}
	return true
}

func sortedEmailHeaderNames(headers map[string]string) []string {
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (s EmailSender) connect(ctx context.Context) (*smtp.Client, error) {
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	address := net.JoinHostPort(s.Config.Host, fmt.Sprint(s.Config.Port))
	dialer := net.Dialer{Timeout: timeout}
	mode := strings.ToLower(s.Config.TLS)
	if mode == "" {
		mode = "auto"
	}
	if mode == "auto" && s.Config.Port == 465 {
		mode = "tls"
	}
	var conn net.Conn
	var err error
	if mode == "tls" {
		conn, err = (&tls.Dialer{NetDialer: &dialer, Config: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: s.Config.Host, InsecureSkipVerify: privateSMTPHost(s.Config.Host)}}).DialContext(ctx, "tcp", address)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", address)
	}
	if err != nil {
		return nil, err
	}
	client, err := smtp.NewClient(conn, s.Config.Host)
	if err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	tlsEstablished := mode == "tls"
	if mode == "starttls" || mode == "auto" {
		ok, _ := client.Extension("STARTTLS")
		if !ok && mode == "starttls" {
			return nil, errors.Join(errors.New("SMTP server does not offer STARTTLS"), client.Close())
		}
		if ok {
			if err := client.StartTLS(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: s.Config.Host, InsecureSkipVerify: privateSMTPHost(s.Config.Host)}); err != nil {
				return nil, errors.Join(err, client.Close())
			}
			tlsEstablished = true
		}
	} else if mode != "tls" && mode != "none" {
		return nil, errors.Join(errors.New("unknown SMTP TLS mode"), client.Close())
	}
	if s.Config.Username != "" || s.Config.Password != "" {
		if !tlsEstablished {
			return nil, errors.Join(errors.New("SMTP authentication requires TLS"), client.Close())
		}
		auth := smtp.PlainAuth("", s.Config.Username, s.Config.Password, s.Config.Host)
		if err := client.Auth(auth); err != nil {
			return nil, errors.Join(err, client.Close())
		}
	}
	return client, nil
}

func (s EmailSender) signMessage(raw []byte) ([]byte, error) {
	if len(s.DKIMKeys) == 0 {
		return raw, nil
	}
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("read generated email before DKIM signing: %w", err)
	}
	from, err := mail.ParseAddress(message.Header.Get("From"))
	if err != nil {
		return nil, errors.New("generated email From header is invalid")
	}
	_, fromDomain, found := strings.Cut(from.Address, "@")
	if !found {
		return nil, errors.New("generated email From address has no domain")
	}
	fromDomain, err = mailauth.NormalizeSigningDomain(fromDomain)
	if err != nil {
		return nil, errors.New("generated email From domain is invalid")
	}
	var selected *DKIMSigningKey
	for index := range s.DKIMKeys {
		key := &s.DKIMKeys[index]
		if !key.Enabled {
			continue
		}
		domain, normalizeErr := mailauth.NormalizeSigningDomain(key.Domain)
		if normalizeErr != nil {
			return nil, fmt.Errorf("invalid configured DKIM domain: %w", normalizeErr)
		}
		if domain != fromDomain {
			continue
		}
		if selected != nil {
			return nil, errors.New("multiple active DKIM signing keys match the generated email domain")
		}
		selected = key
	}
	if selected == nil {
		return raw, nil
	}
	return mailauth.SignMessage(raw, selected.Domain, selected.Selector, selected.Signer)
}

func (s EmailSender) message(from, to string, msg EmailMessage) ([]byte, error) {
	name := s.Config.FromName
	if name == "" {
		name = "usenexus"
	}
	fromHeader := (&mail.Address{Name: name, Address: from}).String()
	boundaryBytes := make([]byte, 18)
	if _, err := rand.Read(boundaryBytes); err != nil {
		return nil, err
	}
	messageID := make([]byte, 18)
	if _, err := rand.Read(messageID); err != nil {
		return nil, err
	}
	fqdn := s.Config.FQDN
	if fqdn == "" {
		fqdn = "localhost"
	}
	var body bytes.Buffer
	fmt.Fprintf(&body, "From: %s\r\nTo: %s\r\nSubject: %s\r\n", fromHeader, to, mime.QEncoding.Encode("UTF-8", msg.Subject))
	if msg.ReplyTo != "" {
		fmt.Fprintf(&body, "Reply-To: %s\r\n", msg.ReplyTo)
	}
	for _, name := range sortedEmailHeaderNames(msg.Headers) {
		fmt.Fprintf(&body, "%s: %s\r\n", name, msg.Headers[name])
	}
	fmt.Fprintf(&body, "Date: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\nAuto-Submitted: auto-generated\r\nContent-Type: multipart/alternative; boundary=\"%x\"\r\n\r\n", time.Now().Format(time.RFC1123Z), base64.RawURLEncoding.EncodeToString(messageID), fqdn, boundaryBytes)
	writePart := func(contentType, value string) error {
		fmt.Fprintf(&body, "--%x\r\nContent-Type: %s; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", boundaryBytes, contentType)
		qp := quotedprintable.NewWriter(&body)
		if _, err := io.WriteString(qp, value); err != nil {
			return err
		}
		if err := qp.Close(); err != nil {
			return err
		}
		body.WriteString("\r\n")
		return nil
	}
	if err := writePart("text/plain", msg.Text); err != nil {
		return nil, err
	}
	if msg.HTML == "" {
		msg.HTML = "<pre>" + html.EscapeString(msg.Text) + "</pre>"
	}
	if err := writePart("text/html", msg.HTML); err != nil {
		return nil, err
	}
	if len(msg.Digest) > 0 {
		digestBoundary := make([]byte, 18)
		if _, err := rand.Read(digestBoundary); err != nil {
			return nil, err
		}
		fmt.Fprintf(&body, "--%x\r\nContent-Type: multipart/digest; boundary=\"%x\"\r\n\r\n", boundaryBytes, digestBoundary)
		for _, article := range msg.Digest {
			if len(article.Raw) == 0 {
				return nil, errors.New("digest article must not be empty")
			}
			fmt.Fprintf(&body, "--%x\r\nContent-Type: message/rfc822\r\nContent-Transfer-Encoding: 8bit\r\n\r\n", digestBoundary)
			articleBody := strings.ReplaceAll(string(article.Raw), "\r\n", "\n")
			articleBody = strings.ReplaceAll(articleBody, "\r", "\n")
			articleBody = strings.ReplaceAll(articleBody, "\n", "\r\n")
			body.WriteString(articleBody)
			body.WriteString("\r\n")
		}
		fmt.Fprintf(&body, "--%x--\r\n", digestBoundary)
	}
	fmt.Fprintf(&body, "--%x--\r\n", boundaryBytes)
	return body.Bytes(), nil
}

func parseMailbox(value string) (string, error) {
	if hasLineBreak(value) {
		return "", errors.New("line breaks are not allowed")
	}
	addr, err := mail.ParseAddress(value)
	if err != nil {
		return "", err
	}
	return addr.Address, nil
}

func hasLineBreak(value string) bool { return strings.ContainsAny(value, "\r\n") }

func privateSMTPHost(host string) bool {
	address, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	return address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsUnspecified() || address.Is4In6() && address.Unmap().IsPrivate() || address.Is4() && address.As4()[0] == 100 && address.As4()[1]&0xc0 == 64
}
