package smtp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/netip"
	"net/textproto"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/usenexus/src/mailauth"
	"github.com/webappsgo/usenexus/src/server/service"
)

const (
	defaultMessageSize   = 10 << 20
	defaultMaxRecipients = 50
	defaultConnections   = 256
	maxCommandLine       = 512
	maxMessageLine       = 1000
)

var (
	errLineTooLong     = errors.New("SMTP line exceeds its limit")
	errInvalidCRLF     = errors.New("SMTP line does not end with CRLF")
	errMessageTooLarge = errors.New("SMTP message exceeds configured limit")
)

type Authenticator func(context.Context, string, string) bool

type EmailCommandHandler func(context.Context, string, string, string) error

type Server struct {
	Articles        *service.ArticleService
	InboundAuth     *mailauth.Checker
	FQDN            string
	TLSConfig       *tls.Config
	RequireSTARTTLS bool
	RequireAuth     bool
	TrustedNetworks []string
	TrustedOnly     bool
	Authenticate    Authenticator
	HandleCommand   EmailCommandHandler
	OnArticle       func(context.Context, string, string, []string)
	MaxMessageSize  int64
	MaxRecipients   int
	MaxConnections  int
	ReadTimeout     time.Duration
	WriteTimeout    time.Duration
}

func (s *Server) Serve(ctx context.Context, listener net.Listener) (resultErr error) {
	if s.Articles == nil || s.Articles.Store == nil {
		return errors.New("SMTP article service is required")
	}
	maxConnections := s.MaxConnections
	if maxConnections < 1 {
		maxConnections = defaultConnections
	}
	connections := make(chan struct{}, maxConnections)
	var handlers sync.WaitGroup
	stopClose := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stopClose()
	defer func() {
		if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			resultErr = errors.Join(resultErr, fmt.Errorf("close SMTP listener: %w", err))
		}
	}()
	for {
		connection, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			handlers.Wait()
			return fmt.Errorf("accept SMTP connection: %w", err)
		}
		select {
		case connections <- struct{}{}:
			handlers.Add(1)
			go func() {
				defer handlers.Done()
				defer func() { <-connections }()
				s.ServeConn(ctx, connection)
			}()
		default:
			_ = connection.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = io.WriteString(connection, "421 4.3.2 Too many SMTP connections\r\n")
			_ = connection.Close()
		}
	}
	handlers.Wait()
	return nil
}

func (s *Server) ServeConn(ctx context.Context, connection net.Conn) {
	defer func() {
		if err := connection.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			slog.Error("close SMTP connection", "error", err)
		}
	}()
	readTimeout := s.ReadTimeout
	if readTimeout <= 0 {
		readTimeout = 5 * time.Minute
	}
	writeTimeout := s.WriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = 30 * time.Second
	}
	shutdownConn := connection
	var shutdownConnMu sync.RWMutex
	stopShutdownDeadline := context.AfterFunc(ctx, func() {
		shutdownConnMu.RLock()
		activeConnection := shutdownConn
		shutdownConnMu.RUnlock()
		_ = activeConnection.SetDeadline(time.Now().Add(30 * time.Second))
	})
	defer stopShutdownDeadline()

	reader := bufio.NewReaderSize(connection, 4096)
	writer := bufio.NewWriterSize(connection, 4096)
	secure := isTLS(connection)
	trustedPeer := s.isTrustedPeer(connection.RemoteAddr())
	if trustedPeer && len(s.TrustedNetworks) > 0 {
		slog.Info("SMTP trusted ingress peer matched", "profile", "mx", "remote", connection.RemoteAddr().String(), "recipient_scope", "hosted_lists_only")
	}
	if s.TrustedOnly && !trustedPeer {
		_ = connection.SetWriteDeadline(time.Now().Add(writeTimeout))
		_, _ = io.WriteString(connection, "550 5.7.1 Source is not permitted to submit mail to hosted lists\r\n")
		return
	}
	seenEHLO := false
	greeted := false
	heloIdentity := ""
	transaction := smtpTransaction{}
	userAuthenticated := false
	authenticatedUserID := ""

	write := func(format string, args ...any) bool {
		_ = connection.SetWriteDeadline(time.Now().Add(writeTimeout))
		if _, err := fmt.Fprintf(writer, format+"\r\n", args...); err != nil {
			return false
		}
		return writer.Flush() == nil
	}
	if !write("220 %s ESMTP usenexus ready", s.hostname()) {
		return
	}

	for {
		if ctx.Err() != nil {
			_ = write("421 4.3.2 Server shutting down")
			return
		}
		_ = connection.SetReadDeadline(time.Now().Add(readTimeout))
		line, err := readProtocolLine(reader, maxCommandLine)
		if err != nil {
			if errors.Is(err, errLineTooLong) {
				if !write("500 5.5.2 Command line too long") {
					return
				}
				continue
			}
			return
		}
		command, argument, ok := splitCommand(string(line))
		if !ok {
			if !write("500 5.5.2 Empty command") {
				return
			}
			continue
		}
		switch command {
		case "EHLO":
			if argument == "" || strings.ContainsAny(argument, " \t") {
				if !write("501 5.5.4 EHLO requires a domain or address literal") {
					return
				}
				continue
			}
			seenEHLO = true
			greeted = true
			transaction.reset()
			heloIdentity = argument
			if !s.writeEHLO(writer, connection, writeTimeout) {
				return
			}
		case "HELO":
			if argument == "" || strings.ContainsAny(argument, " \t") {
				if !write("501 5.5.4 HELO requires a domain or address literal") {
					return
				}
				continue
			}
			seenEHLO = false
			greeted = true
			transaction.reset()
			heloIdentity = argument
			if !write("250 %s", s.hostname()) {
				return
			}
		case "NOOP":
			if argument != "" {
				if !write("501 5.5.4 NOOP does not accept arguments") {
					return
				}
			} else if !write("250 2.0.0 OK") {
				return
			}
		case "QUIT":
			if argument != "" {
				_ = write("501 5.5.4 QUIT does not accept arguments")
				return
			}
			_ = write("221 2.0.0 %s closing connection", s.hostname())
			return
		case "HELP":
			if !write("214-Commands: EHLO HELO MAIL RCPT DATA RSET NOOP QUIT STARTTLS AUTH") || !write("214 End of help") {
				return
			}
		case "RSET":
			transaction.reset()
			if !write("250 2.0.0 Reset state") {
				return
			}
		case "STARTTLS":
			if argument != "" {
				if !write("501 5.5.4 STARTTLS does not accept arguments") {
					return
				}
				continue
			}
			if secure || s.TLSConfig == nil {
				if !write("454 4.7.0 TLS not available") {
					return
				}
				continue
			}
			if transaction.senderSet || len(transaction.recipients) != 0 {
				if !write("503 5.5.1 STARTTLS not permitted during a mail transaction") {
					return
				}
				continue
			}
			if reader.Buffered() != 0 {
				_ = write("554 5.5.0 Pipelined data before STARTTLS")
				return
			}
			if !write("220 2.0.0 Ready to start TLS") {
				return
			}
			tlsConfig := s.TLSConfig.Clone()
			if tlsConfig.MinVersion == 0 {
				tlsConfig.MinVersion = tls.VersionTLS12
			}
			tlsConnection := tls.Server(connection, tlsConfig)
			_ = tlsConnection.SetDeadline(time.Now().Add(writeTimeout))
			if err := tlsConnection.HandshakeContext(ctx); err != nil {
				return
			}
			connection = tlsConnection
			shutdownConnMu.Lock()
			shutdownConn = connection
			shutdownConnMu.Unlock()
			reader = bufio.NewReaderSize(connection, 4096)
			writer = bufio.NewWriterSize(connection, 4096)
			secure = true
			seenEHLO = false
			greeted = false
			heloIdentity = ""
			userAuthenticated = false
			authenticatedUserID = ""
			transaction.reset()
		case "AUTH":
			if !seenEHLO {
				if !write("503 5.5.1 Send EHLO first") {
					return
				}
				continue
			}
			if transaction.senderSet {
				if !write("503 5.5.1 AUTH not permitted during a mail transaction") {
					return
				}
				continue
			}
			if !secure {
				if !write("538 5.7.11 Encryption required for requested authentication mechanism") {
					return
				}
				continue
			}
			if s.Authenticate == nil {
				if !write("502 5.5.1 Authentication not supported") {
					return
				}
				continue
			}
			authenticatedUsername, authenticated, continueSession := s.authenticate(ctx, argument, reader, writer, connection, readTimeout, writeTimeout)
			if !continueSession {
				return
			}
			userAuthenticated = authenticated
			authenticatedUserID = ""
			if userAuthenticated {
				user, userErr := s.Articles.Store.UserByUsername(ctx, authenticatedUsername)
				if userErr == nil && user.Verified && !user.Suspended {
					authenticatedUserID = user.ID
				}
			}
		case "MAIL":
			if !greeted {
				if !write("503 5.5.1 Send EHLO or HELO first") {
					return
				}
				continue
			}
			if s.RequireSTARTTLS && !secure {
				if !write("530 5.7.0 Must issue STARTTLS first") {
					return
				}
				continue
			}
			if s.RequireAuth && !userAuthenticated && !trustedPeer {
				if !write("530 5.7.0 Authentication required") {
					return
				}
				continue
			}
			sender, size, err := parseMailFrom(argument)
			if err != nil {
				if !write("501 5.5.4 Invalid MAIL FROM address") {
					return
				}
				continue
			}
			if size > s.maxMessageSize() {
				if !write("552 5.3.4 Message size exceeds fixed maximum message size") {
					return
				}
				continue
			}
			transaction.reset()
			transaction.sender = sender
			transaction.senderSet = true
			if !write("250 2.1.0 Sender OK") {
				return
			}
		case "RCPT":
			if !transaction.senderSet {
				if !write("503 5.5.1 Need MAIL before RCPT") {
					return
				}
				continue
			}
			if len(transaction.recipients) >= s.maxRecipients() {
				if !write("452 4.5.3 Too many recipients") {
					return
				}
				continue
			}
			recipient, err := s.parseRecipient(ctx, argument)
			if err != nil {
				if !write("550 5.1.1 Recipient address rejected") {
					return
				}
				continue
			}
			if len(transaction.recipients) > 0 && (recipient.kind != recipientPost || transaction.recipients[0].kind != recipientPost) {
				if !write("452 4.5.3 A command address cannot be combined with another recipient") {
					return
				}
				continue
			}
			transaction.recipients = append(transaction.recipients, recipient)
			if !write("250 2.1.5 Recipient OK") {
				return
			}
		case "DATA":
			if argument != "" {
				if !write("501 5.5.4 DATA does not accept arguments") {
					return
				}
				continue
			}
			if !transaction.senderSet || len(transaction.recipients) == 0 {
				if !write("503 5.5.1 Need MAIL and RCPT before DATA") {
					return
				}
				continue
			}
			if !write("354 End data with <CR><LF>.<CR><LF>") {
				return
			}
			message, dataErr := readMessageData(reader, s.maxMessageSize(), connection, readTimeout)
			if dataErr != nil {
				transaction.reset()
				switch {
				case errors.Is(dataErr, errLineTooLong):
					_ = write("552 5.3.4 Message line exceeds the maximum length")
				case errors.Is(dataErr, errInvalidCRLF):
					_ = write("554 5.6.0 Message lines must end with CRLF")
				case errors.Is(dataErr, errMessageTooLarge):
					_ = write("552 5.3.4 Message size exceeds fixed maximum message size")
				default:
					_ = write("451 4.4.2 Error reading message data")
				}
				return
			}
			commandRecipient, command := commandTarget(transaction.recipients, firstBodyLine(message))
			if commandRecipient {
				if s.HandleCommand == nil {
					transaction.reset()
					if !write("451 4.3.0 Email commands are temporarily unavailable") {
						return
					}
					continue
				}
				if err := s.HandleCommand(ctx, transaction.sender, command.group, command.command); err != nil {
					transaction.reset()
					if !write("451 4.3.0 Email command could not be processed") {
						return
					}
					continue
				}
				transaction.reset()
				if !write("250 2.0.0 Email command accepted") {
					return
				}
				continue
			}
			groups := uniqueGroups(transaction.recipients)
			var authResults *mailauth.Result
			if s.InboundAuth != nil {
				remoteIP := remoteAddress(connection.RemoteAddr())
				result := s.InboundAuth.Check(ctx, remoteIP, heloIdentity, transaction.sender, message)
				if result.Temporary {
					transaction.reset()
					if !write("451 4.7.0 Sender authentication DNS lookup temporarily failed") {
						return
					}
					continue
				}
				authResults = &result
			}
			article, err := makeArticle(message, groups, s.hostname(), connection.RemoteAddr().String(), authResults)
			if err != nil {
				transaction.reset()
				if !write("554 5.6.0 Invalid message content") {
					return
				}
				continue
			}
			if int64(len(article)) > s.maxMessageSize() {
				transaction.reset()
				if !write("552 5.3.4 Message size exceeds fixed maximum message size") {
					return
				}
				continue
			}
			sender := transaction.sender
			result, err := s.Articles.IngestAs(ctx, article, "email", authenticatedUserID)
			transaction.reset()
			if err != nil {
				if len(article) > s.Articles.MaxBytesForOrigin("email") {
					if !write("552 5.3.4 Message size exceeds article storage limit") {
						return
					}
					continue
				}
				if errors.Is(err, service.ErrRejectedArticle) {
					if !write("554 5.6.0 Message rejected") {
						return
					}
					continue
				}
				if !write("451 4.3.0 Message could not be stored; try again later") {
					return
				}
				continue
			}
			if result.Duplicate {
				if !write("250 2.0.0 Message already accepted") {
					return
				}
				continue
			}
			if s.OnArticle != nil && !autoResponseSuppressed(article) {
				s.OnArticle(ctx, sender, result.MessageID, result.Groups)
			}
			if !write("250 2.0.0 Message accepted as %s", result.MessageID) {
				return
			}
		default:
			if !write("500 5.5.2 Command unrecognized") {
				return
			}
		}
	}
}

func remoteAddress(remote net.Addr) netip.Addr {
	if remote == nil {
		return netip.Addr{}
	}
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		return netip.Addr{}
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return address.WithZone("").Unmap()
}

func (s *Server) isTrustedPeer(remote net.Addr) bool {
	if remote == nil {
		return false
	}
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		return false
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	address = address.WithZone("").Unmap()
	for _, configured := range s.TrustedNetworks {
		configured = strings.TrimSpace(configured)
		if prefix, err := netip.ParsePrefix(configured); err == nil {
			if prefix.Contains(address) {
				return true
			}
			continue
		}
		if trustedAddress, err := netip.ParseAddr(configured); err == nil && trustedAddress.Unmap() == address {
			return true
		}
	}
	return false
}

func autoResponseSuppressed(raw []byte) bool {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return true
	}
	autoSubmitted := strings.ToLower(strings.TrimSpace(message.Header.Get("Auto-Submitted")))
	if autoSubmitted != "" && autoSubmitted != "no" {
		return true
	}
	precedence := strings.ToLower(strings.TrimSpace(message.Header.Get("Precedence")))
	return precedence == "bulk" || precedence == "list" || precedence == "junk"
}

type smtpTransaction struct {
	sender     string
	senderSet  bool
	recipients []acceptedRecipient
}

type acceptedRecipient struct {
	group   string
	kind    recipientKind
	command string
}

type recipientKind uint8

const (
	recipientPost recipientKind = iota
	recipientGroupCommand
	recipientGlobalCommand
)

func (t *smtpTransaction) reset() {
	t.sender = ""
	t.senderSet = false
	t.recipients = nil
}

func (s *Server) writeEHLO(writer *bufio.Writer, connection net.Conn, timeout time.Duration) bool {
	_ = connection.SetWriteDeadline(time.Now().Add(timeout))
	capabilities := []string{s.hostname(), fmt.Sprintf("SIZE %d", s.maxMessageSize()), "8BITMIME"}
	if s.TLSConfig != nil && !isTLS(connection) {
		capabilities = append(capabilities, "STARTTLS")
	}
	if s.Authenticate != nil && isTLS(connection) {
		capabilities = append(capabilities, "AUTH PLAIN")
	}
	for index, capability := range capabilities {
		continuation := "-"
		if index == len(capabilities)-1 {
			continuation = " "
		}
		line := "250" + continuation + capability
		if _, err := writer.WriteString(line + "\r\n"); err != nil {
			return false
		}
	}
	return writer.Flush() == nil
}

func (s *Server) authenticate(ctx context.Context, argument string, reader *bufio.Reader, writer *bufio.Writer, connection net.Conn, readTimeout, writeTimeout time.Duration) (string, bool, bool) {
	mechanism, response, found := strings.Cut(strings.TrimSpace(argument), " ")
	if !found {
		mechanism = strings.TrimSpace(argument)
	}
	if !strings.EqualFold(mechanism, "PLAIN") {
		return "", false, writeResponse(writer, connection, writeTimeout, "504 5.5.4 Unsupported authentication mechanism")
	}
	if !isTLS(connection) {
		return "", false, writeResponse(writer, connection, writeTimeout, "538 5.7.11 Encryption required for requested authentication mechanism")
	}
	if strings.TrimSpace(response) == "" {
		if !writeResponse(writer, connection, writeTimeout, "334 ") {
			return "", false, false
		}
		_ = connection.SetReadDeadline(time.Now().Add(readTimeout))
		line, err := readProtocolLine(reader, maxCommandLine)
		if err != nil {
			return "", false, false
		}
		response = string(line)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(response))
	if err != nil {
		return "", false, writeResponse(writer, connection, writeTimeout, "501 5.5.2 Invalid AUTH PLAIN response")
	}
	parts := bytes.Split(decoded, []byte{0})
	if len(parts) != 3 || len(parts[1]) == 0 || len(parts[2]) == 0 {
		return "", false, writeResponse(writer, connection, writeTimeout, "501 5.5.2 Invalid AUTH PLAIN response")
	}
	if !s.Authenticate(ctx, string(parts[1]), string(parts[2])) {
		return "", false, writeResponse(writer, connection, writeTimeout, "535 5.7.8 Authentication credentials invalid")
	}
	return string(parts[1]), true, writeResponse(writer, connection, writeTimeout, "235 2.7.0 Authentication successful")
}

func (s *Server) parseRecipient(ctx context.Context, argument string) (acceptedRecipient, error) {
	address, params, err := parsePath(argument, "TO:")
	if err != nil || params != "" {
		return acceptedRecipient{}, errors.New("invalid recipient path")
	}
	parsed, err := mail.ParseAddress(address)
	if err != nil || parsed.Address != address || strings.ContainsAny(address, "\r\n") {
		return acceptedRecipient{}, errors.New("invalid recipient address")
	}
	local, domain, ok := strings.Cut(address, "@")
	if !ok || !strings.EqualFold(domain, s.hostname()) {
		return acceptedRecipient{}, errors.New("recipient domain is not local")
	}
	local = strings.ToLower(local)
	if local == "commands" || local == "list+commands" {
		return acceptedRecipient{kind: recipientGlobalCommand}, nil
	}
	kind := recipientPost
	group := ""
	if strings.HasSuffix(local, "-request") {
		kind = recipientGroupCommand
		group = strings.TrimSuffix(local, "-request")
	} else {
		prefix, listGroup, hasPlus := strings.Cut(local, "+")
		if !hasPlus || prefix != "list" {
			return acceptedRecipient{}, errors.New("recipient does not identify a list")
		}
		group = listGroup
	}
	if !validGroupName(group) {
		return acceptedRecipient{}, errors.New("recipient does not identify a list")
	}
	if _, err := s.Articles.Store.PublicGroup(ctx, group); err != nil {
		return acceptedRecipient{}, err
	}
	return acceptedRecipient{group: group, kind: kind}, nil
}

func firstBodyLine(raw []byte) string {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ""
	}
	mediaType := strings.TrimSpace(message.Header.Get("Content-Type"))
	if mediaType != "" {
		mediaType, _, err = mime.ParseMediaType(mediaType)
		if err != nil || mediaType != "text/plain" {
			return ""
		}
	}
	bodyReader := message.Body
	switch strings.ToLower(strings.TrimSpace(message.Header.Get("Content-Transfer-Encoding"))) {
	case "", "7bit", "8bit", "binary":
	case "quoted-printable":
		bodyReader = quotedprintable.NewReader(message.Body)
	case "base64":
		encoded, readErr := io.ReadAll(message.Body)
		if readErr != nil {
			return ""
		}
		decoded, decodeErr := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(encoded)), ""))
		if decodeErr != nil {
			return ""
		}
		bodyReader = bytes.NewReader(decoded)
	default:
		return ""
	}
	body, err := io.ReadAll(bodyReader)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line != "" {
			return line
		}
	}
	return ""
}

func commandTarget(recipients []acceptedRecipient, line string) (bool, acceptedRecipient) {
	if len(recipients) == 1 {
		recipient := recipients[0]
		if recipient.kind == recipientGlobalCommand || recipient.kind == recipientGroupCommand {
			recipient.command = line
			return true, recipient
		}
		if recipient.kind == recipientPost && recognizedCommandLine(line) {
			recipient.command = line
			return true, recipient
		}
	}
	return false, acceptedRecipient{}
}

func recognizedCommandLine(line string) bool {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return false
	}
	switch strings.ToUpper(fields[0]) {
	case "HELP", "SUBSCRIBE", "UNSUBSCRIBE", "DIGEST":
		return true
	default:
		return false
	}
}

func (s *Server) hostname() string {
	hostname := strings.TrimSpace(s.FQDN)
	if hostname == "" {
		return "localhost"
	}
	for _, char := range hostname {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '.' && char != '-' {
			return "localhost"
		}
	}
	return strings.TrimSuffix(hostname, ".")
}

func (s *Server) maxMessageSize() int64 {
	if s.MaxMessageSize <= 0 {
		return defaultMessageSize
	}
	return s.MaxMessageSize
}

func (s *Server) maxRecipients() int {
	if s.MaxRecipients <= 0 {
		return defaultMaxRecipients
	}
	return s.MaxRecipients
}

func splitCommand(line string) (string, string, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", "", false
	}
	command, argument, found := strings.Cut(line, " ")
	if !found {
		argument = ""
	}
	return strings.ToUpper(command), strings.TrimSpace(argument), true
}

func readProtocolLine(reader *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		part, err := reader.ReadSlice('\n')
		if len(line)+len(part) > limit {
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = reader.ReadSlice('\n')
			}
			return nil, errLineTooLong
		}
		line = append(line, part...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if len(line) < 2 || line[len(line)-2] != '\r' {
			return nil, errInvalidCRLF
		}
		return line[:len(line)-2], nil
	}
}

func readMessageData(reader *bufio.Reader, maxSize int64, connection net.Conn, timeout time.Duration) ([]byte, error) {
	var message bytes.Buffer
	for {
		_ = connection.SetReadDeadline(time.Now().Add(timeout))
		line, err := readProtocolLine(reader, maxMessageLine)
		if err != nil {
			return nil, err
		}
		if len(line) == 1 && line[0] == '.' {
			return message.Bytes(), nil
		}
		if len(line) > 0 && line[0] == '.' {
			line = line[1:]
		}
		if int64(message.Len()+len(line)+2) > maxSize {
			return nil, errMessageTooLarge
		}
		message.Write(line)
		message.WriteString("\r\n")
	}
}

func parseMailFrom(argument string) (string, int64, error) {
	address, parameters, err := parsePath(argument, "FROM:")
	if err != nil {
		return "", 0, err
	}
	if address != "" {
		parsed, parseErr := mail.ParseAddress(address)
		if parseErr != nil || parsed.Address != address || strings.ContainsAny(address, "\r\n") {
			return "", 0, errors.New("invalid sender address")
		}
	}
	var size int64
	for _, parameter := range strings.Fields(parameters) {
		key, value, ok := strings.Cut(parameter, "=")
		if !ok || !strings.EqualFold(key, "SIZE") {
			return "", 0, errors.New("unsupported MAIL parameter")
		}
		parsedSize, parseErr := strconv.ParseInt(value, 10, 64)
		if parseErr != nil || parsedSize < 0 {
			return "", 0, errors.New("invalid SIZE parameter")
		}
		size = parsedSize
	}
	return address, size, nil
}

func parsePath(argument, prefix string) (string, string, error) {
	argument = strings.TrimSpace(argument)
	if len(argument) < len(prefix) || !strings.EqualFold(argument[:len(prefix)], prefix) {
		return "", "", errors.New("missing address path")
	}
	rest := strings.TrimSpace(argument[len(prefix):])
	if !strings.HasPrefix(rest, "<") {
		return "", "", errors.New("address path must be enclosed in angle brackets")
	}
	end := strings.IndexByte(rest, '>')
	if end < 0 {
		return "", "", errors.New("unterminated address path")
	}
	address := rest[1:end]
	parameters := strings.TrimSpace(rest[end+1:])
	return address, parameters, nil
}

func uniqueGroups(recipients []acceptedRecipient) []string {
	groups := make([]string, 0, len(recipients))
	seen := make(map[string]struct{}, len(recipients))
	for _, recipient := range recipients {
		if _, exists := seen[recipient.group]; exists {
			continue
		}
		seen[recipient.group] = struct{}{}
		groups = append(groups, recipient.group)
	}
	return groups
}

func makeArticle(raw []byte, groups []string, hostname, remote string, authResults *mailauth.Result) ([]byte, error) {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(message.Header.Get("From")) == "" {
		return nil, errors.New("message requires a From header")
	}
	if _, err := mail.ParseAddress(message.Header.Get("From")); err != nil {
		return nil, errors.New("message From header is invalid")
	}
	if strings.TrimSpace(message.Header.Get("Subject")) == "" {
		return nil, errors.New("message requires a Subject header")
	}
	if len(groups) == 0 || len(groups) > 20 {
		return nil, errors.New("message requires between one and twenty list recipients")
	}
	headers := textproto.MIMEHeader(message.Header)
	headers.Del("Authentication-Results")
	if authResults != nil {
		headers.Set("Authentication-Results", fmt.Sprintf("%s; spf=%s; dkim=%s; dmarc=%s", hostname, safeAuthResult(authResults.SPF), safeAuthResult(authResults.DKIM), safeAuthResult(authResults.DMARC)))
	}
	headers.Set("Newsgroups", strings.Join(groups, ","))
	if strings.TrimSpace(message.Header.Get("Message-ID")) == "" {
		var identifier [16]byte
		if _, err := rand.Read(identifier[:]); err != nil {
			return nil, fmt.Errorf("generate Message-ID: %w", err)
		}
		headers.Set("Message-ID", fmt.Sprintf("<%x@%s>", identifier, hostname))
	}
	if strings.TrimSpace(message.Header.Get("Date")) == "" {
		headers.Set("Date", time.Now().UTC().Format(time.RFC1123Z))
	}
	headers.Add("Received", fmt.Sprintf("from %s by %s with SMTP; %s", safeRemote(remote), hostname, time.Now().UTC().Format(time.RFC1123Z)))
	var article bytes.Buffer
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		for _, value := range headers[key] {
			if strings.ContainsAny(value, "\r\n") {
				return nil, errors.New("message header contains an invalid line break")
			}
			if _, err := fmt.Fprintf(&article, "%s: %s\r\n", textproto.CanonicalMIMEHeaderKey(key), value); err != nil {
				return nil, fmt.Errorf("write normalized message headers: %w", err)
			}
		}
	}
	article.WriteString("\r\n")
	if _, err := io.Copy(&article, message.Body); err != nil {
		return nil, fmt.Errorf("copy SMTP message body: %w", err)
	}
	return article.Bytes(), nil
}

func safeAuthResult(result string) string {
	switch result {
	case "pass", "fail", "softfail", "neutral", "none", "temperror", "permerror":
		return result
	default:
		return "permerror"
	}
}

func safeRemote(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	if strings.ContainsAny(host, "\r\n []") {
		return "unknown"
	}
	return host
}

func isTLS(connection net.Conn) bool {
	_, ok := connection.(*tls.Conn)
	return ok
}

func writeResponse(writer *bufio.Writer, connection net.Conn, timeout time.Duration, format string, args ...any) bool {
	_ = connection.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := fmt.Fprintf(writer, format+"\r\n", args...); err != nil {
		return false
	}
	return writer.Flush() == nil
}

func validGroupName(group string) bool {
	if len(group) < 3 || len(group) > 200 || strings.HasPrefix(group, ".") || strings.HasSuffix(group, ".") {
		return false
	}
	for _, char := range group {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '.' && char != '-' && char != '_' && char != '+' {
			return false
		}
	}
	return true
}
