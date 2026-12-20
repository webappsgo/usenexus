package nntp

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

// Server implements the reader and posting subset of NNTP against the shared article store.
type Server struct {
	Store                 *store.Store
	Articles              *service.ArticleService
	FQDN                  string
	Mode                  string
	RequirePostAuth       bool
	RequireReadAuth       bool
	DummyPasswordHash     string
	PeerCredentialKey     []byte
	TLSConfig             *tls.Config
	MaxConnections        int
	MaxConnectionsPerIP   int
	PeerArticlesPerMinute int
	PeerBytesPerMinute    int64
	OnPeerConnection      func(int)
	OnPeerArticle         func(string)
}

func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	maxConnections := s.MaxConnections
	if maxConnections < 1 {
		maxConnections = 256
	}
	maxPerIP := s.MaxConnectionsPerIP
	if maxPerIP < 1 {
		maxPerIP = 10
	}
	slots := make(chan struct{}, maxConnections)
	var clientsMu sync.Mutex
	clients := make(map[string]int)
	var activeMu sync.Mutex
	active := make(map[net.Conn]struct{})
	var handlers sync.WaitGroup
	watcherDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			activeMu.Lock()
			for conn := range active {
				_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
			}
			activeMu.Unlock()
		case <-watcherDone:
		}
	}()
	defer close(watcherDone)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				handlers.Wait()
				return nil
			}
			return err
		}
		host, _, splitErr := net.SplitHostPort(conn.RemoteAddr().String())
		if splitErr != nil {
			host = conn.RemoteAddr().String()
		}
		select {
		case slots <- struct{}{}:
		default:
			_, _ = io.WriteString(conn, "421 too many connections\r\n")
			_ = conn.Close()
			continue
		}
		clientsMu.Lock()
		if clients[host] >= maxPerIP {
			clientsMu.Unlock()
			<-slots
			_, _ = io.WriteString(conn, "421 too many connections from this address\r\n")
			_ = conn.Close()
			continue
		}
		clients[host]++
		clientsMu.Unlock()
		activeMu.Lock()
		active[conn] = struct{}{}
		activeMu.Unlock()
		handlers.Add(1)
		go func() {
			defer func() {
				activeMu.Lock()
				delete(active, conn)
				activeMu.Unlock()
				clientsMu.Lock()
				clients[host]--
				if clients[host] == 0 {
					delete(clients, host)
				}
				clientsMu.Unlock()
				<-slots
				handlers.Done()
			}()
			s.handle(ctx, conn)
		}()
	}
}

func (s *Server) handle(ctx context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Minute))
	r := bufio.NewReaderSize(conn, 32*1024)
	w := bufio.NewWriterSize(conn, 32*1024)
	write := func(format string, args ...any) bool {
		if _, err := fmt.Fprintf(w, format+"\r\n", args...); err != nil {
			return false
		}
		return w.Flush() == nil
	}
	if !write("200 %s usenexus NNTP ready", safeHost(s.FQDN)) {
		return
	}
	group := ""
	current := int64(0)
	streaming := false
	authUsername := ""
	authPending := false
	authenticated := false
	authenticatedUserID := ""
	var authenticatedPeer *store.Peer
	peerMetricConnected := false
	defer func() {
		if peerMetricConnected && s.OnPeerConnection != nil {
			s.OnPeerConnection(-1)
		}
	}()
	peerRateWindow := time.Time{}
	peerArticleCount := 0
	peerByteCount := int64(0)
	peerHoldUntil := time.Time{}
	for {
		if ctx.Err() != nil {
			return
		}
		line, err := readBoundedLine(r, 8192)
		if err != nil {
			if errors.Is(err, errLineTooLong) {
				_ = write("500 command line too long")
			}
			return
		}
		fields := strings.Fields(strings.TrimSpace(string(line)))
		if len(fields) == 0 {
			_ = write("500 empty command")
			continue
		}
		command := strings.ToUpper(fields[0])
		arg := ""
		if len(fields) > 1 {
			arg = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(line)), fields[0]))
		}
		if !s.commandAllowed(command, arg) {
			if !write("502 command is unavailable in %s mode", s.operatingMode()) {
				return
			}
			continue
		}
		if s.RequireReadAuth && !authenticated && isReadCommand(command) {
			if !write("480 authentication required") {
				return
			}
			continue
		}
		if s.RequirePostAuth && !authenticated && isFeedCommand(command) {
			if !write("480 authentication required") {
				return
			}
			continue
		}
		if isFeedCommand(command) && authenticatedPeer == nil {
			if !write("480 authenticated peer required") {
				return
			}
			continue
		}
		if command != "QUIT" && authenticatedPeer != nil && time.Now().Before(peerHoldUntil) {
			if !write("400 peer %s temporarily held for feed rate limit; retry after %s UTC", authenticatedPeer.ID, peerHoldUntil.UTC().Format(time.RFC3339)) {
				return
			}
			continue
		}
		switch command {
		case "QUIT":
			_ = write("205 closing connection")
			return
		case "CAPABILITIES":
			if !write("101 Capability list:") {
				return
			}
			items := []string{"VERSION 2"}
			if s.operatingMode() != "feeder" {
				items = append(items, "READER", "POST", "OVER", "XOVER", "HDR", "XHDR", "XPAT", "NEWNEWS", "NEWGROUPS", "LIST ACTIVE ACTIVE.TIMES NEWSGROUPS OVERVIEW.FMT DISTRIBUTIONS DISTRIB.PATS MODERATORS SUBSCRIPTIONS")
			}
			if s.operatingMode() != "reader" {
				items = append(items, "IHAVE", "STREAMING")
			}
			items = append(items, "AUTHINFO USER", "IMPLEMENTATION usenexus")
			if !encryptedConnection(conn) && s.TLSConfig != nil {
				items = append(items, "STARTTLS")
			}
			for _, item := range items {
				if !write("%s", item) {
					return
				}
			}
			if !write(".") {
				return
			}
		case "HELP":
			if !write("100 Help text follows") {
				return
			}
			for _, item := range []string{"CAPABILITIES DATE GROUP LIST LISTGROUP ARTICLE HEAD BODY STAT NEXT LAST OVER XOVER HDR XHDR XPAT NEWNEWS NEWGROUPS MODE POST IHAVE STREAMING CHECK TAKETHIS STARTTLS QUIT", "Posts to open public groups are published; posts to moderated groups are held for review."} {
				if !write("%s", item) {
					return
				}
			}
			if !write(".") {
				return
			}
		case "DATE":
			if !write("111 %s", time.Now().UTC().Format("20060102150405")) {
				return
			}
		case "MODE":
			if strings.EqualFold(arg, "READER") {
				if !write("200 reader mode") {
					return
				}
			} else if !write("501 unsupported mode") {
				return
			}
		case "AUTHINFO":
			if !encryptedConnection(conn) {
				if !write("483 encryption required") {
					return
				}
				continue
			}
			authFields := strings.SplitN(strings.TrimSpace(arg), " ", 2)
			if len(authFields) != 2 {
				if !write("501 AUTHINFO requires USER or PASS and an argument") {
					return
				}
				continue
			}
			switch strings.ToUpper(authFields[0]) {
			case "USER":
				if authFields[1] == "" {
					if !write("501 username required") {
						return
					}
					continue
				}
				authUsername, authPending = authFields[1], true
				authenticated, authenticatedUserID, authenticatedPeer = false, "", nil
				if !write("381 password required") {
					return
				}
			case "PASS":
				if !authPending {
					if !write("482 authentication commands out of sequence") {
						return
					}
					continue
				}
				peer, peerErr := s.authenticatePeer(ctx, authUsername, authFields[1])
				if peerErr != nil {
					if !write("503 authentication service unavailable") {
						return
					}
					continue
				}
				if peer != nil {
					authPending, authenticated = false, true
					authenticatedUserID = ""
					authenticatedPeer = peer
					if !peerMetricConnected {
						peerMetricConnected = true
						if s.OnPeerConnection != nil {
							s.OnPeerConnection(1)
						}
					}
					if !write("281 peer authentication accepted") {
						return
					}
					continue
				}
				credential, lookupErr := s.Store.UserCredentialByUsername(ctx, authUsername)
				validPassword := false
				if lookupErr == nil {
					validPassword = service.VerifyPassword(credential.PasswordHash, authFields[1])
				} else if errors.Is(lookupErr, sql.ErrNoRows) && s.DummyPasswordHash != "" {
					_ = service.VerifyPassword(s.DummyPasswordHash, authFields[1])
				} else if lookupErr != nil {
					if !write("503 authentication service unavailable") {
						return
					}
					continue
				}
				authPending = false
				if !validPassword || !credential.Verified || credential.Suspended {
					authUsername, authenticatedUserID = "", ""
					if !write("481 authentication rejected") {
						return
					}
					continue
				}
				authenticated = true
				user, userErr := s.Store.UserByUsername(ctx, authUsername)
				if userErr != nil || !user.Verified || user.Suspended {
					authenticated, authenticatedUserID = false, ""
					if !write("481 authentication rejected") {
						return
					}
					continue
				}
				authenticatedUserID = user.ID
				if !write("281 authentication accepted") {
					return
				}
			default:
				if !write("501 unsupported AUTHINFO mechanism") {
					return
				}
			}
		case "STARTTLS":
			if encryptedConnection(conn) {
				if !write("502 TLS is already active") {
					return
				}
				continue
			}
			if s.TLSConfig == nil {
				if !write("502 TLS is not available") {
					return
				}
				continue
			}
			if !write("382 continue with TLS negotiation") {
				return
			}
			tlsConnection := tls.Server(conn, s.TLSConfig)
			if err := tlsConnection.Handshake(); err != nil {
				return
			}
			conn = tlsConnection
			r = bufio.NewReaderSize(conn, 32*1024)
			w = bufio.NewWriterSize(conn, 32*1024)
			group, current = "", 0
			authUsername, authPending, authenticated = "", false, false
			authenticatedPeer = nil
		case "LIST":
			groups, e := s.Store.ListGroups(ctx)
			if e != nil {
				_ = write("503 database error")
				continue
			}
			listFields := strings.Fields(arg)
			listKind, pattern := "ACTIVE", ""
			if len(listFields) > 0 {
				listKind = strings.ToUpper(listFields[0])
			}
			if len(listFields) > 1 {
				pattern = listFields[1]
			}
			if listKind != "ACTIVE" && listKind != "ACTIVE.TIMES" && listKind != "NEWSGROUPS" && listKind != "OVERVIEW.FMT" && listKind != "DISTRIBUTIONS" && listKind != "DISTRIB.PATS" && listKind != "MODERATORS" && listKind != "SUBSCRIPTIONS" {
				_ = write("500 unsupported LIST variant")
				continue
			}
			if !write("215 list follows") {
				return
			}
			switch listKind {
			case "ACTIVE", "ACTIVE.TIMES", "NEWSGROUPS":
				for _, item := range groups {
					if item.Visibility != "public" || !wildmat(pattern, item.Name) {
						continue
					}
					switch listKind {
					case "NEWSGROUPS":
						if !write("%s %s", item.Name, safeText(item.Description)) {
							return
						}
					case "ACTIVE.TIMES":
						if !write("%s %s unknown", item.Name, item.CreatedAt.UTC().Format("20060102150405")) {
							return
						}
					default:
						flag := "y"
						if item.Posting == "moderated" {
							flag = "m"
						}
						if !write("%s %d %d %s", item.Name, item.ArticleHigh, item.ArticleLow, flag) {
							return
						}
					}
				}
			case "OVERVIEW.FMT":
				for _, field := range []string{"Subject:", "From:", "Date:", "Message-ID:", "References:", ":bytes", ":lines"} {
					if !write("%s", field) {
						return
					}
				}
			case "DISTRIBUTIONS", "DISTRIB.PATS", "MODERATORS", "SUBSCRIPTIONS":
				// These lists contain operator-managed metadata that is not configured yet.
			}
			if !write(".") {
				return
			}
		case "NEWNEWS", "NEWGROUPS":
			fields := strings.Fields(arg)
			if len(fields) < 3 {
				_ = write("501 %s requires a wildmat, date, and time", command)
				continue
			}
			cutoff, valid := nntpDateTime(fields[1], fields[2], fields[3:])
			if !valid {
				_ = write("501 invalid date or time")
				continue
			}
			groups, e := s.Store.ListGroups(ctx)
			if e != nil {
				_ = write("503 database error")
				continue
			}
			if command == "NEWNEWS" {
				if !write("230 list of new articles follows") {
					return
				}
				seen := make(map[string]struct{})
				for _, item := range groups {
					if item.Visibility != "public" || !wildmat(fields[0], item.Name) {
						continue
					}
					articles, listErr := s.Store.ListArticles(ctx, item.Name, -1)
					if listErr != nil {
						continue
					}
					for _, article := range articles {
						if !article.Date.After(cutoff) {
							continue
						}
						if _, exists := seen[article.MessageID]; exists {
							continue
						}
						seen[article.MessageID] = struct{}{}
						if !write("%s", article.MessageID) {
							return
						}
					}
				}
			} else {
				if !write("231 list of new newsgroups follows") {
					return
				}
				for _, item := range groups {
					if item.Visibility == "public" && item.CreatedAt.After(cutoff) && wildmat(fields[0], item.Name) {
						if !write("%s %d %d %s", item.Name, item.ArticleHigh, item.ArticleLow, "y") {
							return
						}
					}
				}
			}
			if !write(".") {
				return
			}
		case "GROUP":
			name := strings.TrimSpace(arg)
			if _, e := s.Store.PublicGroup(ctx, name); e != nil {
				_ = write("411 no such group")
				continue
			}
			items, e := s.Store.ListArticles(ctx, name, -1)
			if e != nil {
				_ = write("411 no such group")
				continue
			}
			var high, low int64
			for _, item := range items {
				if high == 0 || item.Number > high {
					high = item.Number
				}
				if low == 0 || item.Number < low {
					low = item.Number
				}
			}
			if !write("211 %d %d %d %s", len(items), low, high, name) {
				return
			}
			group, current = name, low
		case "LISTGROUP":
			fields := strings.Fields(arg)
			name := group
			if len(fields) > 0 {
				name = fields[0]
			}
			if name == "" {
				_ = write("412 no newsgroup selected")
				continue
			}
			if _, e := s.Store.PublicGroup(ctx, name); e != nil {
				_ = write("411 no such group")
				continue
			}
			items, e := s.Store.ListArticles(ctx, name, -1)
			if e != nil {
				_ = write("503 database error")
				continue
			}
			var low, high int64
			for _, item := range items {
				if low == 0 || item.Number < low {
					low = item.Number
				}
				if item.Number > high {
					high = item.Number
				}
			}
			if !write("211 %d %d %d %s", len(items), low, high, name) {
				return
			}
			for index := len(items) - 1; index >= 0; index-- {
				if !write("%d", items[index].Number) {
					return
				}
			}
			if !write(".") {
				return
			}
			group = name
		case "OVER", "XOVER", "HDR", "XHDR", "XPAT":
			if group == "" {
				_ = write("412 no newsgroup selected")
				continue
			}
			fields := strings.Fields(arg)
			fieldName, rangeValue := "", ""
			if command == "HDR" || command == "XHDR" || command == "XPAT" {
				if len(fields) == 0 || (command == "XPAT" && len(fields) < 3) {
					_ = write("501 header field, range, and pattern required")
					continue
				}
				fieldName = strings.ToLower(fields[0])
				if len(fields) > 1 {
					rangeValue = fields[1]
				}
			} else if len(fields) > 0 {
				rangeValue = fields[0]
			}
			low, high, ok := articleRange(rangeValue, current)
			if !ok {
				_ = write("501 invalid article range")
				continue
			}
			items, e := s.Store.ListArticles(ctx, group, -1)
			if e != nil {
				_ = write("503 database error")
				continue
			}
			code := "224"
			if command == "HDR" {
				code = "225"
			}
			if command == "XHDR" {
				code = "221"
			}
			if command == "XPAT" {
				code = "221"
			}
			if !write("%s information follows", code) {
				return
			}
			for index := len(items) - 1; index >= 0; index-- {
				item := items[index]
				if item.Number < low || item.Number > high {
					continue
				}
				_, body, e := s.Store.ArticleByNumber(ctx, group, item.Number)
				if e != nil {
					continue
				}
				message, e := mail.ReadMessage(strings.NewReader(string(body)))
				if e != nil {
					continue
				}
				if command == "OVER" || command == "XOVER" {
					if !write("%d\t%s\t%s\t%s\t%s\t%s\t%d\t%d", item.Number, overviewField(message.Header, "Subject"), overviewField(message.Header, "From"), overviewField(message.Header, "Date"), item.MessageID, overviewField(message.Header, "References"), len(body), countBodyLines(message.Body)) {
						return
					}
				} else {
					value := overviewField(message.Header, fieldName)
					if command == "XPAT" {
						patterns := fields[2:]
						matched := false
						for _, pattern := range patterns {
							if patternMatch(pattern, value) {
								matched = true
								break
							}
						}
						if !matched {
							continue
						}
					}
					if !write("%d %s", item.Number, value) {
						return
					}
				}
			}
			if !write(".") {
				return
			}
		case "ARTICLE", "HEAD", "BODY", "STAT", "NEXT", "LAST":
			if command == "NEXT" || command == "LAST" {
				if group == "" {
					_ = write("412 no newsgroup selected")
					continue
				}
				step := int64(1)
				if command == "LAST" {
					step = -1
				}
				items, e := s.Store.ListArticles(ctx, group, -1)
				if e != nil {
					_ = write("503 database error")
					continue
				}
				var target store.Article
				for _, item := range items {
					if step > 0 && item.Number > current && (target.Number == 0 || item.Number < target.Number) {
						target = item
					}
					if step < 0 && item.Number < current && item.Number > target.Number {
						target = item
					}
				}
				if target.Number == 0 {
					if command == "LAST" {
						_ = write("422 no previous article")
					} else {
						_ = write("421 no next article")
					}
					continue
				}
				current = target.Number
				if !sendArticle(w, write, command, target, nil) {
					return
				}
				continue
			}
			if arg != "" {
				if messageID, valid := normalizedMessageID(arg); valid {
					if group == "" {
						item, body, lookupErr := s.Store.PublicArticle(ctx, messageID)
						if lookupErr != nil {
							_ = write("430 no article")
							continue
						}
						item.Number = 0
						if !sendArticle(w, write, command, item, body) {
							return
						}
						continue
					}
					items, listErr := s.Store.ListArticles(ctx, group, -1)
					if listErr != nil {
						_ = write("503 database error")
						continue
					}
					var target int64
					for _, candidate := range items {
						if candidate.MessageID == messageID {
							target = candidate.Number
							break
						}
					}
					if target == 0 {
						_ = write("430 no article")
						continue
					}
					item, body, lookupErr := s.Store.ArticleByNumber(ctx, group, target)
					if lookupErr != nil {
						_ = write("430 no article")
						continue
					}
					current = item.Number
					if !sendArticle(w, write, command, item, body) {
						return
					}
					continue
				}
				if strings.HasPrefix(arg, "<") {
					_ = write("501 invalid article number or message-id")
					continue
				}
			}
			if group == "" {
				_ = write("412 no newsgroup selected")
				continue
			}
			target := current
			if arg != "" {
				var parseErr error
				target, parseErr = strconv.ParseInt(arg, 10, 64)
				if parseErr != nil || target < 1 {
					_ = write("501 invalid article number")
					continue
				}
			}
			item, body, lookupErr := s.Store.ArticleByNumber(ctx, group, target)
			if lookupErr != nil {
				_ = write("423 no article with that number")
				continue
			}
			current = item.Number
			if !sendArticle(w, write, command, item, body) {
				return
			}
		case "POST":
			if s.RequirePostAuth && !authenticated {
				if !write("480 authentication required") {
					return
				}
				continue
			}
			if !write("340 send article; end with <CR-LF>.<CR-LF>") {
				return
			}
			var data strings.Builder
			for {
				part, e := readBoundedLine(r, service.MaxArticleBytes+2)
				if e != nil {
					if errors.Is(e, errLineTooLong) {
						_ = write("441 article exceeds size limit")
					}
					return
				}
				if string(part) == ".\r\n" || string(part) == ".\n" {
					break
				}
				if strings.HasPrefix(string(part), "..") {
					part = part[1:]
				}
				data.Write(part)
				if data.Len() > service.MaxArticleBytes {
					_ = write("441 article exceeds size limit")
					return
				}
			}
			result, e := s.Articles.IngestAs(ctx, []byte(data.String()), "nntp", authenticatedUserID)
			if e != nil {
				_ = write("441 posting failed: %s", safeText(e.Error()))
				continue
			}
			if result.Duplicate {
				_ = write("435 duplicate article")
			} else if result.Held {
				_ = write("240 article accepted and held for moderator review %s", result.MessageID)
			} else {
				_ = write("240 article received %s", result.MessageID)
			}
		case "IHAVE":
			messageID, ok := normalizedMessageID(arg)
			if !ok {
				_ = write("501 valid message-id required")
				continue
			}
			if _, lookupErr := s.Store.ArticleByMessageID(ctx, messageID); lookupErr == nil {
				_ = write("435 article not wanted; already have it")
				continue
			} else if !errors.Is(lookupErr, sql.ErrNoRows) {
				_ = write("436 transfer deferred; database unavailable")
				continue
			}
			if !write("335 send article to be transferred") {
				return
			}
			data, receiveErr := receiveArticle(r)
			if receiveErr != nil {
				_ = write("436 transfer failed")
				return
			}
			if articleMessageID(data) != messageID {
				_ = write("437 transfer rejected; message-id mismatch")
				continue
			}
			if !s.acceptPeerArticleRate(data, &peerRateWindow, &peerArticleCount, &peerByteCount, &peerHoldUntil) {
				_ = write("436 peer feed temporarily held for article or byte rate limit; retry after %s UTC", peerHoldUntil.UTC().Format(time.RFC3339))
				continue
			}
			result, ingestErr := s.Articles.IngestPeer(ctx, data, *authenticatedPeer)
			if ingestErr != nil {
				_ = write("437 transfer rejected: %s", safeText(ingestErr.Error()))
			} else if result.Duplicate {
				_ = write("435 article not wanted; already have it")
			} else {
				if s.OnPeerArticle != nil {
					s.OnPeerArticle("in")
				}
				_ = write("235 article transferred %s", result.MessageID)
			}
		case "STREAMING":
			if strings.TrimSpace(arg) != "" {
				_ = write("501 STREAMING takes no arguments")
				continue
			}
			streaming = true
			_ = write("203 streaming permitted")
		case "CHECK":
			if !streaming {
				_ = write("500 CHECK requires streaming mode")
				continue
			}
			messageID, ok := normalizedMessageID(arg)
			if !ok {
				_ = write("501 valid message-id required")
				continue
			}
			if _, lookupErr := s.Store.ArticleByMessageID(ctx, messageID); lookupErr == nil {
				_ = write("438 %s article not wanted", messageID)
			} else if errors.Is(lookupErr, sql.ErrNoRows) {
				_ = write("238 %s send article", messageID)
			} else {
				_ = write("431 %s try later", messageID)
			}
		case "TAKETHIS":
			if !streaming {
				_ = write("500 TAKETHIS requires streaming mode")
				continue
			}
			messageID, ok := normalizedMessageID(arg)
			if !ok {
				_ = write("501 valid message-id required")
				continue
			}
			data, receiveErr := receiveArticle(r)
			if receiveErr != nil {
				_ = write("439 %s transfer failed", messageID)
				return
			}
			if articleMessageID(data) != messageID {
				_ = write("439 %s message-id mismatch", messageID)
				continue
			}
			if !s.acceptPeerArticleRate(data, &peerRateWindow, &peerArticleCount, &peerByteCount, &peerHoldUntil) {
				_ = write("439 %s peer feed temporarily held for article or byte rate limit; retry after %s UTC", messageID, peerHoldUntil.UTC().Format(time.RFC3339))
				continue
			}
			result, ingestErr := s.Articles.IngestPeer(ctx, data, *authenticatedPeer)
			if ingestErr != nil || result.Duplicate {
				_ = write("439 %s transfer rejected", messageID)
			} else {
				if s.OnPeerArticle != nil {
					s.OnPeerArticle("in")
				}
				_ = write("239 %s article transferred", messageID)
			}
		default:
			_ = write("500 unsupported command")
		}
	}
}

func (s *Server) acceptPeerArticleRate(article []byte, window *time.Time, articles *int, bytes *int64, holdUntil *time.Time) bool {
	now := time.Now()
	if now.Before(*holdUntil) {
		return false
	}
	if window.IsZero() || !now.Before(window.Add(time.Minute)) {
		*window = now
		*articles = 0
		*bytes = 0
	}
	maxArticles := s.PeerArticlesPerMinute
	if maxArticles < 1 {
		maxArticles = 60
	}
	maxBytes := s.PeerBytesPerMinute
	if maxBytes < 1 {
		maxBytes = 10 << 20
	}
	if *articles >= maxArticles || int64(len(article)) > maxBytes-*bytes {
		*holdUntil = now.Add(time.Minute)
		return false
	}
	*articles++
	*bytes += int64(len(article))
	return true
}

func (s *Server) authenticatePeer(ctx context.Context, username, password string) (*store.Peer, error) {
	if username == "" || password == "" || len(s.PeerCredentialKey) != 32 {
		return nil, nil
	}
	peers, err := s.Store.ListPeers(ctx)
	if err != nil {
		return nil, err
	}
	var match *store.Peer
	for i := range peers {
		peer := &peers[i]
		if !peer.Enabled || peer.Direction != "in" && peer.Direction != "both" || peer.AuthUser != username || len(peer.CredentialCiphertext) == 0 {
			continue
		}
		plaintext, decryptErr := service.DecryptSecret(s.PeerCredentialKey, peer.CredentialCiphertext)
		if decryptErr != nil {
			return nil, decryptErr
		}
		valid := subtle.ConstantTimeCompare(plaintext, []byte(password)) == 1
		for index := range plaintext {
			plaintext[index] = 0
		}
		if valid {
			if match != nil {
				return nil, errors.New("peer authentication username is ambiguous")
			}
			copyPeer := *peer
			match = &copyPeer
		}
	}
	return match, nil
}

func sendArticle(w *bufio.Writer, write func(string, ...any) bool, command string, item store.Article, body []byte) bool {
	status := map[string]string{"ARTICLE": "220", "HEAD": "221", "BODY": "222", "STAT": "223", "NEXT": "223", "LAST": "223"}[command]
	if !write("%s %d %s article retrieved", status, item.Number, item.MessageID) {
		return false
	}
	if command == "STAT" {
		return true
	}
	if body == nil {
		return true
	}
	message, err := mail.ReadMessage(strings.NewReader(string(body)))
	if err != nil {
		return write(".")
	}
	if command != "BODY" {
		for key, values := range message.Header {
			for _, value := range values {
				if _, err := fmt.Fprintf(w, "%s: %s\r\n", key, value); err != nil {
					return false
				}
			}
		}
		if _, err := io.WriteString(w, "\r\n"); err != nil {
			return false
		}
	}
	if command != "HEAD" {
		if err := writeBody(w, message.Body); err != nil {
			return false
		}
	}
	_, err = io.WriteString(w, ".\r\n")
	return err == nil && w.Flush() == nil
}

func writeBody(w *bufio.Writer, body io.Reader) error {
	reader := bufio.NewReader(body)
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			line = strings.TrimSuffix(line, "\n")
			line = strings.TrimSuffix(line, "\r")
			if strings.HasPrefix(line, ".") {
				if writeErr := w.WriteByte('.'); writeErr != nil {
					return writeErr
				}
			}
			if _, writeErr := io.WriteString(w, line+"\r\n"); writeErr != nil {
				return writeErr
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return err
		}
	}
	return nil
}

func isReadCommand(command string) bool {
	switch command {
	case "LIST", "GROUP", "LISTGROUP", "OVER", "XOVER", "HDR", "XHDR", "XPAT", "NEWNEWS", "NEWGROUPS", "ARTICLE", "HEAD", "BODY", "STAT", "NEXT", "LAST":
		return true
	default:
		return false
	}
}

func isFeedCommand(command string) bool {
	switch command {
	case "IHAVE", "STREAMING", "CHECK", "TAKETHIS":
		return true
	default:
		return false
	}
}

func (s *Server) operatingMode() string {
	mode := strings.ToLower(strings.TrimSpace(s.Mode))
	if mode != "reader" && mode != "feeder" {
		return "both"
	}
	return mode
}

func (s *Server) commandAllowed(command, argument string) bool {
	mode := s.operatingMode()
	if mode == "reader" && isFeedCommand(command) {
		return false
	}
	if mode == "feeder" && (isReadCommand(command) || command == "POST" || command == "MODE" && strings.EqualFold(strings.TrimSpace(argument), "READER")) {
		return false
	}
	return true
}

func nntpDateTime(date, clock string, options []string) (time.Time, bool) {
	if len(options) > 1 || (len(options) == 1 && !strings.EqualFold(options[0], "GMT")) {
		return time.Time{}, false
	}
	if len(clock) != 6 {
		return time.Time{}, false
	}
	dateFormat := "060102"
	if len(date) == 8 {
		dateFormat = "20060102"
	} else if len(date) != 6 {
		return time.Time{}, false
	}
	parsed, err := time.Parse(dateFormat+"150405", date+clock)
	if err != nil {
		return time.Time{}, false
	}
	if len(date) == 6 {
		year := parsed.Year()
		if year < 1950 {
			parsed = parsed.AddDate(100, 0, 0)
		}
	}
	return parsed.UTC(), true
}

func normalizedMessageID(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "<") && strings.HasSuffix(value, ">") {
		value = value[1 : len(value)-1]
	}
	if value == "" || strings.ContainsAny(value, "<> \t\r\n") || !strings.Contains(value, "@") {
		return "", false
	}
	return "<" + value + ">", true
}

var errLineTooLong = errors.New("NNTP line exceeds limit")

func readBoundedLine(reader *bufio.Reader, limit int) ([]byte, error) {
	line := make([]byte, 0, min(limit, 4096))
	for {
		part, err := reader.ReadSlice('\n')
		if len(line)+len(part) > limit {
			return nil, errLineTooLong
		}
		line = append(line, part...)
		if err == nil {
			return line, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}

func receiveArticle(reader *bufio.Reader) ([]byte, error) {
	var data strings.Builder
	for {
		line, err := readBoundedLine(reader, service.MaxArticleBytes+2)
		if err != nil {
			return nil, err
		}
		if string(line) == ".\r\n" {
			return []byte(data.String()), nil
		}
		if len(line) < 2 || line[len(line)-2] != '\r' || line[len(line)-1] != '\n' {
			return nil, errors.New("NNTP article line does not end with CRLF")
		}
		content := line[:len(line)-2]
		for _, octet := range content {
			if octet == 0 || octet == '\r' || octet == '\n' {
				return nil, errors.New("NNTP article line contains a forbidden control octet")
			}
		}
		if strings.HasPrefix(string(line), "..") {
			line = line[1:]
		}
		data.Write(line)
		if data.Len() > service.MaxArticleBytes {
			return nil, errors.New("article exceeds size limit")
		}
	}
}

func articleMessageID(data []byte) string {
	message, err := mail.ReadMessage(strings.NewReader(string(data)))
	if err != nil {
		return ""
	}
	messageID, ok := normalizedMessageID(message.Header.Get("Message-ID"))
	if !ok {
		return ""
	}
	return messageID
}

func patternMatch(pattern, value string) bool {
	if strings.ContainsAny(pattern, "*?[") {
		matched, err := path.Match(pattern, value)
		return err == nil && matched
	}
	return strings.EqualFold(pattern, value)
}

func encryptedConnection(connection net.Conn) bool {
	tlsConnection, ok := connection.(*tls.Conn)
	return ok && tlsConnection.ConnectionState().HandshakeComplete
}
func safeHost(value string) string {
	if value == "" {
		return "localhost"
	}
	return safeText(value)
}
func safeText(value string) string {
	return strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(value)
}
func wildmat(pattern, value string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	matchedPositive, hasPositive := false, false
	for _, candidate := range strings.Split(pattern, ",") {
		negated := strings.HasPrefix(candidate, "!")
		candidate = strings.TrimPrefix(candidate, "!")
		matched, err := path.Match(candidate, value)
		if err != nil {
			continue
		}
		if negated && matched {
			return false
		}
		if !negated {
			hasPositive = true
			matchedPositive = matchedPositive || matched
		}
	}
	return matchedPositive || !hasPositive
}

func articleRange(value string, current int64) (int64, int64, bool) {
	if value == "" {
		if current < 1 {
			return 0, 0, false
		}
		return current, current, true
	}
	parts := strings.SplitN(value, "-", 2)
	low, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || low < 1 {
		return 0, 0, false
	}
	high := low
	if len(parts) == 2 {
		if parts[1] == "" {
			high = int64(^uint64(0) >> 1)
		} else {
			high, err = strconv.ParseInt(parts[1], 10, 64)
			if err != nil || high < low {
				return 0, 0, false
			}
		}
	}
	return low, high, true
}

func overviewField(header mail.Header, key string) string {
	value := strings.ReplaceAll(strings.ReplaceAll(header.Get(key), "\r", ""), "\n", " ")
	return strings.TrimSpace(value)
}

func countBodyLines(body io.Reader) int {
	data, err := io.ReadAll(body)
	if err != nil || len(data) == 0 {
		return 0
	}
	count := strings.Count(string(data), "\n")
	if data[len(data)-1] != '\n' {
		count++
	}
	return count
}
