package nntp

import (
	"bufio"
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestReaderSessionListsReadsAndPostsArticles(t *testing.T) {
	data, err := store.Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := data.Close(); err != nil {
			t.Errorf("close NNTP test database: %v", err)
		}
	})
	if err := data.CreateGroup(context.Background(), store.Group{Name: "test.group", Description: "test", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"}); err != nil {
		t.Fatal(err)
	}
	serverSide, clientSide := net.Pipe()
	protocol := &Server{Store: data, Articles: &service.ArticleService{Store: data, SpoolDir: filepath.Join(t.TempDir(), "spool")}, FQDN: "news.example.test", RequirePostAuth: false}
	go protocol.handle(context.Background(), serverSide)
	defer testClose(t, clientSide.Close)()
	reader := bufio.NewReader(clientSide)
	readStatus := func() string {
		t.Helper()
		_ = clientSide.SetReadDeadline(time.Now().Add(3 * time.Second))
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(line)
	}
	command := func(value string) {
		t.Helper()
		if _, err := clientSide.Write([]byte(value + "\r\n")); err != nil {
			t.Fatal(err)
		}
	}
	if got := readStatus(); !strings.HasPrefix(got, "200 news.example.test") {
		t.Fatalf("greeting = %q", got)
	}
	command("CAPABILITIES")
	if got := readStatus(); !strings.HasPrefix(got, "101 ") {
		t.Fatalf("capabilities = %q", got)
	}
	for {
		if line := readStatus(); line == "." {
			break
		}
	}
	for _, listCommand := range []string{"LIST ACTIVE *", "LIST OVERVIEW.FMT", "HELP"} {
		command(listCommand)
		if got := readStatus(); !strings.HasPrefix(got, "215 ") && (listCommand != "HELP" || !strings.HasPrefix(got, "100 ")) {
			t.Fatalf("%s status = %q", listCommand, got)
		}
		for {
			if got := readStatus(); got == "." {
				break
			}
		}
	}
	command("DATE")
	if got := readStatus(); !strings.HasPrefix(got, "111 ") {
		t.Fatalf("DATE = %q", got)
	}
	command("MODE READER")
	if got := readStatus(); !strings.HasPrefix(got, "200 ") && !strings.HasPrefix(got, "201 ") {
		t.Fatalf("MODE READER = %q", got)
	}
	command("GROUP test.group")
	if got := readStatus(); !strings.HasPrefix(got, "211 0 0 0 test.group") {
		t.Fatalf("group = %q", got)
	}
	command("POST")
	if got := readStatus(); !strings.HasPrefix(got, "340 ") {
		t.Fatalf("post = %q", got)
	}
	article := "From: person@example.test\r\nSubject: test post\r\nNewsgroups: test.group\r\nMessage-ID: <nntp-test@example.test>\r\nDate: Tue, 24 Nov 2026 12:00:00 +0000\r\n\r\n.body line\r\n.\r\n"
	if _, err := clientSide.Write([]byte(article)); err != nil {
		t.Fatal(err)
	}
	if got := readStatus(); !strings.HasPrefix(got, "240 ") {
		t.Fatalf("post result = %q", got)
	}
	command("GROUP test.group")
	if got := readStatus(); !strings.HasPrefix(got, "211 1 1 1 test.group") {
		t.Fatalf("group after post = %q", got)
	}
	command("LISTGROUP test.group")
	if got := readStatus(); !strings.HasPrefix(got, "211 1 1 1 test.group") {
		t.Fatalf("LISTGROUP = %q", got)
	}
	if got := readStatus(); got != "1" {
		t.Fatalf("LISTGROUP article number = %q", got)
	}
	if got := readStatus(); got != "." {
		t.Fatalf("LISTGROUP terminator = %q", got)
	}
	command("STAT 1")
	if got := readStatus(); !strings.HasPrefix(got, "223 1 <nntp-test@example.test>") {
		t.Fatalf("STAT = %q", got)
	}
	command("HEAD 1")
	if got := readStatus(); !strings.HasPrefix(got, "221 1 <nntp-test@example.test>") {
		t.Fatalf("HEAD = %q", got)
	}
	for {
		if got := readStatus(); got == "." {
			break
		}
	}
	command("BODY 1")
	if got := readStatus(); !strings.HasPrefix(got, "222 1 <nntp-test@example.test>") {
		t.Fatalf("BODY = %q", got)
	}
	for {
		if got := readStatus(); got == "." {
			break
		}
	}
	command("NEXT")
	if got := readStatus(); !strings.HasPrefix(got, "421 ") {
		t.Fatalf("NEXT at high water = %q", got)
	}
	command("LAST")
	if got := readStatus(); !strings.HasPrefix(got, "422 ") {
		t.Fatalf("LAST at low water = %q", got)
	}
	command("ARTICLE 1")
	if got := readStatus(); !strings.HasPrefix(got, "220 1 <nntp-test@example.test>") {
		t.Fatalf("article = %q", got)
	}
	var lines []string
	for {
		line := readStatus()
		if line == "." {
			break
		}
		lines = append(lines, line)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "..body line") {
		t.Fatalf("article body was not dot-stuffed: %v", lines)
	}
	if lines[len(lines)-1] != "..body line" {
		t.Fatalf("article body includes unexpected trailing lines: %v", lines)
	}
	command("OVER 1")
	if got := readStatus(); !strings.HasPrefix(got, "224 ") {
		t.Fatalf("overview = %q", got)
	}
	if got := readStatus(); !strings.Contains(got, "test post") {
		t.Fatalf("overview row = %q", got)
	}
	if got := readStatus(); got != "." {
		t.Fatalf("overview terminator = %q", got)
	}
	command("HDR Subject 1")
	if got := readStatus(); !strings.HasPrefix(got, "225 ") {
		t.Fatalf("header = %q", got)
	}
	if got := readStatus(); got != "1 test post" {
		t.Fatalf("header row = %q", got)
	}
	if got := readStatus(); got != "." {
		t.Fatalf("header terminator = %q", got)
	}
	command("XPAT Subject 1 test*")
	if got := readStatus(); !strings.HasPrefix(got, "221 ") {
		t.Fatalf("xpat = %q", got)
	}
	if got := readStatus(); !strings.HasPrefix(got, "1 test post") {
		t.Fatalf("xpat row = %q", got)
	}
	if got := readStatus(); got != "." {
		t.Fatalf("xpat terminator = %q", got)
	}
	for _, listCommand := range []string{"LIST ACTIVE.TIMES *", "LIST NEWSGROUPS *", "LIST DISTRIBUTIONS", "LIST DISTRIB.PATS", "LIST MODERATORS", "LIST SUBSCRIPTIONS"} {
		command(listCommand)
		if got := readStatus(); !strings.HasPrefix(got, "215 ") {
			t.Fatalf("%s status = %q", listCommand, got)
		}
		for {
			if got := readStatus(); got == "." {
				break
			}
		}
	}
	command("IHAVE <nntp-test@example.test>")
	if got := readStatus(); !strings.HasPrefix(got, "480 ") {
		t.Fatalf("unauthenticated IHAVE = %q", got)
	}
	command("STREAMING")
	if got := readStatus(); !strings.HasPrefix(got, "480 ") {
		t.Fatalf("unauthenticated STREAMING = %q", got)
	}
	command("CHECK <nntp-test@example.test>")
	if got := readStatus(); !strings.HasPrefix(got, "480 ") {
		t.Fatalf("unauthenticated CHECK = %q", got)
	}
	command("CHECK <streamed@example.test>")
	if got := readStatus(); !strings.HasPrefix(got, "480 ") {
		t.Fatalf("unauthenticated CHECK = %q", got)
	}
	command("TAKETHIS <streamed@example.test>")
	if got := readStatus(); !strings.HasPrefix(got, "480 ") {
		t.Fatalf("unauthenticated TAKETHIS = %q", got)
	}
	command("NEWNEWS test.* 000101 000000 GMT")
	if got := readStatus(); !strings.HasPrefix(got, "230 ") {
		t.Fatalf("NEWNEWS = %q", got)
	}
	newNews := map[string]bool{}
	for {
		line := readStatus()
		if line == "." {
			break
		}
		newNews[line] = true
	}
	if !newNews["<nntp-test@example.test>"] || newNews["<streamed@example.test>"] {
		t.Fatalf("NEWNEWS articles = %v", newNews)
	}
	command("NEWGROUPS * 000101 000000 GMT")
	if got := readStatus(); !strings.HasPrefix(got, "231 ") {
		t.Fatalf("NEWGROUPS = %q", got)
	}
	if got := readStatus(); !strings.HasPrefix(got, "test.group ") {
		t.Fatalf("NEWGROUPS row = %q", got)
	}
	if got := readStatus(); got != "." {
		t.Fatalf("NEWGROUPS terminator = %q", got)
	}
	command("QUIT")
	if got := readStatus(); !strings.HasPrefix(got, "205 ") {
		t.Fatalf("quit = %q", got)
	}
}

func TestReceiveArticleRequiresRFC3977CRLFTerminatorAndLines(t *testing.T) {
	article := "From: person@example.test\r\nSubject: strict line endings\r\n\r\n.body\r\n.\r\n"
	got, err := receiveArticle(bufio.NewReader(strings.NewReader(article)))
	if err != nil {
		t.Fatalf("receive valid CRLF article: %v", err)
	}
	if want := "From: person@example.test\r\nSubject: strict line endings\r\n\r\n.body\r\n"; string(got) != want {
		t.Fatalf("received article = %q, want %q", got, want)
	}
	for _, invalid := range []string{
		"From: person@example.test\nSubject: LF article\n\nbody\n.\n",
		"From: person@example.test\r\nSubject: bare CR\rX\r\n.\r\n",
		"From: person@example.test\r\nSubject: NUL\x00octet\r\n.\r\n",
	} {
		if _, err := receiveArticle(bufio.NewReader(strings.NewReader(invalid))); err == nil {
			t.Errorf("accepted non-conforming article %q", invalid)
		}
	}
}

func TestPeerAuthenticationRequiresEnabledInboundPeerCredentials(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	key := make([]byte, 32)
	ciphertext, err := service.EncryptSecret(key, []byte("peer-secret"))
	if err != nil {
		t.Fatal(err)
	}
	for _, peer := range []store.Peer{
		{Hostname: "inbound.example.test", Port: 563, Direction: "in", AuthUser: "inbound", CredentialCiphertext: ciphertext, Wildmat: "*", Enabled: true},
		{Hostname: "outbound.example.test", Port: 563, Direction: "out", AuthUser: "outbound", CredentialCiphertext: ciphertext, Wildmat: "*", Enabled: true},
		{Hostname: "disabled.example.test", Port: 563, Direction: "both", AuthUser: "disabled", CredentialCiphertext: ciphertext, Wildmat: "*", Enabled: false},
	} {
		if _, err := database.CreatePeer(ctx, peer); err != nil {
			t.Fatal(err)
		}
	}
	protocol := &Server{Store: database, PeerCredentialKey: key}
	peer, err := protocol.authenticatePeer(ctx, "inbound", "peer-secret")
	if err != nil || peer == nil || peer.Direction != "in" {
		t.Fatalf("valid inbound peer authentication = %+v, %v", peer, err)
	}
	for _, credentials := range [][2]string{{"inbound", "wrong"}, {"outbound", "peer-secret"}, {"disabled", "peer-secret"}} {
		peer, err := protocol.authenticatePeer(ctx, credentials[0], credentials[1])
		if err != nil || peer != nil {
			t.Fatalf("unexpected peer authentication for %q: %+v, %v", credentials[0], peer, err)
		}
	}
}

func TestServeEnforcesConnectionLimits(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	protocol := &Server{MaxConnections: 1, MaxConnectionsPerIP: 1}
	serveDone := make(chan error, 1)
	go func() { serveDone <- protocol.Serve(ctx, listener) }()
	first, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		cancel()
		_ = listener.Close()
		t.Fatal(err)
	}
	defer func() {
		if first != nil {
			testClose(t, first.Close)()
		}
	}()
	firstLine, err := bufio.NewReader(first).ReadString('\n')
	if err != nil || !strings.HasPrefix(firstLine, "200 ") {
		cancel()
		_ = listener.Close()
		t.Fatalf("first client greeting = %q (%v)", firstLine, err)
	}
	second, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		cancel()
		_ = listener.Close()
		t.Fatal(err)
	}
	defer testClose(t, second.Close)()
	_ = second.SetReadDeadline(time.Now().Add(3 * time.Second))
	secondLine, err := bufio.NewReader(second).ReadString('\n')
	if err != nil || !strings.HasPrefix(secondLine, "421 ") {
		cancel()
		_ = listener.Close()
		t.Fatalf("second client response = %q (%v)", secondLine, err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	first = nil
	cancel()
	_ = listener.Close()
	if err := <-serveDone; err != nil {
		t.Fatalf("NNTP server shutdown: %v", err)
	}
}

func TestAuthenticationRequirementsAreEnforced(t *testing.T) {
	data, err := store.Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := data.Close(); err != nil {
			t.Errorf("close NNTP test database: %v", err)
		}
	})
	serverSide, clientSide := net.Pipe()
	protocol := &Server{Store: data, Articles: &service.ArticleService{Store: data, SpoolDir: filepath.Join(t.TempDir(), "spool")}, RequirePostAuth: true, RequireReadAuth: true}
	go protocol.handle(context.Background(), serverSide)
	defer testClose(t, clientSide.Close)()
	reader := bufio.NewReader(clientSide)
	_ = clientSide.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	if _, err := clientSide.Write([]byte("AUTHINFO USER newsreader\r\n")); err != nil {
		t.Fatal(err)
	}
	response, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(response, "483 ") {
		t.Fatalf("plaintext AUTHINFO response = %q", response)
	}
	if _, err := clientSide.Write([]byte("LIST\r\n")); err != nil {
		t.Fatal(err)
	}
	response, err = reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(response, "480 ") {
		t.Fatalf("unauthenticated read response = %q", response)
	}
	if _, err := clientSide.Write([]byte("POST\r\n")); err != nil {
		t.Fatal(err)
	}
	response, err = reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(response, "480 ") {
		t.Fatalf("unauthenticated posting response = %q", response)
	}
}

func TestArticleByMessageIDUsesPublicArticleAndSelectedGroup(t *testing.T) {
	ctx := context.Background()
	data, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := data.Close(); err != nil {
			t.Errorf("close NNTP test database: %v", err)
		}
	})
	for _, name := range []string{"source.group", "other.group"} {
		if err := data.CreateGroup(ctx, store.Group{Name: name, Visibility: "public", Posting: "open", NonMemberPolicy: "accept"}); err != nil {
			t.Fatal(err)
		}
	}
	articles := &service.ArticleService{Store: data, SpoolDir: filepath.Join(t.TempDir(), "spool")}
	for _, article := range []string{
		"From: source@example.test\r\nSubject: source\r\nNewsgroups: source.group\r\nMessage-ID: <source@example.test>\r\n\r\nsource body\r\n",
		"From: other@example.test\r\nSubject: other\r\nNewsgroups: other.group\r\nMessage-ID: <other@example.test>\r\n\r\nother body\r\n",
	} {
		if _, err := articles.Ingest(ctx, []byte(article), "nntp"); err != nil {
			t.Fatal(err)
		}
	}

	serverSide, clientSide := net.Pipe()
	go (&Server{Store: data, Articles: articles}).handle(ctx, serverSide)
	defer testClose(t, clientSide.Close)()
	reader := bufio.NewReader(clientSide)
	readLine := func() string {
		t.Helper()
		_ = clientSide.SetReadDeadline(time.Now().Add(3 * time.Second))
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(line)
	}
	command := func(value string) {
		t.Helper()
		_ = clientSide.SetWriteDeadline(time.Now().Add(3 * time.Second))
		if _, err := clientSide.Write([]byte(value + "\r\n")); err != nil {
			t.Fatal(err)
		}
	}
	if greeting := readLine(); !strings.HasPrefix(greeting, "200 ") {
		t.Fatalf("greeting = %q", greeting)
	}
	command("ARTICLE <source@example.test>")
	if response := readLine(); !strings.HasPrefix(response, "220 0 <source@example.test>") {
		t.Fatalf("message-id ARTICLE without selected group = %q", response)
	}
	var sourceLines []string
	for line := readLine(); line != "."; line = readLine() {
		sourceLines = append(sourceLines, line)
	}
	if !strings.Contains(strings.Join(sourceLines, "\n"), "source body") {
		t.Fatalf("message-id ARTICLE returned the wrong body: %v", sourceLines)
	}
	command("GROUP other.group")
	if response := readLine(); !strings.HasPrefix(response, "211 ") {
		t.Fatalf("GROUP = %q", response)
	}
	command("ARTICLE <source@example.test>")
	if response := readLine(); !strings.HasPrefix(response, "430 ") {
		t.Fatalf("message-id ARTICLE outside selected group = %q", response)
	}
}

func TestReadBoundedLineRejectsOversizedLine(t *testing.T) {
	reader := bufio.NewReaderSize(strings.NewReader(strings.Repeat("x", 32)), 8)
	if _, err := readBoundedLine(reader, 16); err != errLineTooLong {
		t.Fatalf("oversized line error = %v", err)
	}
}

func TestPeerArticleRateLimitPlacesAndClearsTemporaryHold(t *testing.T) {
	server := &Server{PeerArticlesPerMinute: 1, PeerBytesPerMinute: 8}
	window := time.Time{}
	articles := 0
	bytes := int64(0)
	holdUntil := time.Time{}
	if !server.acceptPeerArticleRate([]byte("12345678"), &window, &articles, &bytes, &holdUntil) {
		t.Fatal("article within configured limits was held")
	}
	if server.acceptPeerArticleRate([]byte("x"), &window, &articles, &bytes, &holdUntil) || !time.Now().Before(holdUntil) {
		t.Fatal("article rate excess did not start a temporary hold")
	}
	holdUntil = time.Time{}
	window = time.Now().Add(-time.Minute)
	if !server.acceptPeerArticleRate([]byte("x"), &window, &articles, &bytes, &holdUntil) {
		t.Fatal("expired rate window did not clear counters")
	}
	if server.acceptPeerArticleRate([]byte("x"), &window, &articles, &bytes, &holdUntil) || !time.Now().Before(holdUntil) {
		t.Fatal("article cap did not start another hold")
	}
	if server.acceptPeerArticleRate([]byte("x"), &window, &articles, &bytes, &holdUntil) {
		t.Fatal("active temporary hold accepted an article")
	}

	byteLimited := &Server{PeerArticlesPerMinute: 10, PeerBytesPerMinute: 8}
	window, holdUntil = time.Time{}, time.Time{}
	articles, bytes = 0, 0
	if !byteLimited.acceptPeerArticleRate([]byte("12345678"), &window, &articles, &bytes, &holdUntil) {
		t.Fatal("article within the byte limit was held")
	}
	if byteLimited.acceptPeerArticleRate([]byte("x"), &window, &articles, &bytes, &holdUntil) || !time.Now().Before(holdUntil) {
		t.Fatal("byte rate excess did not start a temporary hold")
	}

	defaults := &Server{}
	window, holdUntil = time.Time{}, time.Time{}
	articles, bytes = 0, 0
	if !defaults.acceptPeerArticleRate([]byte("x"), &window, &articles, &bytes, &holdUntil) {
		t.Fatal("default peer rate limits rejected a small article")
	}
}

func testClose(t *testing.T, closeResource func() error) func() {
	t.Helper()
	return func() {
		if err := closeResource(); err != nil {
			t.Errorf("close test resource: %v", err)
		}
	}
}
