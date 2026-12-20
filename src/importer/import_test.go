package importer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseMboxNormalizesGroupsAndUnescapesBody(t *testing.T) {
	input := "From archive@example.test Sat Jan  1 00:00:00 2022\n" +
		"Message-ID: <one@example.test>\nFrom: Archive <archive@example.test>\nSubject: First\nNewsgroups: old.group\nDate: Sat, 1 Jan 2022 00:00:00 +0000\n\nbody\n>>From quoted\n" +
		"From archive@example.test Sun Jan  2 00:00:00 2022\n" +
		"Message-ID: <two@example.test>\nFrom: archive@example.test\nSubject: Second\n\nsecond body\n"
	articles, skipped, problems, err := ParseMbox(context.Background(), strings.NewReader(input), "comp.imported", false)
	if err != nil {
		t.Fatal(err)
	}
	if skipped != 0 || len(problems) != 0 || len(articles) != 2 {
		t.Fatalf("result = %d articles, %d skipped, %v", len(articles), skipped, problems)
	}
	if articles[0].Group != "comp.imported" || articles[0].MessageID != "<one@example.test>" {
		t.Fatalf("first article metadata = %+v", articles[0])
	}
	if strings.Contains(string(articles[0].Raw), "Newsgroups: old.group") || !strings.Contains(string(articles[0].Raw), "Newsgroups: comp.imported") {
		t.Fatalf("Newsgroups was not constrained to the target: %s", articles[0].Raw)
	}
	if !strings.Contains(string(articles[0].Raw), ">From quoted") {
		t.Fatalf("mboxrd body quoting was not decoded: %s", articles[0].Raw)
	}
}

func TestParseMboxSkipErrorsAndRejectEmptyImport(t *testing.T) {
	input := "From archive@example.test Sat Jan  1 00:00:00 2022\nMessage-ID: invalid\n\nbody\n" +
		"From archive@example.test Sun Jan  2 00:00:00 2022\nMessage-ID: <ok@example.test>\nFrom: a@example.test\nSubject: valid\n\nbody\n"
	articles, skipped, problems, err := ParseMbox(context.Background(), strings.NewReader(input), "comp.imported", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(articles) != 1 || skipped != 1 || len(problems) != 1 {
		t.Fatalf("result = %d articles, %d skipped, %v", len(articles), skipped, problems)
	}
	_, _, _, err = ParseMbox(context.Background(), strings.NewReader("From a Sat Jan  1 00:00:00 2022\nMessage-ID: bad\n\nbody\n"), "comp.imported", true)
	if err == nil {
		t.Fatal("empty importable archive was accepted")
	}
}

func TestParseActiveRejectsInvalidWatermarks(t *testing.T) {
	if _, err := parseActive(strings.NewReader("comp.test 4 9 y\n")); err == nil {
		t.Fatal("invalid active watermarks were accepted")
	}
	groups, err := parseActive(strings.NewReader("comp.test 4 1 y\n"))
	if err != nil || len(groups) != 1 || groups[0].High != 4 || groups[0].Low != 1 {
		t.Fatalf("parsed groups = %+v, err = %v", groups, err)
	}
}

func TestParseINNFeedPeersReadsOnlySupportedConnectionFields(t *testing.T) {
	input := `# comments are ignored
peer news.example.test {
  ip-name: "feed.example.test"
  port-number: 563
  use-tls: true
  username: "ignored-user"
  password: "ignored-secret"
}
`
	peers, err := parseINNFeedPeers(strings.NewReader(input))
	if err != nil || len(peers) != 1 {
		t.Fatalf("parsed peers = %+v, %v", peers, err)
	}
	got := peers[0]
	if got.Name != "news.example.test" || got.Hostname != "feed.example.test" || got.Port != 563 || !got.TLS || got.Direction != "out" || got.Wildmat != "*" {
		t.Fatalf("parsed peer = %+v", got)
	}
	if _, err := parseINNFeedPeers(strings.NewReader("peer nntp.example.test {\nport-number: invalid\n}\n")); err == nil {
		t.Fatal("invalid peer port was accepted")
	}
	if _, err := parseINNFeedPeers(strings.NewReader("peer nntp.example.test {\nuse-tls: maybe\n}\n")); err == nil {
		t.Fatal("invalid TLS setting was accepted")
	}
}

func TestDecodePrimitivePickleAndRejectExecutableOpcodes(t *testing.T) {
	decoded, err := decodePrimitivePickle([]byte("(dp0\nVdescription\np1\nVTest list\np2\ns."))
	if err != nil {
		t.Fatal(err)
	}
	settings, ok := decoded.(map[string]any)
	if !ok || settings["description"] != "Test list" {
		t.Fatalf("decoded settings = %#v", decoded)
	}
	for _, payload := range [][]byte{[]byte("cos\nsystem\n."), []byte("cbuiltins\nstr\n."), []byte("R.")} {
		if _, err := decodePrimitivePickle(payload); err == nil {
			t.Fatalf("unsafe pickle opcode accepted: %q", payload)
		}
	}
}

func TestDecodePrimitivePickleScalarsContainersAndMalformedData(t *testing.T) {
	tests := []struct {
		name    string
		payload []byte
		want    any
	}{
		{name: "protocol integer", payload: []byte("I-2\n."), want: int64(-2)},
		{name: "protocol boolean", payload: []byte("I01\n."), want: true},
		{name: "byte integer", payload: []byte("K\x2a."), want: int64(42)},
		{name: "short integer", payload: []byte("M\x2a\x00."), want: int64(42)},
		{name: "signed byte integer", payload: []byte("\x80\x02\x8a\x01\xff."), want: int64(-1)},
		{name: "text string", payload: []byte("Vhello\n."), want: "hello"},
		{name: "short binary string", payload: []byte("U\x03one."), want: "one"},
		{name: "float", payload: []byte("F1.25\n."), want: float64(1.25)},
		{name: "empty list", payload: []byte("]."), want: []any{}},
		{name: "empty tuple", payload: []byte(")."), want: []any{}},
		{name: "empty dictionary", payload: []byte("}."), want: map[string]any{}},
		{name: "list append", payload: []byte("]Vone\na."), want: []any{"one"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := decodePrimitivePickle(test.payload)
			if err != nil || !reflect.DeepEqual(got, test.want) {
				t.Fatalf("decoded %#v, want %#v, error %v", got, test.want, err)
			}
		})
	}
	for _, payload := range [][]byte{nil, []byte("Ibad\n."), []byte("K"), []byte("Vtruncated"), []byte("\x80"), []byte("("), []byte("s.")} {
		if _, err := decodePrimitivePickle(payload); err == nil {
			t.Fatalf("malformed pickle was accepted: %q", payload)
		}
	}
}

func TestDecodePickleStringAndIntegerBoundaries(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
	}{
		{input: `"quoted"`, want: `quoted`},
		{input: `'can\'t'`, want: `can't`},
	} {
		got, err := decodePickleString(test.input)
		if err != nil || got != test.want {
			t.Fatalf("decodePickleString(%q) = %q, %v; want %q", test.input, got, err, test.want)
		}
	}
	for _, input := range []string{"", "unquoted", `"mismatched'`, `"\xzz"`} {
		if _, err := decodePickleString(input); err == nil {
			t.Errorf("decodePickleString(%q) accepted invalid input", input)
		}
	}
	for _, test := range []struct {
		data []byte
		want int64
	}{
		{data: nil, want: 0},
		{data: []byte{0xff}, want: -1},
		{data: []byte{0x00, 0x80}, want: -32768},
		{data: []byte{0x2a, 0x00}, want: 42},
	} {
		got, err := decodePickleInt(test.data)
		if err != nil || got != test.want {
			t.Errorf("decodePickleInt(%v) = %d, %v; want %d", test.data, got, err, test.want)
		}
	}
	if _, err := decodePickleInt(make([]byte, 9)); err == nil {
		t.Fatal("oversized pickle integer was accepted")
	}
}

func TestDecodePrimitivePickleProtocolsCollectionsAndMemo(t *testing.T) {
	tests := []struct {
		name    string
		payload []byte
		want    any
	}{
		{name: "protocol two signed integer", payload: []byte("\x80\x02J\xff\xff\xff\xff."), want: int64(-1)},
		{name: "binary float", payload: []byte("G?\xf0\x00\x00\x00\x00\x00\x00."), want: float64(1)},
		{name: "quoted string", payload: []byte("S'hello'\n."), want: "hello"},
		{name: "long binary string", payload: []byte("X\x03\x00\x00\x00two."), want: "two"},
		{name: "short unicode string", payload: []byte("\x8c\x03six."), want: "six"},
		{name: "long unicode string", payload: []byte("\x8d\x03\x00\x00\x00\x00\x00\x00\x00ten."), want: "ten"},
		{name: "tuple", payload: []byte("Vx\nVy\n\x86."), want: []any{"x", "y"}},
		{name: "list append many", payload: []byte("](Vx\nVy\ne."), want: []any{"x", "y"}},
		{name: "dictionary set item", payload: []byte("}Vkey\nK\x01s."), want: map[string]any{"key": int64(1)}},
		{name: "dictionary set items", payload: []byte("}(Vkey\nK\x01Vother\nK\x02u."), want: map[string]any{"key": int64(1), "other": int64(2)}},
		{name: "line memo", payload: []byte("Vx\np0\n0g0\n."), want: "x"},
		{name: "byte memo", payload: []byte("Vx\nq\x000h\x00."), want: "x"},
		{name: "memoize", payload: []byte("\x80\x04Vx\n\x940h\x00."), want: "x"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := decodePrimitivePickle(test.payload)
			if err != nil || !reflect.DeepEqual(got, test.want) {
				t.Fatalf("decoded %#v, want %#v, error %v", got, test.want, err)
			}
		})
	}
	for _, payload := range [][]byte{
		[]byte("\x80\x95\xff\xff\xff\xff\xff\xff\xff\xff"),
		[]byte("\x80\x04\x95\x01"),
		[]byte("\x8a\x05x"),
		[]byte("\x8d\xff\xff\xff\xff\xff\xff\xff\xff"),
		[]byte("g0\n."),
		[]byte("I1\n1."),
		[]byte("(K\x01d."),
		[]byte("}K\x01K\x02s."),
		[]byte("]e."),
	} {
		if _, err := decodePrimitivePickle(payload); err == nil {
			t.Errorf("invalid pickle was accepted: %q", payload)
		}
	}
}

func TestPickleBinaryReaderAndMappingBoundaries(t *testing.T) {
	if value, err := readPickleUint16(bytes.NewReader([]byte{0x34, 0x12})); err != nil || value != 0x1234 {
		t.Fatalf("readPickleUint16 = %#x, %v", value, err)
	}
	if value, err := readPickleUint32(bytes.NewReader([]byte{4, 3, 2, 1})); err != nil || value != 0x01020304 {
		t.Fatalf("readPickleUint32 = %#x, %v", value, err)
	}
	if value, err := readPickleUint64(bytes.NewReader([]byte{8, 7, 6, 5, 4, 3, 2, 1})); err != nil || value != 0x0102030405060708 {
		t.Fatalf("readPickleUint64 = %#x, %v", value, err)
	}
	for _, read := range []func(io.Reader) (uint64, error){
		func(r io.Reader) (uint64, error) { value, err := readPickleUint16(r); return uint64(value), err },
		func(r io.Reader) (uint64, error) { value, err := readPickleUint32(r); return uint64(value), err },
		readPickleUint64,
	} {
		if _, err := read(bytes.NewReader(nil)); err == nil {
			t.Error("truncated binary integer was accepted")
		}
	}
	if _, err := pickleMap([]any{"key"}); err == nil {
		t.Fatal("odd pickle mapping was accepted")
	}
	if _, err := pickleMap([]any{int64(1), "value"}); err == nil {
		t.Fatal("non-string pickle mapping key was accepted")
	}
	decoder := &pickleDecoder{reader: bufio.NewReader(bytes.NewReader(make([]byte, 20<<20+1)))}
	if _, err := decoder.readBytes(20<<20 + 1); err == nil {
		t.Fatal("oversized pickle value was accepted")
	}
	decoder = &pickleDecoder{reader: bufio.NewReader(bytes.NewReader([]byte{1}))}
	if _, err := decoder.readBytes(2); err == nil {
		t.Fatal("truncated pickle value was accepted")
	}
}

func TestOpenBoundedRejectsTraversalAndSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "source.mbox"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := openBounded(root, "../source.mbox"); err == nil {
		t.Fatal("path traversal was accepted")
	}
	if err := os.Symlink(filepath.Join(outside, "source.mbox"), filepath.Join(root, "source.mbox")); err != nil {
		if errors.Is(err, os.ErrPermission) {
			t.Skip("symlinks are unavailable")
		}
		t.Fatal(err)
	}
	if _, err := openBounded(root, "source.mbox"); err == nil {
		t.Fatal("symlink escape was accepted")
	}
}

func TestParseMailman2PrimitiveConfigurationAndMembers(t *testing.T) {
	root := t.TempDir()
	listDir := filepath.Join(root, "lists", "announce")
	if err := os.MkdirAll(listDir, 0o700); err != nil {
		t.Fatal(err)
	}
	configuration := "(dp0\nVinternal_name\np1\nVcomp.announce\np2\nsVdescription\np3\nVProject updates\np4\nsVdefault_member_moderation\np5\nI01\nsVreply_goes_to_list\np6\nI2\nsVreply_to_address\np7\nVdiscussion@example.test\np8\nsVmax_message_size\np9\nI32\nsVpass_mime_types\np10\n(lp11\nVtext/plain\np12\naVimage/png\np13\nasVwelcome_msg\np14\nVWelcome readers\np15\nsVgoodbye_msg\np16\nVGoodbye readers\np17\nsVsubject_prefix\np18\nV[Example] \np19\nsVmsg_header\np20\nVHeader line\np21\nsVmsg_footer\np22\nVFooter line\np23\nsVautoresponse_postings_text\np24\nVAuto response\np25\ns."
	if err := os.WriteFile(filepath.Join(listDir, "config.pck"), []byte(configuration), 0o600); err != nil {
		t.Fatal(err)
	}
	members := "(dp0\nVreader@example.test\np1\nV1\np2\ns."
	if err := os.WriteFile(filepath.Join(listDir, "members.pck"), []byte(members), 0o600); err != nil {
		t.Fatal(err)
	}
	plan, err := Parse(context.Background(), Options{Format: FormatMailman2, SourceRoot: root, ListsDir: "lists", SkipArchives: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Groups) != 1 || plan.Groups[0].Name != "comp.announce" || plan.Groups[0].Description != "Project updates" {
		t.Fatalf("Mailman 2 groups = %+v", plan.Groups)
	}
	group := plan.Groups[0]
	if !group.Moderated || group.ReplyTo != "discussion@example.test" || group.MaxMessageBytes != 32*1024 || len(group.AllowedMIMETypes) != 2 || group.AllowedMIMETypes[0] != "text/plain" || group.AllowedMIMETypes[1] != "image/png" {
		t.Fatalf("Mailman 2 settings = %+v", group)
	}
	if group.WelcomeTemplate == nil || *group.WelcomeTemplate != "Welcome readers" || group.GoodbyeTemplate == nil || *group.GoodbyeTemplate != "Goodbye readers" || group.AutoresponseTemplate == nil || *group.AutoresponseTemplate != "Auto response" || group.HeaderPrefix != "[Example] " || group.FooterText != "Footer line" {
		t.Fatalf("Mailman 2 templates = %+v", group)
	}
	if len(plan.Members) != 1 || plan.Members[0].Email != "reader@example.test" || plan.Members[0].DeliveryMode != "digest" {
		t.Fatalf("Mailman 2 members = %+v", plan.Members)
	}
	if _, err := Parse(context.Background(), Options{Format: FormatMailman2, SourceRoot: root, ListsDir: "lists", List: "missing", SkipArchives: true}); err == nil {
		t.Fatal("missing selected Mailman 2 list was accepted")
	}
}

func TestParseMailman2DiscoversBothArchiveLayouts(t *testing.T) {
	for _, archivePath := range []string{
		"archives/private/announce.mbox",
		"archives/private/announce.mbox/announce.mbox",
	} {
		t.Run(archivePath, func(t *testing.T) {
			root := t.TempDir()
			listDir := filepath.Join(root, "lists", "announce")
			if err := os.MkdirAll(listDir, 0o700); err != nil {
				t.Fatal(err)
			}
			configuration := "(dp0\nVinternal_name\np1\nVcomp.announce\np2\ns."
			if err := os.WriteFile(filepath.Join(listDir, "config.pck"), []byte(configuration), 0o600); err != nil {
				t.Fatal(err)
			}
			archive := filepath.Join(root, filepath.FromSlash(archivePath))
			if err := os.MkdirAll(filepath.Dir(archive), 0o700); err != nil {
				t.Fatal(err)
			}
			mbox := "From archive@example.test Sat Jan  1 00:00:00 2022\nMessage-ID: <mailman-archive@example.test>\nFrom: archive@example.test\nSubject: Archived\n\narticle body\n"
			if err := os.WriteFile(archive, []byte(mbox), 0o600); err != nil {
				t.Fatal(err)
			}
			plan, err := Parse(context.Background(), Options{Format: FormatMailman2, SourceRoot: root, ListsDir: "lists"})
			if err != nil {
				t.Fatal(err)
			}
			if len(plan.Articles) != 1 || plan.Articles[0].Group != "comp.announce" {
				t.Fatalf("discovered archive = %+v", plan.Articles)
			}
		})
	}
}

func TestParseMailmanAllowListPostsAcceptsOnlyExplicitBooleans(t *testing.T) {
	for _, test := range []struct {
		value any
		want  bool
		valid bool
	}{
		{value: true, want: true, valid: true},
		{value: int64(1), want: true, valid: true},
		{value: "yes", want: true, valid: true},
		{value: false, valid: true},
		{value: int64(0), valid: true},
		{value: "false", valid: true},
		{value: int64(2), valid: false},
		{value: "unknown", valid: false},
		{value: nil, valid: false},
	} {
		got, valid := parseMailmanAllowListPosts(test.value)
		if got != test.want || valid != test.valid {
			t.Errorf("parseMailmanAllowListPosts(%#v) = %t, %t; want %t, %t", test.value, got, valid, test.want, test.valid)
		}
	}
}

func TestMailman2SubjectPrefixPreservesSpacingAndRejectsControls(t *testing.T) {
	prefix, err := mailman2SubjectPrefix("[Example] ")
	if err != nil || prefix != "[Example] " {
		t.Fatalf("subject prefix = %q, %v", prefix, err)
	}
	for _, value := range []any{"bad\r\nBcc: victim@example.test", "bad\x00prefix", 42} {
		if _, err := mailman2SubjectPrefix(value); err == nil {
			t.Fatalf("invalid subject prefix %#v was accepted", value)
		}
	}
}

func TestValidateSourceLimits(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "first"), []byte("1234"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "second"), []byte("5678"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateSourceLimits(root, 4, 8, 2); err != nil {
		t.Fatalf("valid source rejected: %v", err)
	}
	for _, limits := range []struct {
		name  string
		file  int64
		total int64
		files int
	}{
		{name: "file size", file: 3, total: 8, files: 2},
		{name: "total size", file: 4, total: 7, files: 2},
		{name: "file count", file: 4, total: 8, files: 1},
	} {
		t.Run(limits.name, func(t *testing.T) {
			if err := validateSourceLimits(root, limits.file, limits.total, limits.files); err == nil {
				t.Fatal("source exceeding configured limit was accepted")
			}
		})
	}
}

func TestParseEnforcesConfiguredSourceLimits(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "archive.mbox"), []byte("source"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Parse(context.Background(), Options{
		Format: FormatMbox, SourceRoot: root, MboxFile: "archive.mbox", Group: "comp.test",
		MaxFileBytes: 5, MaxTotalBytes: 100, MaxFiles: 10,
	})
	if err == nil || !strings.Contains(err.Error(), "configured size limit") {
		t.Fatalf("Parse error = %v, want configured source size limit", err)
	}
}

func TestParseINNSpoolAndFeedPeers(t *testing.T) {
	root := t.TempDir()
	for _, directory := range []string{filepath.Join(root, "spool", "comp", "news"), filepath.Join(root, "etc")} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		"active":     "comp.news 1 1 y\n",
		"newsgroups": "comp.news Product announcements\n",
		"feed.conf":  "peer feed.example.test {\nip-name: \"news.example.test\"\nport-number: 563\nuse-tls: yes\n}\n",
		filepath.Join("spool", "comp", "news", "1"): "Message-ID: <one@example.test>\nFrom: sender@example.test\nSubject: Announcement\nDate: Sat, 1 Jan 2022 00:00:00 +0000\n\nhello\n",
	}
	for name, contents := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	plan, err := Parse(context.Background(), Options{Format: FormatINN, SourceRoot: root, ActiveFile: "active", NewsgroupsFile: "newsgroups", PeerConfigFile: "feed.conf", SpoolDir: "spool", GroupFilter: "comp.*"})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Groups) != 1 || plan.Groups[0].Description != "Product announcements" || len(plan.Articles) != 1 || len(plan.Peers) != 1 {
		t.Fatalf("INN import plan = %+v", plan)
	}
	if plan.Peers[0].Hostname != "news.example.test" || plan.Peers[0].Port != 563 || !plan.Peers[0].TLS {
		t.Fatalf("INN peer = %+v", plan.Peers[0])
	}
	if _, err := Parse(context.Background(), Options{Format: FormatINN, SourceRoot: root, ActiveFile: "../active", SpoolDir: "spool"}); err == nil {
		t.Fatal("INN active-file traversal was accepted")
	}
}

type testImportRepository struct {
	groupErr   error
	memberErr  error
	articleErr error
	peerErr    error
	duplicate  bool
}

func (r testImportRepository) ImportGroup(context.Context, Group) (bool, error) {
	return !r.duplicate, r.groupErr
}

func (r testImportRepository) ImportMember(context.Context, Member) (bool, error) {
	return !r.duplicate, r.memberErr
}

func (r testImportRepository) ImportArticle(context.Context, Article, string) (bool, error) {
	return !r.duplicate, r.articleErr
}

func (r testImportRepository) ImportPeer(context.Context, Peer) (bool, error) {
	return !r.duplicate, r.peerErr
}

func TestRunDryRunIdempotencyAndRepositoryErrors(t *testing.T) {
	root := t.TempDir()
	mbox := "From archive@example.test Sat Jan  1 00:00:00 2022\nMessage-ID: <run@example.test>\nFrom: sender@example.test\nSubject: update\n\nhello\n"
	if err := os.WriteFile(filepath.Join(root, "archive.mbox"), []byte(mbox), 0o600); err != nil {
		t.Fatal(err)
	}
	options := Options{Format: FormatMbox, SourceRoot: root, MboxFile: "archive.mbox", Group: "comp.run", CreateGroup: true, ArticleSpoolDir: t.TempDir()}
	dryRun := options
	dryRun.DryRun = true
	plan, err := Run(context.Background(), dryRun, nil)
	if err != nil || !plan.DryRun || len(plan.Groups) != 1 || len(plan.Articles) != 1 {
		t.Fatalf("dry-run plan = %+v, %v", plan, err)
	}
	if _, err := Run(context.Background(), options, nil); err == nil {
		t.Fatal("run without a repository was accepted")
	}
	plan, err = Run(context.Background(), options, testImportRepository{})
	if err != nil || plan.ImportedGroups != 1 || plan.ImportedArticles != 1 {
		t.Fatalf("import result = %+v, %v", plan, err)
	}
	plan, err = Run(context.Background(), options, testImportRepository{duplicate: true})
	if err != nil || plan.Duplicates != 2 {
		t.Fatalf("duplicate result = %+v, %v", plan, err)
	}
	_, err = Run(context.Background(), options, testImportRepository{groupErr: errors.New("group failure")})
	if err == nil {
		t.Fatal("repository error without skip-errors was ignored")
	}
	options.SkipErrors = true
	plan, err = Run(context.Background(), options, testImportRepository{groupErr: errors.New("group failure"), articleErr: errors.New("article failure")})
	if err != nil || plan.Skipped != 2 || len(plan.Errors) != 2 {
		t.Fatalf("skip-errors result = %+v, %v", plan, err)
	}
	options.ArticleSpoolDir = ""
	if _, err := Run(context.Background(), options, testImportRepository{}); err == nil {
		t.Fatal("article import without a spool directory was accepted")
	}
}

func TestNormalizeArticleValidatesHeadersAndBounds(t *testing.T) {
	valid := []byte("Message-ID: <valid@example.test>\nFrom: Reader <reader@example.test>\nSubject:  Update  \nDate: Sat, 1 Jan 2022 00:00:00 +0000\nNewsgroups: old.group\n\nbody\n")
	article, err := normalizeArticle(valid, "comp.imported")
	if err != nil {
		t.Fatal(err)
	}
	if article.Group != "comp.imported" || article.MessageID != "<valid@example.test>" || article.Subject != "Update" || !article.Date.Equal(time.Date(2022, time.January, 1, 0, 0, 0, 0, time.UTC)) || !strings.Contains(string(article.Raw), "Newsgroups: comp.imported") {
		t.Fatalf("normalized article = %+v", article)
	}

	cases := []struct {
		name string
		raw  []byte
	}{
		{name: "missing headers", raw: []byte("Subject: missing fields\n\nbody\n")},
		{name: "invalid sender", raw: []byte("Message-ID: <valid@example.test>\nFrom: invalid\nSubject: title\n\nbody\n")},
		{name: "invalid message id", raw: []byte("Message-ID: invalid\nFrom: reader@example.test\nSubject: title\n\nbody\n")},
		{name: "invalid date", raw: []byte("Message-ID: <valid@example.test>\nFrom: reader@example.test\nSubject: title\nDate: invalid\n\nbody\n")},
		{name: "unterminated headers", raw: []byte("Message-ID: <valid@example.test>\nFrom: reader@example.test\nSubject: title\n")},
		{name: "oversized article", raw: append([]byte("Message-ID: <valid@example.test>\nFrom: reader@example.test\nSubject: title\n\n"), bytes.Repeat([]byte("x"), MaxArticleBytes)...)},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if _, err := normalizeArticle(test.raw, "comp.imported"); err == nil {
				t.Fatal("invalid article was accepted")
			}
		})
	}
}

func TestSetHeaderReplacesDuplicatesAndRejectsMalformedHeaders(t *testing.T) {
	raw := []byte("Subject: title\r\nNewsgroups: first\r\n folded\r\nnewsgroups: second\r\n\r\nbody\r\n")
	updated, err := setHeader(raw, "Newsgroups", "comp.safe")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(strings.ToLower(string(updated[:bytes.Index(updated, []byte("\r\n\r\n"))])), "newsgroups:") != 1 || !strings.Contains(string(updated), "Newsgroups: comp.safe") || strings.Contains(string(updated), "folded") {
		t.Fatalf("duplicate or folded Newsgroups headers remain: %q", updated)
	}
	for _, malformed := range [][]byte{[]byte("Subject: no terminator"), []byte("Subject:\x00 title\n\nbody")} {
		if _, err := setHeader(malformed, "Newsgroups", "comp.safe"); err == nil {
			t.Fatalf("malformed headers were accepted: %q", malformed)
		}
	}
}

func TestImportPathAndLegacyTextValidation(t *testing.T) {
	for _, value := range []string{"active", "lists/announce/config.pck"} {
		if !fsSafeRelative(value) {
			t.Fatalf("safe relative path %q was rejected", value)
		}
	}
	for _, value := range []string{"", ".", "../secret", "lists/../secret", `/absolute/file`, `lists\\..\\secret`} {
		if fsSafeRelative(value) {
			t.Fatalf("unsafe relative path %q was accepted", value)
		}
	}
	if _, err := parseNewsgroups(strings.NewReader("# ignored\n\ncomp.news Product announcements\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := parseNewsgroups(strings.NewReader("malformed\n")); err == nil {
		t.Fatal("malformed newsgroups row was accepted")
	}
	for input, want := range map[string]string{"From body": "From body", ">From body": "From body", ">>From body": ">From body", "ordinary": "ordinary"} {
		if got := string(unescapeMboxLine([]byte(input))); got != want {
			t.Errorf("unescapeMboxLine(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestParseMailman3SQLiteImportPreservesListsMembersAndArchive(t *testing.T) {
	root := t.TempDir()
	databasePath := filepath.Join(root, "mailman.sqlite")
	database, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close Mailman 3 fixture database: %v", err)
		}
	})
	for _, statement := range []string{
		`CREATE TABLE mailinglist (id INTEGER, list_id TEXT, mail_host TEXT, list_name TEXT, display_name TEXT, description TEXT, allow_list_posts INTEGER, archive_policy TEXT, archive_retention INTEGER, newsgroup_moderation TEXT, reply_goes_to_list TEXT, reply_to_address TEXT, max_message_size INTEGER, send_welcome_message INTEGER, send_goodbye_message INTEGER, autorespond_postings TEXT, autoresponse_postings_text TEXT)`,
		`CREATE TABLE member (mailinglist_id TEXT, address_id TEXT, delivery_mode TEXT)`,
		`CREATE TABLE address (address_id TEXT, email TEXT)`,
		`CREATE TABLE contentfilter (id INTEGER, mailing_list_id INTEGER, filter_type TEXT, filter_pattern TEXT)`,
		`INSERT INTO mailinglist VALUES (1, 'announce-id', 'lists.example.test', 'announce', 'Project announcements', 'old description', 0, 'private', 365, 'moderated', 'explicit_header', 'discussion@example.test', 40, 1, 1, 'respond_and_continue', 'Contact the list owner')`,
		`INSERT INTO mailinglist VALUES (2, 'other-id', 'lists.example.test', 'other', '', 'Other list', 1, 'public', NULL, 'none', 'point_to_list', '', 0, 1, 1, 'none', '')`,
		`INSERT INTO contentfilter VALUES (1, 1, 'pass_mime', 'text/plain')`,
		`INSERT INTO contentfilter VALUES (2, 1, 'pass_mime', 'image/png')`,
		`INSERT INTO address VALUES ('reader-id', ' Reader@Example.Test ')`,
		`INSERT INTO address VALUES ('invalid-id', 'not an email')`,
		`INSERT INTO member VALUES ('announce-id', 'reader-id', 'digest')`,
		`INSERT INTO member VALUES ('announce-id', 'invalid-id', 'realtime')`,
		`INSERT INTO member VALUES ('removed-list', 'reader-id', 'realtime')`,
	} {
		if _, err := database.Exec(statement); err != nil {
			t.Fatalf("execute Mailman 3 fixture statement: %v", err)
		}
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	mbox := "From archive@example.test Sat Jan  1 00:00:00 2022\nMessage-ID: <archive@example.test>\nFrom: archive@example.test\nSubject: Archive\n\narticle body\n"
	if err := os.WriteFile(filepath.Join(root, "archive.mbox"), []byte(mbox), 0o600); err != nil {
		t.Fatal(err)
	}
	plan, err := Parse(context.Background(), Options{Format: FormatMailman3, SourceRoot: root, DatabaseDSN: "mailman.sqlite", List: "announce", MboxFile: "archive.mbox", SkipErrors: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Groups) != 1 || plan.Groups[0].Name != "announce" || plan.Groups[0].Description != "Project announcements" {
		t.Fatalf("Mailman 3 groups = %+v", plan.Groups)
	}
	group := plan.Groups[0]
	if !group.Moderated || !group.AnnouncementOnly || group.ReplyTo != "discussion@example.test" || group.MaxMessageBytes != 40*1024 || len(group.AllowedMIMETypes) != 2 || group.AllowedMIMETypes[0] != "image/png" || group.AllowedMIMETypes[1] != "text/plain" {
		t.Fatalf("Mailman 3 settings = %+v", group)
	}
	if group.AutoresponseTemplate == nil || *group.AutoresponseTemplate != "Contact the list owner" {
		t.Fatalf("Mailman 3 autoresponse = %+v", group.AutoresponseTemplate)
	}
	if len(plan.Members) != 1 || plan.Members[0].Email != "reader@example.test" || plan.Members[0].DeliveryMode != "digest" {
		t.Fatalf("Mailman 3 members = %+v", plan.Members)
	}
	if len(plan.Articles) != 1 || plan.Articles[0].Group != "announce" || plan.Skipped != 1 || len(plan.Errors) != 1 {
		t.Fatalf("Mailman 3 archive result = %+v", plan)
	}
	if len(plan.Warnings) != 2 || !strings.Contains(plan.Warnings[0], `archive_policy="private"`) || !strings.Contains(plan.Warnings[1], `archive_retention="365"`) {
		t.Fatalf("Mailman 3 source-setting warnings = %v", plan.Warnings)
	}
	if _, err := Parse(context.Background(), Options{Format: FormatMailman3, SourceRoot: root, DatabaseDSN: "mailman.sqlite", MboxFile: "archive.mbox"}); err == nil {
		t.Fatal("archive import with multiple unfiltered lists was accepted")
	}
}

func TestParseMailman3ImportsStagedURIBackedTemplates(t *testing.T) {
	root := t.TempDir()
	database, err := sql.Open("sqlite", filepath.Join(root, "mailman.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`CREATE TABLE mailinglist (list_id TEXT, mail_host TEXT, list_name TEXT, display_name TEXT, description TEXT, welcome_message_uri TEXT, goodbye_message_uri TEXT)`,
		`CREATE TABLE member (mailinglist_id TEXT, address_id TEXT, delivery_mode TEXT)`,
		`CREATE TABLE address (address_id TEXT, email TEXT)`,
		`CREATE TABLE template (id INTEGER, name TEXT, context TEXT, uri TEXT, username TEXT, password TEXT)`,
		`INSERT INTO mailinglist VALUES ('announce-id', 'lists.example.test', 'announce', 'Announcements', 'List', '', '')`,
		`INSERT INTO template VALUES (1, 'list:user:notice:welcome', 'announce-id', 'https://templates.example.test/welcome.txt', '', '')`,
		`INSERT INTO template VALUES (2, 'list:user:notice:goodbye', 'announce-id', 'file:///var/lib/mailman/goodbye.txt', '', '')`,
	} {
		if _, err := database.Exec(statement); err != nil {
			t.Fatalf("create Mailman 3 template fixture: %v", err)
		}
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"welcome.txt": "Welcome {display_name}\n",
		"goodbye.txt": "Goodbye {display_name}\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	welcomeURI := "https://templates.example.test/welcome.txt"
	goodbyeURI := "file:///var/lib/mailman/goodbye.txt"
	manifest := `{"templates":[{"scope":"list","context":"announce-id","name":"list:user:notice:welcome","uri_sha256":"` + mailman3TemplateURIHash(welcomeURI) + `","file":"welcome.txt"},{"scope":"list","context":"announce-id","name":"list:user:notice:goodbye","uri_sha256":"` + mailman3TemplateURIHash(goodbyeURI) + `","file":"goodbye.txt"}]}`
	if err := os.WriteFile(filepath.Join(root, mailman3TemplateMapFile), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	plan, err := Parse(context.Background(), Options{Format: FormatMailman3, SourceRoot: root, DatabaseDSN: "mailman.sqlite", List: "announce"})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Groups) != 1 || plan.Groups[0].WelcomeTemplate == nil || *plan.Groups[0].WelcomeTemplate != "Welcome {display_name}\n" || plan.Groups[0].GoodbyeTemplate == nil || *plan.Groups[0].GoodbyeTemplate != "Goodbye {display_name}\n" {
		t.Fatalf("Mailman 3 URI-backed templates = %+v", plan.Groups)
	}
	mismatchedManifest := strings.Replace(manifest, mailman3TemplateURIHash(welcomeURI), strings.Repeat("0", sha256.Size*2), 1)
	if err := os.WriteFile(filepath.Join(root, mailman3TemplateMapFile), []byte(mismatchedManifest), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(context.Background(), Options{Format: FormatMailman3, SourceRoot: root, DatabaseDSN: "mailman.sqlite", List: "announce"}); err == nil || !strings.Contains(err.Error(), "unmapped") {
		t.Fatalf("mismatched template URI hash error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, mailman3TemplateMapFile), []byte(strings.Replace(manifest, `"welcome.txt"`, `"../welcome.txt"`, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(context.Background(), Options{Format: FormatMailman3, SourceRoot: root, DatabaseDSN: "mailman.sqlite", List: "announce"}); err == nil {
		t.Fatal("template map path traversal was accepted")
	}
}

func TestParseMailman3ReportsUnmappedTemplateURIs(t *testing.T) {
	root := t.TempDir()
	database, err := sql.Open("sqlite", filepath.Join(root, "mailman.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`CREATE TABLE mailinglist (list_id TEXT, mail_host TEXT, list_name TEXT, display_name TEXT, description TEXT)`,
		`CREATE TABLE member (mailinglist_id TEXT, address_id TEXT, delivery_mode TEXT)`,
		`CREATE TABLE address (address_id TEXT, email TEXT)`,
		`CREATE TABLE template (id INTEGER, name TEXT, context TEXT, uri TEXT, username TEXT, password TEXT)`,
		`INSERT INTO mailinglist VALUES ('announce-id', 'lists.example.test', 'announce', 'Announcements', 'List')`,
		`INSERT INTO template VALUES (1, 'list:user:notice:welcome', 'announce-id', 'https://templates.example.test/welcome.txt', '', '')`,
	} {
		if _, err := database.Exec(statement); err != nil {
			t.Fatalf("create Mailman 3 unmapped-template fixture: %v", err)
		}
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	options := Options{Format: FormatMailman3, SourceRoot: root, DatabaseDSN: "mailman.sqlite", List: "announce"}
	if _, err := Parse(context.Background(), options); err == nil || !strings.Contains(err.Error(), mailman3TemplateMapFile) {
		t.Fatalf("unmapped Mailman 3 template error = %v", err)
	}
	options.SkipErrors = true
	plan, err := Parse(context.Background(), options)
	if err != nil || plan.Skipped != 1 || len(plan.Errors) != 1 || plan.Groups[0].WelcomeTemplate != nil {
		t.Fatalf("skip unmapped template plan = %+v, %v", plan, err)
	}
}

func TestParseMailman3InheritsDomainAndSiteTemplates(t *testing.T) {
	root := t.TempDir()
	database, err := sql.Open("sqlite", filepath.Join(root, "mailman.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`CREATE TABLE mailinglist (list_id TEXT, mail_host TEXT, list_name TEXT, display_name TEXT, description TEXT)`,
		`CREATE TABLE member (mailinglist_id TEXT, address_id TEXT, delivery_mode TEXT)`,
		`CREATE TABLE address (address_id TEXT, email TEXT)`,
		`CREATE TABLE template (id INTEGER, name TEXT, context TEXT, uri TEXT, username TEXT, password TEXT)`,
		`INSERT INTO mailinglist VALUES ('announce-id', 'lists.example.test', 'announce', 'Announcements', 'List')`,
		`INSERT INTO mailinglist VALUES ('discussion-id', 'lists.example.test', 'discussion', 'Discussion', 'List')`,
		`INSERT INTO mailinglist VALUES ('general-id', 'other.example.test', 'general', 'General', 'List')`,
		`INSERT INTO template VALUES (1, 'list:user:notice:welcome', 'announce-id', 'https://templates.example.test/list-welcome.txt', '', '')`,
		`INSERT INTO template VALUES (2, 'list:user:notice:welcome', 'lists.example.test', 'https://templates.example.test/domain-welcome.txt', '', '')`,
		`INSERT INTO template VALUES (3, 'list:user:notice:goodbye', 'lists.example.test', 'https://templates.example.test/domain-goodbye.txt', '', '')`,
		`INSERT INTO template VALUES (4, 'list:user:notice:welcome', NULL, 'https://templates.example.test/site-welcome.txt', '', '')`,
		`INSERT INTO template VALUES (5, 'list:user:notice:goodbye', NULL, 'https://templates.example.test/site-goodbye.txt', '', '')`,
	} {
		if _, err := database.Exec(statement); err != nil {
			t.Fatalf("create Mailman 3 inheritance fixture: %v", err)
		}
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	bodies := map[string]string{
		"list-welcome.txt":   "List welcome\n",
		"domain-welcome.txt": "Domain welcome\n",
		"domain-goodbye.txt": "Domain goodbye\n",
		"site-welcome.txt":   "Site welcome\n",
		"site-goodbye.txt":   "Site goodbye\n",
	}
	for name, body := range bodies {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	uris := []struct {
		scope, context, name, uri, file string
	}{
		{"list", "announce-id", "list:user:notice:welcome", "https://templates.example.test/list-welcome.txt", "list-welcome.txt"},
		{"domain", "lists.example.test", "list:user:notice:welcome", "https://templates.example.test/domain-welcome.txt", "domain-welcome.txt"},
		{"domain", "lists.example.test", "list:user:notice:goodbye", "https://templates.example.test/domain-goodbye.txt", "domain-goodbye.txt"},
		{"site", "", "list:user:notice:welcome", "https://templates.example.test/site-welcome.txt", "site-welcome.txt"},
		{"site", "", "list:user:notice:goodbye", "https://templates.example.test/site-goodbye.txt", "site-goodbye.txt"},
	}
	manifest := `{"templates":[`
	for index, item := range uris {
		if index > 0 {
			manifest += ","
		}
		manifest += `{"scope":"` + item.scope + `","context":"` + item.context + `","name":"` + item.name + `","uri_sha256":"` + mailman3TemplateURIHash(item.uri) + `","file":"` + item.file + `"}`
	}
	manifest += "]}"
	if err := os.WriteFile(filepath.Join(root, mailman3TemplateMapFile), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	plan, err := Parse(context.Background(), Options{Format: FormatMailman3, SourceRoot: root, DatabaseDSN: "mailman.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]Group, len(plan.Groups))
	for _, group := range plan.Groups {
		got[group.Name] = group
	}
	for groupName, expected := range map[string][2]string{
		"announce":   {"List welcome\n", "Domain goodbye\n"},
		"discussion": {"Domain welcome\n", "Domain goodbye\n"},
		"general":    {"Site welcome\n", "Site goodbye\n"},
	} {
		group := got[groupName]
		if group.WelcomeTemplate == nil || group.GoodbyeTemplate == nil || *group.WelcomeTemplate != expected[0] || *group.GoodbyeTemplate != expected[1] {
			t.Errorf("%s inherited templates = welcome %v, goodbye %v; want %q and %q", groupName, group.WelcomeTemplate, group.GoodbyeTemplate, expected[0], expected[1])
		}
	}
}

func TestParseMailman3RejectsGroupNameCollisionsAcrossDomains(t *testing.T) {
	root := t.TempDir()
	database, err := sql.Open("sqlite", filepath.Join(root, "mailman.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`CREATE TABLE mailinglist (list_id TEXT, mail_host TEXT, list_name TEXT, display_name TEXT, description TEXT)`,
		`CREATE TABLE member (mailinglist_id TEXT, address_id TEXT, delivery_mode TEXT)`,
		`CREATE TABLE address (address_id TEXT, email TEXT)`,
		`INSERT INTO mailinglist VALUES ('announce-a', 'lists.example.test', 'announcements', 'Announcements', 'List')`,
		`INSERT INTO mailinglist VALUES ('announce-b', 'lists.other.test', 'announcements', 'Announcements', 'List')`,
	} {
		if _, err := database.Exec(statement); err != nil {
			t.Fatalf("create Mailman 3 name-collision fixture: %v", err)
		}
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(context.Background(), Options{Format: FormatMailman3, SourceRoot: root, DatabaseDSN: "mailman.sqlite"}); err == nil || !strings.Contains(err.Error(), "both map to newsgroup") {
		t.Fatalf("Mailman 3 group-name collision error = %v", err)
	}
}

func TestParseMailman3RequiresValidDatabaseSchema(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "empty.sqlite"), []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(context.Background(), Options{Format: FormatMailman3, SourceRoot: root, DatabaseDSN: "empty.sqlite"}); err == nil {
		t.Fatal("invalid Mailman 3 database was accepted")
	}
	if _, err := Parse(context.Background(), Options{Format: FormatMailman3, SourceRoot: root, DatabaseDSN: ""}); err == nil {
		t.Fatal("empty Mailman 3 DSN was accepted")
	}
}
