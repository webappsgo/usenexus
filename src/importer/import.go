package importer

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

const (
	MaxSourceBytes               int64 = 1 << 30
	MaxArticleBytes                    = 1 << 20
	MaxMailman3TemplateBodyBytes       = 256 << 10
	MaxMailman3TemplateMapBytes        = 1 << 20
	MaxRecords                         = 1_000_000
)

var validGroup = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+_-]*(\.[A-Za-z0-9][A-Za-z0-9+_-]*)*$`)
var validMessageID = regexp.MustCompile(`^<[A-Za-z0-9!#$%&'*+\-/=?^_` + "`" + `{|}~.]+@[A-Za-z0-9.-]+>$`)

type Format string

const (
	FormatINN      Format = "inn"
	FormatMailman2 Format = "mailman2"
	FormatMailman3 Format = "mailman3"
	FormatMbox     Format = "mbox"
)

type Options struct {
	Format          Format
	SourceRoot      string
	SpoolDir        string
	ActiveFile      string
	NewsgroupsFile  string
	PeerConfigFile  string
	ListsDir        string
	List            string
	SkipArchives    bool
	MboxFile        string
	ArticleSpoolDir string
	DatabaseDSN     string
	Group           string
	CreateGroup     bool
	GroupFilter     string
	DryRun          bool
	SkipErrors      bool
	MaxFileBytes    int64
	MaxTotalBytes   int64
	MaxFiles        int
}

type Group struct {
	Name                 string   `json:"name"`
	Description          string   `json:"description"`
	High                 int64    `json:"high"`
	Low                  int64    `json:"low"`
	Posting              string   `json:"posting"`
	Visibility           string   `json:"visibility"`
	Moderated            bool     `json:"moderated"`
	ReplyTo              string   `json:"reply_to"`
	RetentionDays        int      `json:"retention_days"`
	MaxMessageBytes      int64    `json:"max_message_bytes"`
	AllowedMIMETypes     []string `json:"allowed_mime_types"`
	WelcomeTemplate      *string  `json:"welcome_template"`
	GoodbyeTemplate      *string  `json:"goodbye_template"`
	AutoresponseTemplate *string  `json:"autoresponse_template"`
	AnnouncementOnly     bool     `json:"announcement_only"`
	HeaderPrefix         string   `json:"header_prefix"`
	FooterText           string   `json:"footer_text"`
}

type Member struct {
	Group        string `json:"group"`
	Email        string `json:"email"`
	DeliveryMode string `json:"delivery_mode"`
}

type Article struct {
	Group     string    `json:"group"`
	MessageID string    `json:"message_id"`
	Subject   string    `json:"subject"`
	From      string    `json:"from"`
	Date      time.Time `json:"date"`
	Raw       []byte    `json:"-"`
}

type Peer struct {
	Name      string `json:"name"`
	Hostname  string `json:"hostname"`
	Port      int    `json:"port"`
	TLS       bool   `json:"tls"`
	Direction string `json:"direction"`
	Wildmat   string `json:"wildmat"`
}

type Plan struct {
	Groups           []Group   `json:"groups"`
	Members          []Member  `json:"members"`
	Articles         []Article `json:"articles"`
	Peers            []Peer    `json:"peers,omitempty"`
	Skipped          int       `json:"skipped"`
	ImportedGroups   int       `json:"imported_groups"`
	ImportedMembers  int       `json:"imported_members"`
	ImportedArticles int       `json:"imported_articles"`
	ImportedPeers    int       `json:"imported_peers"`
	Duplicates       int       `json:"duplicates"`
	Errors           []string  `json:"errors,omitempty"`
	Warnings         []string  `json:"warnings,omitempty"`
	DryRun           bool      `json:"dry_run"`
}

// Repository commits import records idempotently. Implementations must key
// articles by Message-ID and members by normalized email plus group.
type Repository interface {
	ImportGroup(context.Context, Group) (bool, error)
	ImportMember(context.Context, Member) (bool, error)
	ImportArticle(context.Context, Article, string) (bool, error)
}

type PeerRepository interface {
	ImportPeer(context.Context, Peer) (bool, error)
}

// Run parses the selected source and, unless DryRun is set, applies each valid
// record through the supplied idempotent repository.
func Run(ctx context.Context, options Options, repository Repository) (Plan, error) {
	plan, err := Parse(ctx, options)
	if err != nil {
		return Plan{}, err
	}
	plan.DryRun = options.DryRun
	if options.DryRun {
		return plan, nil
	}
	if repository == nil {
		return Plan{}, errors.New("import repository is unavailable")
	}
	for _, group := range plan.Groups {
		imported, err := repository.ImportGroup(ctx, group)
		if err != nil {
			if !options.SkipErrors {
				return plan, fmt.Errorf("import group %s: %w", group.Name, err)
			}
			plan.Skipped++
			appendPlanError(&plan, "group "+group.Name+": "+err.Error())
		} else if imported {
			plan.ImportedGroups++
		} else {
			plan.Duplicates++
		}
	}
	for _, member := range plan.Members {
		imported, err := repository.ImportMember(ctx, member)
		if err != nil {
			if !options.SkipErrors {
				return plan, fmt.Errorf("import member %s: %w", member.Email, err)
			}
			plan.Skipped++
			appendPlanError(&plan, "member "+member.Email+": "+err.Error())
		} else if imported {
			plan.ImportedMembers++
		} else {
			plan.Duplicates++
		}
	}
	if len(plan.Peers) > 0 {
		peerRepository, ok := repository.(PeerRepository)
		if !ok {
			return plan, errors.New("import repository does not support peer definitions")
		}
		for _, peer := range plan.Peers {
			imported, err := peerRepository.ImportPeer(ctx, peer)
			if err != nil {
				if !options.SkipErrors {
					return plan, fmt.Errorf("import peer %s: %w", peer.Name, err)
				}
				plan.Skipped++
				appendPlanError(&plan, "peer "+peer.Name+": "+err.Error())
			} else if imported {
				plan.ImportedPeers++
			} else {
				plan.Duplicates++
			}
		}
	}
	for _, article := range plan.Articles {
		if options.ArticleSpoolDir == "" {
			return plan, errors.New("article spool directory is required for import")
		}
		imported, err := repository.ImportArticle(ctx, article, options.ArticleSpoolDir)
		if err != nil {
			if !options.SkipErrors {
				return plan, fmt.Errorf("import article %s: %w", article.MessageID, err)
			}
			plan.Skipped++
			appendPlanError(&plan, "article "+article.MessageID+": "+err.Error())
		} else if imported {
			plan.ImportedArticles++
		} else {
			plan.Duplicates++
		}
	}
	return plan, nil
}

func appendPlanError(plan *Plan, message string) {
	if len(plan.Errors) < 100 {
		plan.Errors = append(plan.Errors, message)
	}
}

func appendPlanWarning(plan *Plan, message string) {
	if len(plan.Warnings) < 100 {
		plan.Warnings = append(plan.Warnings, message)
	}
}

func Parse(ctx context.Context, options Options) (Plan, error) {
	if options.Format != FormatINN && options.Format != FormatMailman2 && options.Format != FormatMailman3 && options.Format != FormatMbox {
		return Plan{}, errors.New("format must be inn, mailman2, mailman3, or mbox")
	}
	if options.SourceRoot == "" {
		return Plan{}, errors.New("source root is required")
	}
	root, err := filepath.Abs(options.SourceRoot)
	if err != nil {
		return Plan{}, fmt.Errorf("resolve import source: %w", err)
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return Plan{}, fmt.Errorf("resolve import source: %w", err)
	}
	options.SourceRoot = root
	if err := validateSourceLimits(root, options.MaxFileBytes, options.MaxTotalBytes, options.MaxFiles); err != nil {
		return Plan{}, err
	}
	plan := Plan{}
	switch options.Format {
	case FormatMbox:
		if !validGroup.MatchString(options.Group) {
			return Plan{}, errors.New("target group name is invalid")
		}
		if options.CreateGroup {
			plan.Groups = append(plan.Groups, Group{Name: options.Group, Visibility: "public", Posting: "open"})
		}
		file, err := openBounded(root, options.MboxFile)
		if err != nil {
			return Plan{}, err
		}
		plan.Articles, plan.Skipped, plan.Errors, err = ParseMbox(ctx, file, options.Group, options.SkipErrors)
		if closeErr := file.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close import source: %w", closeErr))
		}
		if err != nil {
			return Plan{}, err
		}
	case FormatINN:
		plan, err = parseINN(ctx, options)
	case FormatMailman2:
		plan, err = parseMailman2(ctx, options)
	case FormatMailman3:
		plan, err = parseMailman3(ctx, options)
	}
	if err != nil {
		return Plan{}, err
	}
	if len(plan.Groups)+len(plan.Members)+len(plan.Articles)+len(plan.Peers) > MaxRecords {
		return Plan{}, fmt.Errorf("import exceeds %d records", MaxRecords)
	}
	return plan, nil
}

func validateSourceLimits(root string, maxFileBytes, maxTotalBytes int64, maxFiles int) error {
	if maxFileBytes <= 0 {
		maxFileBytes = MaxSourceBytes
	}
	if maxTotalBytes <= 0 {
		maxTotalBytes = 4 * MaxSourceBytes
	}
	if maxFiles <= 0 {
		maxFiles = MaxRecords
	}
	count := 0
	var total int64
	err := filepath.WalkDir(root, func(filename string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return errors.New("import source contains a symbolic link")
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("import source contains a non-regular file")
		}
		count++
		if count > maxFiles {
			return fmt.Errorf("import source exceeds the configured file count limit of %d", maxFiles)
		}
		if info.Size() > maxFileBytes {
			return fmt.Errorf("import source file exceeds the configured size limit of %d bytes", maxFileBytes)
		}
		if info.Size() > maxTotalBytes-total {
			return fmt.Errorf("import source exceeds the configured expanded size limit of %d bytes", maxTotalBytes)
		}
		total += info.Size()
		return nil
	})
	if err != nil {
		return fmt.Errorf("validate import source limits: %w", err)
	}
	return nil
}

func openBounded(root, relative string) (*os.File, error) {
	if relative == "" || !fsSafeRelative(relative) {
		return nil, errors.New("source path must be a relative path within the selected import root")
	}
	full := filepath.Join(root, filepath.FromSlash(relative))
	resolved, err := filepath.EvalSymlinks(full)
	if err != nil {
		return nil, fmt.Errorf("resolve import source file: %w", err)
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, errors.New("source file resolves outside the selected import root")
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return nil, fmt.Errorf("inspect import source: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > MaxSourceBytes {
		return nil, fmt.Errorf("import source must be a regular file no larger than %d bytes", MaxSourceBytes)
	}
	file, err := os.Open(resolved)
	if err != nil {
		return nil, fmt.Errorf("open import source: %w", err)
	}
	return file, nil
}

func fsSafeRelative(value string) bool {
	clean := path.Clean(strings.ReplaceAll(value, `\`, "/"))
	return !path.IsAbs(clean) && clean != "." && clean != ".." && !strings.HasPrefix(clean, "../") && clean == strings.ReplaceAll(value, `\`, "/")
}

func decodePickleString(value string) (string, error) {
	if len(value) < 2 || value[0] != value[len(value)-1] || value[0] != '\'' && value[0] != '"' {
		return "", errors.New("pickle string is not quoted")
	}
	inner := value[1 : len(value)-1]
	if value[0] == '\'' {
		inner = strings.ReplaceAll(inner, `\'`, `'`)
		inner = strings.ReplaceAll(inner, `"`, `\"`)
	}
	return strconv.Unquote(`"` + inner + `"`)
}

// ParseMbox reads RFC 4155 mbox records, unescapes mboxrd body lines, checks
// article headers, and assigns each message to the requested target group.
func ParseMbox(ctx context.Context, source io.Reader, group string, skipErrors bool) ([]Article, int, []string, error) {
	if !validGroup.MatchString(group) {
		return nil, 0, nil, errors.New("target group name is invalid")
	}
	reader := bufio.NewReaderSize(io.LimitReader(source, MaxSourceBytes+1), 64*1024)
	var messages [][]byte
	var current bytes.Buffer
	var total int64
	lineNumber := 0
	for {
		select {
		case <-ctx.Done():
			return nil, 0, nil, ctx.Err()
		default:
		}
		line, err := reader.ReadBytes('\n')
		total += int64(len(line))
		if total > MaxSourceBytes {
			return nil, 0, nil, fmt.Errorf("mbox exceeds %d bytes", MaxSourceBytes)
		}
		lineNumber++
		if len(line) > MaxArticleBytes {
			return nil, 0, nil, fmt.Errorf("mbox line %d exceeds the article size limit", lineNumber)
		}
		if bytes.HasPrefix(line, []byte("From ")) {
			if current.Len() != 0 {
				if len(messages) >= MaxRecords {
					return nil, 0, nil, fmt.Errorf("mbox exceeds %d records", MaxRecords)
				}
				messages = append(messages, bytes.Clone(current.Bytes()))
				current.Reset()
			}
		} else if len(line) != 0 {
			line = unescapeMboxLine(line)
			if current.Len()+len(line) > MaxArticleBytes {
				return nil, 0, nil, fmt.Errorf("mbox article exceeds %d bytes", MaxArticleBytes)
			}
			current.Write(line)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, 0, nil, fmt.Errorf("read mbox: %w", err)
		}
	}
	if current.Len() != 0 {
		if len(messages) >= MaxRecords {
			return nil, 0, nil, fmt.Errorf("mbox exceeds %d records", MaxRecords)
		}
		messages = append(messages, bytes.Clone(current.Bytes()))
	}
	if len(messages) == 0 {
		return nil, 0, nil, errors.New("mbox contains no messages")
	}
	articles := make([]Article, 0, len(messages))
	var skipped int
	var problems []string
	for index, raw := range messages {
		article, err := normalizeArticle(raw, group)
		if err != nil {
			if !skipErrors {
				return nil, skipped, problems, fmt.Errorf("mbox message %d: %w", index+1, err)
			}
			skipped++
			if len(problems) < 100 {
				problems = append(problems, fmt.Sprintf("mbox message %d: %v", index+1, err))
			}
			continue
		}
		if len(articles) >= MaxRecords {
			return nil, skipped, problems, fmt.Errorf("mbox exceeds %d records", MaxRecords)
		}
		articles = append(articles, article)
	}
	if len(articles) == 0 {
		return nil, skipped, problems, errors.New("mbox contains no importable articles")
	}
	return articles, skipped, problems, nil
}

func unescapeMboxLine(line []byte) []byte {
	for index := 0; index < len(line) && line[index] == '>'; index++ {
		if bytes.HasPrefix(line[index+1:], []byte("From ")) {
			return bytes.Clone(line[1:])
		}
	}
	return line
}

func normalizeArticle(raw []byte, group string) (Article, error) {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return Article{}, fmt.Errorf("invalid RFC 5322 message: %w", err)
	}
	messageID := strings.TrimSpace(message.Header.Get("Message-Id"))
	from := strings.TrimSpace(message.Header.Get("From"))
	if messageID == "" || from == "" || strings.TrimSpace(message.Header.Get("Subject")) == "" {
		return Article{}, errors.New("message requires Message-ID, From, and Subject headers")
	}
	if _, err := mail.ParseAddress(from); err != nil {
		return Article{}, errors.New("message From header is invalid")
	}
	if !validMessageID.MatchString(messageID) {
		return Article{}, errors.New("message Message-ID is invalid")
	}
	if date := message.Header.Get("Date"); date != "" {
		if _, err := mail.ParseDate(date); err != nil {
			return Article{}, errors.New("message Date header is invalid")
		}
	}
	raw, err = setHeader(raw, "Newsgroups", group)
	if err != nil {
		return Article{}, err
	}
	message, err = mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return Article{}, fmt.Errorf("normalize Newsgroups: %w", err)
	}
	date := time.Now().UTC()
	if value := message.Header.Get("Date"); value != "" {
		parsed, err := mail.ParseDate(value)
		if err != nil {
			return Article{}, errors.New("message Date header is invalid")
		}
		date = parsed.UTC()
	}
	if len(raw) > MaxArticleBytes {
		return Article{}, fmt.Errorf("article exceeds %d bytes", MaxArticleBytes)
	}
	return Article{Group: group, MessageID: messageID, Subject: strings.TrimSpace(message.Header.Get("Subject")), From: from, Date: date, Raw: bytes.Clone(raw)}, nil
}

func setHeader(raw []byte, name, value string) ([]byte, error) {
	separator := []byte("\r\n\r\n")
	newline := []byte("\r\n")
	index := bytes.Index(raw, separator)
	if index < 0 {
		separator = []byte("\n\n")
		newline = []byte("\n")
		index = bytes.Index(raw, separator)
	}
	if index < 0 {
		return nil, errors.New("message headers are not terminated")
	}
	if bytes.ContainsAny(raw[:index], "\x00") {
		return nil, errors.New("message headers contain a NUL byte")
	}
	lines := bytes.Split(raw[:index], newline)
	updatedHeaders := make([][]byte, 0, len(lines)+1)
	replaced := false
	skipContinuations := false
	for _, line := range lines {
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
			if skipContinuations {
				continue
			}
			updatedHeaders = append(updatedHeaders, line)
			continue
		}
		skipContinuations = false
		field, _, hasValue := bytes.Cut(line, []byte(":"))
		if hasValue && strings.EqualFold(string(field), name) {
			if !replaced {
				updatedHeaders = append(updatedHeaders, []byte(name+": "+value))
				replaced = true
			}
			skipContinuations = true
			continue
		}
		updatedHeaders = append(updatedHeaders, line)
	}
	if !replaced {
		updatedHeaders = append(updatedHeaders, []byte(name+": "+value))
	}
	updated := bytes.Join(updatedHeaders, newline)
	updated = append(updated, raw[index:]...)
	return updated, nil
}

func parseActive(reader io.Reader) ([]Group, error) {
	scanner := bufio.NewScanner(io.LimitReader(reader, MaxSourceBytes+1))
	scanner.Buffer(make([]byte, 4096), 1<<20)
	groups := make([]Group, 0)
	seen := make(map[string]struct{})
	for line := 1; scanner.Scan(); line++ {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if len(fields) < 4 || !validGroup.MatchString(fields[0]) {
			return nil, fmt.Errorf("active file line %d is malformed", line)
		}
		high, err1 := strconv.ParseInt(fields[1], 10, 64)
		low, err2 := strconv.ParseInt(fields[2], 10, 64)
		if err1 != nil || err2 != nil || high < 0 || low < 0 || low > high+1 {
			return nil, fmt.Errorf("active file line %d has invalid water marks", line)
		}
		if _, exists := seen[fields[0]]; exists {
			return nil, fmt.Errorf("active file repeats group %q", fields[0])
		}
		if len(groups) >= MaxRecords {
			return nil, fmt.Errorf("active file exceeds %d groups", MaxRecords)
		}
		seen[fields[0]] = struct{}{}
		if fields[3] == "x" {
			continue
		}
		groups = append(groups, Group{Name: fields[0], Visibility: "public", Posting: "open", High: high, Low: low})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read active file: %w", err)
	}
	return groups, nil
}

func parseNewsgroups(reader io.Reader) (map[string]string, error) {
	scanner := bufio.NewScanner(io.LimitReader(reader, MaxSourceBytes+1))
	scanner.Buffer(make([]byte, 4096), 1<<20)
	result := make(map[string]string)
	for line := 1; scanner.Scan(); line++ {
		value := strings.TrimSpace(scanner.Text())
		if value == "" || strings.HasPrefix(value, "#") {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) < 2 || !validGroup.MatchString(fields[0]) {
			return nil, fmt.Errorf("newsgroups file line %d is malformed", line)
		}
		if len(result) >= MaxRecords {
			return nil, fmt.Errorf("newsgroups file exceeds %d groups", MaxRecords)
		}
		result[fields[0]] = strings.TrimSpace(strings.TrimPrefix(value, fields[0]))
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read newsgroups file: %w", err)
	}
	return result, nil
}

func sortPlan(plan *Plan) {
	sort.Slice(plan.Groups, func(i, j int) bool { return plan.Groups[i].Name < plan.Groups[j].Name })
	sort.Slice(plan.Members, func(i, j int) bool {
		if plan.Members[i].Group == plan.Members[j].Group {
			return strings.ToLower(plan.Members[i].Email) < strings.ToLower(plan.Members[j].Email)
		}
		return plan.Members[i].Group < plan.Members[j].Group
	})
	sort.Slice(plan.Articles, func(i, j int) bool {
		if plan.Articles[i].Group == plan.Articles[j].Group {
			return plan.Articles[i].MessageID < plan.Articles[j].MessageID
		}
		return plan.Articles[i].Group < plan.Articles[j].Group
	})
}

func openSQLReadOnly(ctx context.Context, dsn, sourceRoot string) (*sql.DB, error) {
	if dsn == "" || len(dsn) > 4096 {
		return nil, errors.New("mailman 3 database DSN is required and must be at most 4096 characters")
	}
	driver := "pgx"
	sqliteDSN := strings.HasPrefix(strings.ToLower(dsn), "sqlite:") || !strings.Contains(dsn, "://") && (strings.HasSuffix(strings.ToLower(dsn), ".db") || strings.HasSuffix(strings.ToLower(dsn), ".sqlite"))
	if sqliteDSN {
		driver = "sqlite"
		dsn = strings.TrimPrefix(dsn, "sqlite:")
		if strings.Contains(dsn, "?") || strings.Contains(dsn, "#") {
			return nil, errors.New("mailman 3 SQLite DSN must name a database file without URI options")
		}
		if !filepath.IsAbs(dsn) {
			if !fsSafeRelative(dsn) {
				return nil, errors.New("mailman 3 SQLite database path must be relative to the import root")
			}
			dsn = filepath.Join(sourceRoot, filepath.FromSlash(dsn))
		}
		resolved, err := filepath.EvalSymlinks(dsn)
		if err != nil {
			return nil, fmt.Errorf("resolve mailman 3 SQLite database: %w", err)
		}
		if !withinDirectory(sourceRoot, resolved) {
			return nil, errors.New("mailman 3 SQLite database resolves outside the import root")
		}
		dsn = resolved
		dsn += "?mode=ro"
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, fmt.Errorf("open Mailman 3 database: %w", err)
	}
	db.SetMaxOpenConns(2)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("connect to Mailman 3 database: %w", err)
	}
	return db, nil
}
