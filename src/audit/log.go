package audit

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const zeroHash = "0000000000000000000000000000000000000000000000000000000000000000"

var errMalformedAnchor = errors.New("audit anchor is malformed")

var emailPattern = regexp.MustCompile(`[A-Za-z0-9.!#$%&'*+/=?^_` + "`" + `{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+`)
var tokenIDPattern = regexp.MustCompile(`(?i)\b(?:token|sess|session|recovery|usr|adm)_[A-Za-z0-9_-]{8,}`)
var creditCardPattern = regexp.MustCompile(`(?:[0-9][ -]?){13,19}`)

type Actor struct {
	Type      string `json:"type"`
	ID        string `json:"id,omitempty"`
	IP        string `json:"ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
}

type Entry struct {
	ID       string         `json:"id"`
	Time     string         `json:"time"`
	Event    string         `json:"event"`
	Category string         `json:"category"`
	Severity string         `json:"severity"`
	Actor    Actor          `json:"actor"`
	Target   map[string]any `json:"target,omitempty"`
	Details  map[string]any `json:"details,omitempty"`
	Result   string         `json:"result"`
	NodeID   string         `json:"node_id,omitempty"`
	Reason   string         `json:"reason,omitempty"`
	Source   string         `json:"source,omitempty"`
	Prev     string         `json:"prev"`
}

type MirrorFunc func(context.Context, Entry) error

type Options struct {
	Filename         string
	Secrets          []string
	Group            string
	SystemMode       bool
	Rotate           string
	Keep             string
	Compress         bool
	Enabled          bool
	MaskUsernames    bool
	IncludeUserAgent bool
	Events           map[string]bool
}

func DefaultOptions() Options {
	return Options{Filename: "audit.log", Rotate: "daily", Keep: "none", Enabled: true, IncludeUserAgent: true, Events: map[string]bool{"authentication": true, "configuration": true, "security": true, "tokens": true, "users": true, "backup": true, "server": true, "cluster": true, "token_usage": false}}
}

type IntegrityIssue struct {
	File   string
	Line   int
	Reason string
}

type Writer struct {
	mu              sync.Mutex
	dir             string
	path            string
	anchor          string
	file            *os.File
	prev            string
	firstPrev       string
	date            string
	mirror          MirrorFunc
	notify          func(IntegrityIssue)
	lockFile        *os.File
	startupIssue    *IntegrityIssue
	pendingToRemove bool
	options         Options
	fileMode        os.FileMode
	groupID         int
	disabled        bool
	startupReported bool
}

type verification struct {
	lastHash string
	lines    int
	issue    *IntegrityIssue
	reported bool
	reports  []chainReport
}

type chainReport struct {
	eventLine int
	issueLine int
	reason    string
}

func Open(dir string, mirror MirrorFunc, notify func(IntegrityIssue)) (*Writer, error) {
	return OpenWithOptions(dir, DefaultOptions(), mirror, notify)
}

func OpenWithOptions(dir string, options Options, mirror MirrorFunc, notify func(IntegrityIssue)) (*Writer, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("audit log directory is required")
	}
	if !options.Enabled {
		return &Writer{disabled: true, options: options}, nil
	}
	logMode, fileMode, groupID := auditPermissions(dir, options.SystemMode, options.Group)
	if err := os.MkdirAll(dir, logMode); err != nil {
		return nil, fmt.Errorf("create audit log directory: %w", err)
	}
	if err := os.Chmod(dir, logMode); err != nil {
		return nil, fmt.Errorf("set audit log directory permissions: %w", err)
	}
	if groupID >= 0 {
		if err := applyGroup(dir, groupID); err != nil {
			log.Printf("WARN audit log group could not be applied; using private permissions: %v", err)
			logMode, fileMode, groupID = 0755, 0600, -1
			if !options.SystemMode {
				logMode = 0700
			}
			if chmodErr := os.Chmod(dir, logMode); chmodErr != nil {
				return nil, fmt.Errorf("secure audit log directory after group failure: %w", chmodErr)
			}
		} else if err := os.Chmod(dir, logMode); err != nil {
			return nil, fmt.Errorf("set audit log directory permissions after group ownership: %w", err)
		}
	}
	lockFile, err := lockAuditFile(filepath.Join(dir, "audit.lock"))
	if err != nil {
		return nil, fmt.Errorf("lock audit log: %w", err)
	}
	opened := false
	defer func() {
		if !opened {
			_ = unlockAuditFile(lockFile)
		}
	}()
	if options.Filename == "" {
		options.Filename = "audit.log"
	}
	if options.Rotate == "" {
		options.Rotate = "daily"
	}
	if options.Keep == "" {
		options.Keep = "none"
	}
	if options.Events == nil {
		options.Events = DefaultOptions().Events
	}
	if options.Filename == "." || options.Filename == ".." || filepath.Base(options.Filename) != options.Filename || strings.ContainsAny(options.Filename, `/\\`) {
		return nil, errors.New("audit filename must be a file name inside the log directory")
	}
	w := &Writer{dir: dir, path: filepath.Join(dir, options.Filename), anchor: filepath.Join(dir, "audit.anchor"), mirror: mirror, notify: notify, lockFile: lockFile, options: options, fileMode: fileMode, groupID: groupID}
	if info, err := os.Lstat(w.path); err == nil && !info.Mode().IsRegular() {
		return nil, errors.New("audit log path is not a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := w.recoverPending(); err != nil {
		return nil, err
	}
	anchor, exists, err := readAnchor(w.anchor)
	var anchorIssue *IntegrityIssue
	if errors.Is(err, errMalformedAnchor) {
		anchor = firstPrev(w.path)
		if anchor == "" {
			anchor = zeroHash
		}
		exists = true
		anchorIssue = &IntegrityIssue{File: filepath.Base(w.path), Line: 1, Reason: "anchor_mismatch"}
	} else if err != nil {
		return nil, err
	}
	if !exists {
		anchor = zeroHash
	}
	verified, err := verify(w.path, anchor)
	if errors.Is(err, os.ErrNotExist) {
		verified = verification{lastHash: anchor}
	} else if err != nil {
		return nil, fmt.Errorf("verify audit log: %w", err)
	}
	if anchorIssue != nil {
		verified.issue = anchorIssue
	} else if verified.issue != nil && verified.issue.Line == 1 && (verified.issue.Reason == "chain_mismatch" || verified.issue.Reason == "anchor_mismatch") {
		if exists {
			verified.issue.Reason = "anchor_mismatch"
		} else {
			verified.issue.Reason = "anchor_missing"
		}
	}
	if verified.issue != nil {
		verified.issue.File = filepath.Base(w.path)
		verified.reported = issueReported(verified, *verified.issue)
	}
	w.prev, w.firstPrev = verified.lastHash, anchor
	w.date = latestDate(w.path)
	if w.date == "" {
		w.date = time.Now().UTC().Format("2006-01-02")
	}
	w.file, err = os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, fileMode)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	if groupID >= 0 {
		if err = applyGroup(w.path, groupID); err != nil {
			log.Printf("WARN audit log file group could not be applied; using private permissions: %v", err)
			groupID, fileMode, logMode = -1, 0600, 0755
			if !options.SystemMode {
				logMode = 0700
			}
			if chmodErr := os.Chmod(dir, logMode); chmodErr != nil {
				_ = w.file.Close()
				return nil, fmt.Errorf("secure audit log directory after group failure: %w", chmodErr)
			}
		}
	}
	if err = w.file.Chmod(fileMode); err != nil {
		_ = w.file.Close()
		return nil, fmt.Errorf("set audit log permissions: %w", err)
	}
	w.fileMode, w.groupID = fileMode, groupID
	issue := verified.issue
	reported := verified.reported
	if issue == nil {
		issue = w.startupIssue
		reported = w.startupReported
	}
	if issue != nil && !reported {
		if err := w.appendIssue(*issue); err != nil {
			_ = w.Close()
			return nil, err
		}
		if notify != nil {
			notify(*issue)
		}
	} else if !exists && verified.lines == 0 && notify != nil {
		notify(IntegrityIssue{File: filepath.Base(w.path), Reason: "chain_initialized_or_reset"})
	}
	if w.pendingToRemove {
		if err := os.Remove(w.path + ".pending"); err != nil && !errors.Is(err, os.ErrNotExist) {
			_ = w.Close()
			return nil, fmt.Errorf("remove invalid pending audit rotation: %w", err)
		}
	}
	opened = true
	return w, nil
}

func applyGroup(path string, groupID int) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	systemInfo := reflect.ValueOf(info.Sys())
	if systemInfo.IsValid() && systemInfo.Kind() == reflect.Pointer {
		systemInfo = systemInfo.Elem()
	}
	if systemInfo.IsValid() && systemInfo.Kind() == reflect.Struct {
		group := systemInfo.FieldByName("Gid")
		if group.IsValid() && group.CanUint() && group.Uint() == uint64(groupID) {
			return nil
		}
	}
	return os.Chown(path, -1, groupID)
}

func auditPermissions(directory string, systemMode bool, groupName string) (os.FileMode, os.FileMode, int) {
	privateDirectory := os.FileMode(0700)
	if systemMode {
		privateDirectory = 0755
	}
	if !systemMode {
		if strings.TrimSpace(groupName) != "" {
			log.Printf("WARN server.logs.audit.group is ignored in user mode")
		}
		return privateDirectory, 0600, -1
	}
	groupName = strings.TrimSpace(groupName)
	if groupName == "" {
		return privateDirectory, 0600, -1
	}
	group, err := user.LookupGroup(groupName)
	if err != nil {
		log.Printf("WARN configured audit log group %q does not exist; using private permissions", groupName)
		return privateDirectory, 0600, -1
	}
	var groupID int
	if _, err := fmt.Sscanf(group.Gid, "%d", &groupID); err != nil || groupID < 0 {
		log.Printf("WARN configured audit log group %q is invalid; using private permissions", groupName)
		return privateDirectory, 0600, -1
	}
	return 0750 | os.ModeSetgid, 0640, groupID
}

func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	var closeErr error
	if w.file != nil {
		if err := w.file.Sync(); err != nil {
			closeErr = fmt.Errorf("sync audit log: %w", err)
		}
		if err := w.file.Close(); closeErr == nil && err != nil {
			closeErr = fmt.Errorf("close audit log: %w", err)
		}
		w.file = nil
	}
	if w.lockFile != nil {
		if err := unlockAuditFile(w.lockFile); closeErr == nil && err != nil {
			closeErr = fmt.Errorf("unlock audit log: %w", err)
		}
		w.lockFile = nil
	}
	return closeErr
}

func (w *Writer) recoverPending() error {
	pending := w.path + ".pending"
	info, statErr := os.Lstat(pending)
	if errors.Is(statErr, os.ErrNotExist) {
		return nil
	} else if statErr != nil {
		return fmt.Errorf("inspect pending audit rotation: %w", statErr)
	}
	if !info.Mode().IsRegular() {
		return errors.New("pending audit log is not a regular file")
	}
	if activeInfo, err := os.Lstat(w.path); err == nil && activeInfo.Mode().IsRegular() {
		anchor, exists, anchorErr := readAnchor(w.anchor)
		if errors.Is(anchorErr, errMalformedAnchor) {
			exists = true
		}
		if anchorErr != nil && !errors.Is(anchorErr, errMalformedAnchor) {
			return anchorErr
		}
		checked, verifyErr := verify(pending, firstPrev(pending))
		if verifyErr != nil {
			return fmt.Errorf("verify pending audit rotation: %w", verifyErr)
		}
		issue := checked.issue
		if issue == nil && (!exists || checked.lastHash != anchor) {
			reason := "anchor_mismatch"
			if !exists {
				reason = "anchor_missing"
			}
			issue = &IntegrityIssue{File: filepath.Base(w.path), Line: checked.lines, Reason: reason}
		}
		if issue != nil {
			issue.File = filepath.Base(w.path)
			w.startupIssue = issue
			w.startupReported = issueReported(checked, *issue)
		}
		if err := w.finishPending(pending, latestDate(pending)); err != nil {
			return err
		}
		return syncDir(w.dir)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	} else if err == nil {
		return errors.New("audit log path is not a regular file")
	}
	anchor, exists, err := readAnchor(w.anchor)
	var anchorIssue *IntegrityIssue
	if errors.Is(err, errMalformedAnchor) {
		anchor = firstPrev(pending)
		exists = true
		anchorIssue = &IntegrityIssue{File: filepath.Base(w.path), Line: 1, Reason: "anchor_mismatch"}
	} else if err != nil {
		return err
	}
	start := zeroHash
	if exists {
		start = anchor
	}
	checked, err := verify(pending, start)
	if err != nil {
		return fmt.Errorf("verify pending audit rotation: %w", err)
	}
	if checked.issue != nil {
		initialIssue := *checked.issue
		checked, err = verify(pending, firstPrev(pending))
		if err != nil || checked.issue != nil || !exists || checked.lastHash != anchor {
			issue := initialIssue
			if checked.issue != nil {
				issue = *checked.issue
			}
			if issue.Line == 1 && issue.Reason == "chain_mismatch" {
				if exists {
					issue.Reason = "anchor_mismatch"
				} else {
					issue.Reason = "anchor_missing"
				}
			}
			issue.File = filepath.Base(w.path)
			w.startupIssue = &issue
			w.startupReported = issueReported(checked, issue)
			w.pendingToRemove = true
			return nil
		}
	}
	if !exists || checked.lastHash != anchor {
		if err := writeAnchor(w.anchor, checked.lastHash); err != nil {
			return err
		}
	}
	if anchorIssue != nil {
		w.startupIssue = anchorIssue
	}
	if err := w.finishPending(pending, latestDate(pending)); err != nil {
		return err
	}
	return syncDir(w.dir)
}

func (w *Writer) Append(ctx context.Context, entry Entry) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.disabled {
		return nil
	}
	if w.file == nil {
		return errors.New("audit log is closed")
	}
	if !w.eventEnabled(entry) {
		return nil
	}
	now := time.Now().UTC()
	if entry.Time != "" {
		parsed, err := time.Parse(time.RFC3339Nano, entry.Time)
		if err != nil {
			return fmt.Errorf("invalid audit timestamp: %w", err)
		}
		now = parsed.UTC()
	}
	if w.shouldRotate(now) {
		if err := w.rotate(now); err != nil {
			return err
		}
	}
	return w.appendAt(ctx, entry, now)
}

func (w *Writer) appendAt(ctx context.Context, entry Entry, now time.Time) error {
	entry = redactConfiguredSecrets(entry, w.options.Secrets)
	if err := validate(entry); err != nil {
		return err
	}
	if entry.ID == "" {
		id, err := newID(now)
		if err != nil {
			return fmt.Errorf("create audit ID: %w", err)
		}
		entry.ID = id
	}
	entry.Time = now.UTC().Format("2006-01-02T15:04:05.000Z")
	entry.Prev = w.prev
	entry.Actor = sanitizeActor(entry.Actor)
	if w.options.MaskUsernames && entry.Actor.ID != "" && !strings.Contains(entry.Actor.ID, "@") {
		entry.Actor.ID = maskIdentifier(entry.Actor.ID)
	}
	if !w.options.IncludeUserAgent {
		entry.Actor.UserAgent = ""
	}
	entry.Target = sanitizeWithOptions(entry.Target, w.options.MaskUsernames).(map[string]any)
	entry.Details = sanitizeWithOptions(entry.Details, w.options.MaskUsernames).(map[string]any)
	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("encode audit entry: %w", err)
	}
	serialized := append(line, '\n')
	written, err := w.file.Write(serialized)
	if err != nil {
		return fmt.Errorf("append audit entry: %w", err)
	}
	if written != len(serialized) {
		return fmt.Errorf("append audit entry: %w", io.ErrShortWrite)
	}
	if err := w.file.Sync(); err != nil {
		return fmt.Errorf("sync audit entry: %w", err)
	}
	w.prev = hash(line)
	w.date = now.UTC().Format("2006-01-02")
	if w.mirror != nil {
		if err := w.mirror(ctx, entry); err != nil {
			mirror := w.mirror
			w.mirror = nil
			mirrorEntry := Entry{Event: "audit.mirror_failed", Category: "security", Severity: "error", Actor: Actor{Type: "system"}, Result: "failure", Details: map[string]any{"table": "audit_log"}}
			logErr := w.appendAt(context.Background(), mirrorEntry, time.Now().UTC())
			w.mirror = mirror
			if w.notify != nil {
				w.notify(IntegrityIssue{File: "audit_log", Reason: "mirror_failed"})
			}
			if logErr != nil {
				return fmt.Errorf("record audit mirror failure: %w", logErr)
			}
		}
	}
	return nil
}

func redactConfiguredSecrets(entry Entry, secrets []string) Entry {
	redact := func(value string) string {
		for _, secret := range secrets {
			if secret != "" {
				value = strings.ReplaceAll(value, secret, "[redacted]")
			}
		}
		return value
	}
	entry.Event = redact(entry.Event)
	entry.Category = redact(entry.Category)
	entry.Severity = redact(entry.Severity)
	entry.Actor.Type = redact(entry.Actor.Type)
	entry.Actor.ID = redact(entry.Actor.ID)
	entry.Actor.IP = redact(entry.Actor.IP)
	entry.Actor.UserAgent = redact(entry.Actor.UserAgent)
	entry.Result = redact(entry.Result)
	entry.NodeID = redact(entry.NodeID)
	entry.Reason = redact(entry.Reason)
	entry.Source = redact(entry.Source)
	entry.Target = redactConfiguredMap(entry.Target, redact)
	entry.Details = redactConfiguredMap(entry.Details, redact)
	return entry
}

func redactConfiguredMap(fields map[string]any, redact func(string) string) map[string]any {
	if fields == nil {
		return nil
	}
	clean := make(map[string]any, len(fields))
	for key, value := range fields {
		clean[redact(key)] = redactConfiguredValue(value, redact)
	}
	return clean
}

func redactConfiguredValue(value any, redact func(string) string) any {
	switch typed := value.(type) {
	case string:
		return redact(typed)
	case map[string]any:
		return redactConfiguredMap(typed, redact)
	case []any:
		clean := make([]any, len(typed))
		for index, child := range typed {
			clean[index] = redactConfiguredValue(child, redact)
		}
		return clean
	case []string:
		clean := make([]string, len(typed))
		for index, child := range typed {
			clean[index] = redact(child)
		}
		return clean
	default:
		return value
	}
}

func (w *Writer) eventEnabled(entry Entry) bool {
	if entry.Event == "security.audit_chain_broken" || entry.Event == "audit.mirror_failed" {
		return true
	}
	if entry.Event == "token.used" || entry.Event == "token_used" {
		return w.options.Events["token_usage"]
	}
	category := entry.Category
	if category == "update" {
		category = "server"
	}
	return w.options.Events[category]
}

func (w *Writer) shouldRotate(now time.Time) bool {
	components := strings.Split(strings.ToLower(strings.TrimSpace(w.options.Rotate)), ",")
	for _, component := range components {
		component = strings.TrimSpace(component)
		switch component {
		case "never":
		case "daily":
			if now.UTC().Format("2006-01-02") != w.date {
				return true
			}
		case "weekly":
			previous, _ := time.Parse("2006-01-02", w.date)
			year, week := previous.ISOWeek()
			nextYear, nextWeek := now.UTC().ISOWeek()
			if !previous.IsZero() && (year != nextYear || week != nextWeek) {
				return true
			}
		case "monthly":
			previous, _ := time.Parse("2006-01-02", w.date)
			if !previous.IsZero() && (previous.Year() != now.UTC().Year() || previous.Month() != now.UTC().Month()) {
				return true
			}
		case "yearly":
			previous, _ := time.Parse("2006-01-02", w.date)
			if !previous.IsZero() && previous.Year() != now.UTC().Year() {
				return true
			}
		default:
			if limit, ok := parseSize(component); ok {
				if info, err := w.file.Stat(); err == nil && info.Size() >= limit {
					return true
				}
			}
		}
	}
	return false
}

func parseSize(value string) (int64, bool) {
	value = strings.ToUpper(strings.TrimSpace(value))
	unit := int64(0)
	if strings.HasSuffix(value, "MB") {
		unit = 1 << 20
		value = strings.TrimSuffix(value, "MB")
	} else if strings.HasSuffix(value, "GB") {
		unit = 1 << 30
		value = strings.TrimSuffix(value, "GB")
	} else {
		return 0, false
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n <= 0 || n > int64(^uint64(0)>>1)/unit {
		return 0, false
	}
	return n * unit, true
}

func maskIdentifier(value string) string {
	runes := []rune(value)
	if len(runes) <= 1 {
		return value
	}
	return string(runes[:1]) + strings.Repeat("*", len(runes)-1)
}

func (w *Writer) appendIssue(issue IntegrityIssue) error {
	file := issue.File
	if file == "" {
		file = filepath.Base(w.path)
	}
	entry := Entry{Event: "security.audit_chain_broken", Category: "security", Severity: "critical", Actor: Actor{Type: "system"}, Result: "failure", Details: map[string]any{"file": file, "reason": issue.Reason}}
	if issue.Line > 0 {
		entry.Details["line"] = issue.Line
	}
	return w.appendAt(context.Background(), entry, time.Now().UTC())
}

func (w *Writer) rotate(now time.Time) error {
	check, err := verify(w.path, w.firstPrev)
	if err != nil {
		return fmt.Errorf("verify audit log before rotation: %w", err)
	}
	if check.issue == nil && check.lastHash != w.prev {
		check.issue = &IntegrityIssue{File: filepath.Base(w.path), Line: check.lines, Reason: "chain_mismatch"}
	}
	if check.issue != nil && !check.reported {
		w.prev = check.lastHash
		if err := w.appendIssue(*check.issue); err != nil {
			return err
		}
		if w.notify != nil {
			w.notify(*check.issue)
		}
	}
	if err := w.file.Sync(); err != nil {
		return fmt.Errorf("sync audit log before rotation: %w", err)
	}
	if err := w.file.Close(); err != nil {
		return fmt.Errorf("close audit log before rotation: %w", err)
	}
	w.file = nil
	pending := w.path + ".pending"
	_ = os.Remove(pending)
	if err := os.Rename(w.path, pending); err != nil {
		return fmt.Errorf("stage audit rotation: %w", err)
	}
	if err := writeAnchor(w.anchor, w.prev); err != nil {
		return err
	}
	file, err := os.OpenFile(w.path, os.O_CREATE|os.O_EXCL|os.O_APPEND|os.O_WRONLY, w.fileMode)
	if err != nil {
		return fmt.Errorf("create audit log after rotation: %w", err)
	}
	if w.groupID >= 0 {
		if err := applyGroup(w.path, w.groupID); err != nil {
			_ = file.Close()
			return fmt.Errorf("set audit log group after rotation: %w", err)
		}
	}
	if err := file.Chmod(w.fileMode); err != nil {
		_ = file.Close()
		return fmt.Errorf("set audit log permissions after rotation: %w", err)
	}
	w.file = file
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync audit log after rotation: %w", err)
	}
	w.firstPrev = w.prev
	if err := w.finishPending(pending, w.date); err != nil {
		return err
	}
	if err := syncDir(w.dir); err != nil {
		return err
	}
	w.date = now.UTC().Format("2006-01-02")
	return nil
}

func (w *Writer) finishPending(pending, date string) error {
	if w.options.Keep == "none" {
		if err := os.Remove(pending); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove rotated audit log: %w", err)
		}
		return w.pruneArchives(time.Now().UTC())
	}
	archive := filepath.Join(w.dir, filepath.Base(w.path)+"."+date)
	for suffix := 1; ; suffix++ {
		candidate := archive
		if suffix > 1 {
			candidate += "-" + strconv.Itoa(suffix)
		}
		if w.options.Compress {
			candidate += ".gz"
		}
		if _, err := os.Stat(candidate); errors.Is(err, os.ErrNotExist) {
			archive = candidate
			break
		} else if err != nil {
			return err
		}
	}
	if w.options.Compress {
		if err := compressAuditFile(pending, archive, w.fileMode); err != nil {
			return err
		}
		if err := os.Remove(pending); err != nil {
			return fmt.Errorf("remove compressed audit rotation source: %w", err)
		}
	} else if err := os.Rename(pending, archive); err != nil {
		return fmt.Errorf("archive rotated audit log: %w", err)
	}
	if err := w.pruneArchives(time.Now().UTC()); err != nil {
		return err
	}
	return nil
}

func compressAuditFile(source, destination string, fileMode os.FileMode) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		return err
	}
	if err := out.Chmod(fileMode); err != nil {
		_ = out.Close()
		_ = os.Remove(destination)
		return err
	}
	gz := gzip.NewWriter(out)
	_, copyErr := io.Copy(gz, in)
	closeGzipErr := gz.Close()
	syncErr := out.Sync()
	closeErr := out.Close()
	for _, failure := range []error{copyErr, closeGzipErr, syncErr, closeErr} {
		if failure != nil {
			_ = os.Remove(destination)
			return fmt.Errorf("compress rotated audit log: %w", failure)
		}
	}
	return nil
}

func (w *Writer) pruneArchives(now time.Time) error {
	if strings.EqualFold(strings.TrimSpace(w.options.Keep), "forever") {
		return nil
	}
	files, err := filepath.Glob(w.path + ".*")
	if err != nil {
		return err
	}
	archives := make([]os.FileInfo, 0, len(files))
	paths := make([]string, 0, len(files))
	for _, path := range files {
		if strings.HasSuffix(path, ".pending") {
			continue
		}
		info, err := os.Lstat(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		archives = append(archives, info)
		paths = append(paths, path)
	}
	countLimit, duration, isCount := retentionLimit(w.options.Keep)
	indices := make([]int, len(paths))
	for i := range indices {
		indices[i] = i
	}
	sort.Slice(indices, func(i, j int) bool { return archives[indices[i]].ModTime().After(archives[indices[j]].ModTime()) })
	for rank, index := range indices {
		remove := isCount && rank >= countLimit
		if duration > 0 && now.Sub(archives[index].ModTime()) > duration {
			remove = true
		}
		if remove {
			if err := os.Remove(paths[index]); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("prune rotated audit log: %w", err)
			}
		}
	}
	return nil
}

func retentionLimit(value string) (int, time.Duration, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "forever" {
		return 0, 0, false
	}
	if value == "none" {
		return 0, 0, true
	}
	unit := value[len(value)-1:]
	if unit == "d" || unit == "w" || unit == "m" {
		n, err := strconv.Atoi(value[:len(value)-1])
		if err != nil {
			return 0, 0, false
		}
		dayCount := n
		if unit == "w" {
			dayCount *= 7
		}
		if unit == "m" {
			dayCount = n * 365 / 12
		}
		return 0, time.Duration(dayCount) * 24 * time.Hour, false
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 {
		return 0, 0, false
	}
	return n, 0, true
}

func verify(path, start string) (verification, error) {
	f, err := os.Open(path)
	if err != nil {
		return verification{}, err
	}
	defer func() { _ = f.Close() }()
	result := verification{lastHash: start}
	reader := bufio.NewReader(f)
	previous := start
	for {
		line, readErr := reader.ReadBytes('\n')
		if len(line) > 0 {
			result.lines++
			raw := strings.TrimSuffix(string(line), "\n")
			var entry Entry
			if json.Unmarshal([]byte(raw), &entry) != nil {
				setIssue(&result, "invalid_entry")
			} else if entry.Prev != previous {
				reason := "chain_mismatch"
				if result.lines == 1 {
					reason = "anchor_mismatch"
				}
				setIssue(&result, reason)
			}
			if entry.Event == "security.audit_chain_broken" {
				reason, _ := entry.Details["reason"].(string)
				issueLine, _ := entry.Details["line"].(float64)
				result.reports = append(result.reports, chainReport{eventLine: result.lines, issueLine: int(issueLine), reason: reason})
			}
			previous = hash([]byte(raw))
			result.lastHash = previous
			if readErr == io.EOF && line[len(line)-1] != '\n' {
				setIssue(&result, "missing_newline")
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return verification{}, readErr
		}
	}
	if result.issue != nil {
		result.issue.File = filepath.Base(path)
		result.reported = issueReported(result, *result.issue)
	}
	return result, nil
}

func issueReported(result verification, issue IntegrityIssue) bool {
	for _, report := range result.reports {
		if report.reason == issue.Reason && report.issueLine == issue.Line && report.eventLine > issue.Line {
			return true
		}
	}
	return false
}

func setIssue(result *verification, reason string) {
	if result.issue == nil {
		result.issue = &IntegrityIssue{File: "audit.log", Line: result.lines, Reason: reason}
	}
}

func readAnchor(path string) (string, bool, error) {
	info, statErr := os.Lstat(path)
	if errors.Is(statErr, os.ErrNotExist) {
		return "", false, nil
	}
	if statErr != nil {
		return "", false, fmt.Errorf("inspect audit anchor: %w", statErr)
	}
	if !info.Mode().IsRegular() {
		return "", true, errMalformedAnchor
	}
	if info.Mode().Perm() != 0600 {
		if err := os.Chmod(path, 0600); err != nil {
			return "", false, fmt.Errorf("secure audit anchor: %w", err)
		}
	}
	value, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", false, fmt.Errorf("read audit anchor: %w", err)
	}
	anchor := strings.TrimSpace(string(value))
	if len(anchor) != 64 || strings.ToLower(anchor) != anchor {
		return "", true, errMalformedAnchor
	}
	if _, err := hex.DecodeString(anchor); err != nil {
		return "", true, errMalformedAnchor
	}
	return anchor, true, nil
}

func writeAnchor(path, value string) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".audit.anchor-*")
	if err != nil {
		return fmt.Errorf("create audit anchor: %w", err)
	}
	tmp := file.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := io.WriteString(file, value+"\n"); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("replace audit anchor: %w", err)
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	if err := dir.Sync(); err != nil {
		_ = dir.Close()
		return err
	}
	return dir.Close()
}

func latestDate(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	reader := bufio.NewReader(f)
	date := ""
	for {
		line, readErr := reader.ReadBytes('\n')
		if len(line) > 0 {
			var entry Entry
			if json.Unmarshal([]byte(strings.TrimSpace(string(line))), &entry) == nil {
				if parsed, err := time.Parse(time.RFC3339Nano, entry.Time); err == nil {
					date = parsed.UTC().Format("2006-01-02")
				}
			}
		}
		if readErr != nil {
			break
		}
	}
	return date
}

func firstPrev(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return zeroHash
	}
	defer func() { _ = f.Close() }()
	line, err := bufio.NewReader(f).ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return zeroHash
	}
	var entry Entry
	if json.Unmarshal([]byte(strings.TrimSpace(string(line))), &entry) != nil || len(entry.Prev) != 64 {
		return zeroHash
	}
	return entry.Prev
}

func validate(entry Entry) error {
	if strings.TrimSpace(entry.Event) == "" || strings.TrimSpace(entry.Category) == "" {
		return errors.New("audit event and category are required")
	}
	switch entry.Severity {
	case "info", "warn", "error", "critical":
	default:
		return errors.New("invalid audit severity")
	}
	if entry.Result != "success" && entry.Result != "failure" {
		return errors.New("invalid audit result")
	}
	switch entry.Actor.Type {
	case "admin", "user", "anonymous", "system":
	default:
		return errors.New("invalid audit actor type")
	}
	if (entry.Actor.Type == "system" || entry.Actor.Type == "anonymous") && entry.Actor.ID != "" {
		return errors.New("system and anonymous actors cannot have an ID")
	}
	return nil
}

func hash(line []byte) string {
	digest := sha256.Sum256(line)
	return hex.EncodeToString(digest[:])
}

func newID(now time.Time) (string, error) {
	var raw [16]byte
	ms := uint64(now.UnixMilli())
	raw[0], raw[1], raw[2], raw[3], raw[4], raw[5] = byte(ms>>40), byte(ms>>32), byte(ms>>24), byte(ms>>16), byte(ms>>8), byte(ms)
	if _, err := rand.Read(raw[6:]); err != nil {
		return "", err
	}
	value := new(big.Int).SetBytes(raw[:])
	base, rem := big.NewInt(32), new(big.Int)
	var encoded [26]byte
	for i := len(encoded) - 1; i >= 0; i-- {
		value.DivMod(value, base, rem)
		encoded[i] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"[rem.Int64()]
	}
	return "audit_" + string(encoded[:]), nil
}

func sanitizeActor(actor Actor) Actor {
	actor.ID, actor.IP, actor.UserAgent = maskSensitiveString(actor.ID), maskSensitiveString(actor.IP), maskSensitiveString(actor.UserAgent)
	return actor
}

func SanitizeEntry(entry Entry) Entry {
	return SanitizeEntryWithOptions(entry, false, true)
}

func SanitizeEntryWithOptions(entry Entry, maskUsernames, includeUserAgent bool) Entry {
	entry.Actor = sanitizeActor(entry.Actor)
	if maskUsernames && entry.Actor.ID != "" && !strings.Contains(entry.Actor.ID, "@") {
		entry.Actor.ID = maskIdentifier(entry.Actor.ID)
	}
	if !includeUserAgent {
		entry.Actor.UserAgent = ""
	}
	entry.Target = sanitizeWithOptions(entry.Target, maskUsernames).(map[string]any)
	entry.Details = sanitizeWithOptions(entry.Details, maskUsernames).(map[string]any)
	return entry
}

func sanitize(value any) any {
	return sanitizeWithOptions(value, false)
}

func sanitizeWithOptions(value any, maskUsernames bool) any {
	switch typed := value.(type) {
	case nil:
		return map[string]any{}
	case map[string]string:
		converted := make(map[string]any, len(typed))
		for key, child := range typed {
			converted[key] = child
		}
		return sanitizeWithOptions(converted, maskUsernames)
	case map[string]any:
		clean := make(map[string]any, len(typed))
		for key, child := range typed {
			normalized := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(key))
			if strings.Contains(normalized, "password") || strings.Contains(normalized, "token") || strings.Contains(normalized, "secret") || strings.Contains(normalized, "credential") || strings.Contains(normalized, "privatekey") || strings.Contains(normalized, "recoverykey") || strings.Contains(normalized, "recoverycode") || strings.Contains(normalized, "creditcard") {
				clean[key] = "[redacted]"
			} else if maskUsernames && strings.Contains(normalized, "username") {
				if username, ok := child.(string); ok {
					clean[key] = maskIdentifier(username)
				} else {
					clean[key] = sanitizeWithOptions(child, maskUsernames)
				}
			} else {
				clean[key] = sanitizeWithOptions(child, maskUsernames)
			}
		}
		return clean
	case []any:
		clean := make([]any, len(typed))
		for i := range typed {
			clean[i] = sanitizeWithOptions(typed[i], maskUsernames)
		}
		return clean
	case []string:
		clean := make([]string, len(typed))
		for index, child := range typed {
			clean[index] = maskSensitiveString(child)
		}
		return clean
	case string:
		return maskSensitiveString(typed)
	default:
		return value
	}
}

func maskEmail(value string) string {
	value = tokenIDPattern.ReplaceAllStringFunc(value, func(token string) string {
		separator := strings.IndexByte(token, '_')
		end := separator + 1 + 8
		if separator < 0 || len(token) <= end {
			return token
		}
		return token[:end] + "..."
	})
	return emailPattern.ReplaceAllStringFunc(value, func(email string) string {
		parts := strings.SplitN(email, "@", 2)
		local := []rune(parts[0])
		if len(local) > 1 {
			local = append(local[:1], []rune(strings.Repeat("*", len(local)-1))...)
		}
		domain := strings.Split(parts[1], ".")
		for index, label := range domain {
			characters := []rune(label)
			if len(characters) > 1 {
				domain[index] = string(characters[:1]) + strings.Repeat("*", len(characters)-1)
			}
		}
		return string(local) + "@" + strings.Join(domain, ".")
	})
}

func maskSensitiveString(value string) string {
	value = maskEmail(value)
	return creditCardPattern.ReplaceAllStringFunc(value, func(candidate string) string {
		digits := strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, candidate)
		if len(digits) >= 13 && len(digits) <= 19 && validLuhn(digits) {
			return "[redacted]"
		}
		return candidate
	})
}

func validLuhn(value string) bool {
	sum, double := 0, false
	for index := len(value) - 1; index >= 0; index-- {
		digit := int(value[index] - '0')
		if double {
			digit *= 2
			if digit > 9 {
				digit -= 9
			}
		}
		sum += digit
		double = !double
	}
	return sum%10 == 0
}
