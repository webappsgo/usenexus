package importer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/usenexus/src/server/peering"
)

func parseINN(ctx context.Context, options Options) (Plan, error) {
	activeFile, err := openBounded(options.SourceRoot, options.ActiveFile)
	if err != nil {
		return Plan{}, fmt.Errorf("open INN active file: %w", err)
	}
	groups, parseErr := parseActive(activeFile)
	closeErr := activeFile.Close()
	if parseErr != nil {
		return Plan{}, parseErr
	}
	if closeErr != nil {
		return Plan{}, closeErr
	}
	descriptions := make(map[string]string)
	if options.NewsgroupsFile != "" {
		file, err := openBounded(options.SourceRoot, options.NewsgroupsFile)
		if err != nil {
			return Plan{}, fmt.Errorf("open INN newsgroups file: %w", err)
		}
		descriptions, err = parseNewsgroups(file)
		closeErr := file.Close()
		if err != nil {
			return Plan{}, err
		}
		if closeErr != nil {
			return Plan{}, closeErr
		}
	}
	if options.SpoolDir == "" {
		return Plan{}, errors.New("INN tradSpool directory is required")
	}
	spoolRoot, err := resolveDirectory(options.SourceRoot, options.SpoolDir)
	if err != nil {
		return Plan{}, fmt.Errorf("resolve INN spool: %w", err)
	}
	plan := Plan{}
	if options.PeerConfigFile != "" {
		peerFile, err := openBounded(options.SourceRoot, options.PeerConfigFile)
		if err != nil {
			return Plan{}, fmt.Errorf("open INN peer configuration: %w", err)
		}
		plan.Peers, err = parseINNFeedPeers(peerFile)
		closeErr := peerFile.Close()
		if err != nil {
			return Plan{}, err
		}
		if closeErr != nil {
			return Plan{}, closeErr
		}
	}
	for _, group := range groups {
		select {
		case <-ctx.Done():
			return Plan{}, ctx.Err()
		default:
		}
		if options.GroupFilter != "" && !peering.MatchWildmat(options.GroupFilter, group.Name) {
			continue
		}
		group.Description = descriptions[group.Name]
		plan.Groups = append(plan.Groups, group)
		if group.High-group.Low > MaxRecords {
			return Plan{}, fmt.Errorf("INN group %q article range exceeds %d records", group.Name, MaxRecords)
		}
		groupDir := filepath.Join(spoolRoot, filepath.FromSlash(strings.ReplaceAll(group.Name, ".", "/")))
		for offset := int64(0); offset <= group.High-group.Low; offset++ {
			number := group.Low + offset
			if len(plan.Articles)+len(plan.Groups) >= MaxRecords {
				return Plan{}, fmt.Errorf("INN import exceeds %d records", MaxRecords)
			}
			filePath := filepath.Join(groupDir, strconv.FormatInt(number, 10))
			resolved, err := filepath.EvalSymlinks(filePath)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				if options.SkipErrors {
					plan.Skipped++
					appendPlanError(&plan, fmt.Sprintf("article %s:%d: %v", group.Name, number, err))
					continue
				}
				return Plan{}, fmt.Errorf("resolve INN article %s:%d: %w", group.Name, number, err)
			}
			if !withinDirectory(spoolRoot, resolved) {
				return Plan{}, fmt.Errorf("INN article %s:%d resolves outside the spool", group.Name, number)
			}
			info, err := os.Stat(resolved)
			if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > MaxArticleBytes {
				cause := "article is not a regular file of an accepted size"
				if err != nil {
					cause = err.Error()
				}
				if options.SkipErrors {
					plan.Skipped++
					appendPlanError(&plan, fmt.Sprintf("article %s:%d: %s", group.Name, number, cause))
					continue
				}
				return Plan{}, fmt.Errorf("INN article %s:%d: %s", group.Name, number, cause)
			}
			raw, err := os.ReadFile(resolved)
			if err != nil {
				if options.SkipErrors {
					plan.Skipped++
					appendPlanError(&plan, fmt.Sprintf("article %s:%d: %v", group.Name, number, err))
					continue
				}
				return Plan{}, fmt.Errorf("read INN article %s:%d: %w", group.Name, number, err)
			}
			article, err := normalizeArticle(raw, group.Name)
			if err != nil {
				if options.SkipErrors {
					plan.Skipped++
					appendPlanError(&plan, fmt.Sprintf("article %s:%d: %v", group.Name, number, err))
					continue
				}
				return Plan{}, fmt.Errorf("INN article %s:%d: %w", group.Name, number, err)
			}
			plan.Articles = append(plan.Articles, article)
		}
	}
	sortPlan(&plan)
	return plan, nil
}

var innPeerFieldPattern = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_-]*)\s*:\s*(.*?)\s*$`)

func parseINNFeedPeers(source io.Reader) ([]Peer, error) {
	scanner := bufio.NewScanner(io.LimitReader(source, MaxSourceBytes+1))
	scanner.Buffer(make([]byte, 4096), 64<<10)
	var peers []Peer
	var current *Peer
	for lineNumber := 1; scanner.Scan(); lineNumber++ {
		line := strings.TrimSpace(stripINNComment(scanner.Text()))
		if line == "" {
			continue
		}
		if current == nil {
			if !strings.HasPrefix(line, "peer ") || !strings.HasSuffix(line, "{") {
				continue
			}
			name := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "peer "), "{"))
			name = strings.Trim(name, `"`)
			if name == "" || len(name) > 253 || strings.ContainsAny(name, "{}\x00\r\n") {
				return nil, fmt.Errorf("INN peer configuration line %d has an invalid peer name", lineNumber)
			}
			current = &Peer{Name: name, Hostname: name, Port: 119, Direction: "out", Wildmat: "*"}
			continue
		}
		if line == "}" {
			if !validINNPeerHost(current.Hostname) || current.Port < 1 || current.Port > 65535 {
				return nil, fmt.Errorf("INN peer %q has an invalid address or port", current.Name)
			}
			peers = append(peers, *current)
			if len(peers) > MaxRecords {
				return nil, fmt.Errorf("INN peer configuration exceeds %d peers", MaxRecords)
			}
			current = nil
			continue
		}
		field := innPeerFieldPattern.FindStringSubmatch(line)
		if field == nil {
			return nil, fmt.Errorf("INN peer configuration line %d is not a supported key:value entry", lineNumber)
		}
		value := strings.Trim(strings.TrimSpace(field[2]), `"`)
		switch strings.ToLower(field[1]) {
		case "ip-name":
			current.Hostname = value
		case "port-number":
			port, err := strconv.Atoi(value)
			if err != nil {
				return nil, fmt.Errorf("INN peer %q has an invalid port-number", current.Name)
			}
			current.Port = port
		case "use-tls":
			switch strings.ToLower(value) {
			case "true", "yes", "on":
				current.TLS = true
			case "false", "no", "off":
				current.TLS = false
			default:
				return nil, fmt.Errorf("INN peer %q has an invalid use-tls value", current.Name)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read INN peer configuration: %w", err)
	}
	if current != nil {
		return nil, fmt.Errorf("INN peer %q has no closing brace", current.Name)
	}
	return peers, nil
}

func stripINNComment(line string) string {
	var quoted, escaped bool
	for index, char := range line {
		if escaped {
			escaped = false
			continue
		}
		if char == '\\' && quoted {
			escaped = true
			continue
		}
		if char == '"' {
			quoted = !quoted
			continue
		}
		if char == '#' && !quoted {
			return line[:index]
		}
	}
	return line
}

func validINNPeerHost(host string) bool {
	if host == "" || len(host) > 253 || strings.ContainsAny(host, "/\\@?# \t\r\n") {
		return false
	}
	if net.ParseIP(strings.Trim(host, "[]")) != nil {
		return true
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func parseMailman2(ctx context.Context, options Options) (Plan, error) {
	if options.ListsDir == "" {
		return Plan{}, errors.New("mailman 2 lists directory is required")
	}
	root, err := resolveDirectory(options.SourceRoot, options.ListsDir)
	if err != nil {
		return Plan{}, fmt.Errorf("resolve mailman 2 lists directory: %w", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return Plan{}, fmt.Errorf("read mailman 2 lists directory: %w", err)
	}
	plan := Plan{}
	for _, entry := range entries {
		select {
		case <-ctx.Done():
			return Plan{}, ctx.Err()
		default:
		}
		if !entry.IsDir() || options.List != "" && entry.Name() != options.List {
			continue
		}
		configPath := filepath.ToSlash(filepath.Join(options.ListsDir, entry.Name(), "config.pck"))
		configFile, err := openBounded(options.SourceRoot, configPath)
		if err != nil {
			return Plan{}, fmt.Errorf("mailman 2 list %q has no readable bounded config.pck", entry.Name())
		}
		configBytes, err := io.ReadAll(io.LimitReader(configFile, (20<<20)+1))
		closeErr := configFile.Close()
		if err != nil {
			return Plan{}, fmt.Errorf("read mailman 2 list %q config: %w", entry.Name(), err)
		}
		if closeErr != nil {
			return Plan{}, closeErr
		}
		if len(configBytes) > 20<<20 {
			return Plan{}, errors.New("mailman 2 config exceeds 20 MiB")
		}
		value, err := decodePrimitivePickle(configBytes)
		if err != nil {
			return Plan{}, fmt.Errorf("read mailman 2 list %q config: %w", entry.Name(), err)
		}
		settings, ok := value.(map[string]any)
		if !ok {
			return Plan{}, fmt.Errorf("mailman 2 list %q config is not a primitive settings map", entry.Name())
		}
		name := firstText(settings, "internal_name", "real_name", "name")
		if name == "" {
			name = entry.Name()
		}
		if !validGroup.MatchString(name) {
			return Plan{}, fmt.Errorf("mailman 2 list %q maps to invalid group %q", entry.Name(), name)
		}
		subjectPrefix, err := mailman2SubjectPrefix(settings["subject_prefix"])
		if err != nil {
			return Plan{}, fmt.Errorf("mailman 2 list %q subject prefix: %w", entry.Name(), err)
		}
		group := Group{
			Name:                 name,
			Description:          firstText(settings, "description", "info"),
			Visibility:           "public",
			Posting:              "open",
			Moderated:            asBool(settings["emergency"]) || asBool(settings["default_member_moderation"]) || asBool(settings["moderated"]) || asBool(settings["moderate"]),
			ReplyTo:              mailman2ReplyTo(settings),
			MaxMessageBytes:      mailman2MessageLimit(settings["max_message_size"]),
			AllowedMIMETypes:     stringList(settings["pass_mime_types"]),
			WelcomeTemplate:      optionalText(settings, "welcome_msg"),
			GoodbyeTemplate:      optionalText(settings, "goodbye_msg"),
			AutoresponseTemplate: optionalText(settings, "autoresponse_postings_text"),
			HeaderPrefix:         subjectPrefix,
			FooterText:           firstText(settings, "msg_footer"),
		}
		if group.Moderated {
			group.Posting = "moderated"
		}
		plan.Groups = append(plan.Groups, group)
		members, err := readMailman2Members(options.SourceRoot, filepath.ToSlash(filepath.Join(options.ListsDir, entry.Name())), name)
		if err != nil {
			return Plan{}, err
		}
		plan.Members = append(plan.Members, members...)
		if !options.SkipArchives {
			archiveCandidates := []string{"archives/private/" + entry.Name() + ".mbox", "archives/private/" + entry.Name() + ".mbox/" + entry.Name() + ".mbox"}
			for _, candidate := range archiveCandidates {
				file, err := openBounded(options.SourceRoot, candidate)
				if err != nil {
					if errors.Is(err, os.ErrNotExist) {
						continue
					}
					if info, statErr := os.Lstat(filepath.Join(options.SourceRoot, filepath.FromSlash(candidate))); statErr == nil && info.IsDir() {
						continue
					}
					return Plan{}, fmt.Errorf("open Mailman 2 archive for %q: %w", entry.Name(), err)
				}
				articles, skipped, problems, parseErr := ParseMbox(ctx, file, name, options.SkipErrors)
				closeErr := file.Close()
				if parseErr != nil {
					return Plan{}, fmt.Errorf("parse Mailman 2 archive for %q: %w", entry.Name(), parseErr)
				}
				if closeErr != nil {
					return Plan{}, closeErr
				}
				plan.Articles = append(plan.Articles, articles...)
				plan.Skipped += skipped
				for _, problem := range problems {
					appendPlanError(&plan, problem)
				}
				break
			}
		}
		if len(plan.Groups)+len(plan.Members)+len(plan.Articles) > MaxRecords {
			return Plan{}, fmt.Errorf("mailman 2 import exceeds %d records", MaxRecords)
		}
	}
	if options.List != "" && len(plan.Groups) == 0 {
		return Plan{}, errors.New("requested mailman 2 list was not found")
	}
	sortPlan(&plan)
	return plan, nil
}

func readMailman2Members(sourceRoot, directory, group string) ([]Member, error) {
	var result []Member
	for _, filename := range []string{"members.pck", "member_view.pck"} {
		file, err := openBounded(sourceRoot, filepath.ToSlash(filepath.Join(directory, filename)))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read mailman 2 members: %w", err)
		}
		data, err := io.ReadAll(io.LimitReader(file, (20<<20)+1))
		closeErr := file.Close()
		if err != nil {
			return nil, fmt.Errorf("read mailman 2 members: %w", err)
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if len(data) > 20<<20 {
			return nil, errors.New("mailman 2 member database exceeds 20 MiB")
		}
		value, err := decodePrimitivePickle(data)
		if err != nil {
			return nil, fmt.Errorf("read mailman 2 member database: %w", err)
		}
		members, ok := value.(map[string]any)
		if !ok {
			return nil, errors.New("mailman 2 member database must be a primitive map")
		}
		for address, rawMode := range members {
			address = strings.ToLower(strings.TrimSpace(address))
			if _, err := mail.ParseAddress(address); err != nil {
				return nil, fmt.Errorf("mailman 2 member address %q is invalid", address)
			}
			mode := "realtime"
			if asBool(rawMode) {
				mode = "digest"
			}
			result = append(result, Member{Group: group, Email: address, DeliveryMode: mode})
			if len(result) > MaxRecords {
				return nil, fmt.Errorf("mailman 2 member list exceeds %d records", MaxRecords)
			}
		}
	}
	return result, nil
}

func parseMailman3(ctx context.Context, options Options) (plan Plan, resultErr error) {
	if options.DatabaseDSN == "" {
		return Plan{}, errors.New("mailman 3 database DSN is required")
	}
	db, err := openSQLReadOnly(ctx, options.DatabaseDSN, options.SourceRoot)
	if err != nil {
		return Plan{}, err
	}
	defer func() {
		if err := db.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close Mailman 3 database: %w", err))
		}
	}()
	if err := validateMailmanSchema(ctx, db); err != nil {
		return Plan{}, err
	}
	columns, err := sqlTableColumns(ctx, db, "mailinglist")
	if err != nil {
		return Plan{}, fmt.Errorf("inspect Mailman 3 mailing list schema: %w", err)
	}
	selectColumns := []string{"list_id", "mail_host", "list_name", "display_name", "description"}
	for _, optional := range []string{"id", "allow_list_posts", "archive_policy", "archive_retention", "retention", "retention_days", "newsgroup_moderation", "reply_goes_to_list", "reply_to_address", "max_message_size", "send_welcome_message", "send_goodbye_message", "autorespond_postings", "autoresponse_postings_text", "welcome_message_uri", "goodbye_message_uri"} {
		if columns[optional] {
			selectColumns = append(selectColumns, optional)
		}
	}
	query := "SELECT " + strings.Join(selectColumns, ", ") + " FROM mailinglist ORDER BY mail_host, list_name"
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return Plan{}, fmt.Errorf("read Mailman 3 lists: %w", err)
	}
	plan = Plan{}
	listIDs := make(map[string]string)
	groupOrigins := make(map[string]string)
	templateContexts := make(map[string]string)
	templateDomains := make(map[string]string)
	legacyTemplateURIs := make(map[string]map[string]string)
	mailingListIDs := make(map[int64]string)
	for rows.Next() {
		values, err := scanSQLRow(rows, len(selectColumns))
		if err != nil {
			_ = rows.Close()
			return Plan{}, fmt.Errorf("read Mailman 3 list row: %w", err)
		}
		row := make(map[string]any, len(values))
		for index, column := range selectColumns {
			row[column] = values[index]
		}
		id, host := sqlText(row["list_id"]), sqlText(row["mail_host"])
		local, display, description := sqlText(row["list_name"]), sqlText(row["display_name"]), sqlText(row["description"])
		name := strings.ToLower(strings.ReplaceAll(local, "_", "-"))
		if !validGroup.MatchString(name) {
			continue
		}
		if options.List != "" && options.List != local && options.List != name {
			continue
		}
		origin := local + "@" + host
		if previous, exists := groupOrigins[name]; exists {
			_ = rows.Close()
			return Plan{}, fmt.Errorf("mailman 3 lists %q and %q both map to newsgroup %q", previous, origin, name)
		}
		groupOrigins[name] = origin
		if display != "" {
			description = display
		}
		announcementOnly := false
		if value, exists := row["allow_list_posts"]; exists && value != nil {
			var valid bool
			announcementOnly, valid = parseMailmanAllowListPosts(value)
			if !valid {
				message := fmt.Sprintf("Mailman 3 list %q has invalid allow_list_posts value %q", local, sourceValueText(value))
				if !options.SkipErrors {
					_ = rows.Close()
					return Plan{}, errors.New(message)
				}
				plan.Skipped++
				appendPlanError(&plan, message)
				continue
			}
			announcementOnly = !announcementOnly
		} else {
			appendPlanWarning(&plan, fmt.Sprintf("Mailman 3 list %q has no non-null allow_list_posts value; announcement-only behavior was not inferred", local))
		}
		for _, key := range []string{"archive_policy", "archive_retention", "retention", "retention_days"} {
			if value, exists := row[key]; exists && value != nil && sourceValueText(value) != "" {
				appendPlanWarning(&plan, fmt.Sprintf("Mailman 3 list %q source %s=%q was preserved in this warning but has no target mapping", local, key, sourceValueText(value)))
			}
		}
		group := Group{
			Name:                 name,
			Description:          description,
			Visibility:           "public",
			Posting:              "open",
			Moderated:            sqlText(row["newsgroup_moderation"]) != "" && !strings.EqualFold(sqlText(row["newsgroup_moderation"]), "none"),
			ReplyTo:              mailman3ReplyTo(row),
			MaxMessageBytes:      mailman3MessageLimit(row["max_message_size"]),
			AnnouncementOnly:     announcementOnly,
			AutoresponseTemplate: optionalSQLText(row["autoresponse_postings_text"], sqlText(row["autorespond_postings"]) != "" && !strings.EqualFold(sqlText(row["autorespond_postings"]), "none")),
		}
		if group.Moderated {
			group.Posting = "moderated"
		}
		if err := checkedMessageLimit(group.MaxMessageBytes); err != nil {
			_ = rows.Close()
			return Plan{}, fmt.Errorf("mailman 3 list %q: %w", local, err)
		}
		plan.Groups = append(plan.Groups, group)
		listIDs[id] = name
		templateContexts[id] = name
		templateDomains[id] = host
		legacyTemplateURIs[id] = map[string]string{
			"list:user:notice:welcome": sqlText(row["welcome_message_uri"]),
			"list:user:notice:goodbye": sqlText(row["goodbye_message_uri"]),
		}
		if rawID := row["id"]; rawID != nil {
			if numeric, ok := sqlInt64(rawID); ok {
				mailingListIDs[numeric] = name
			}
		}
		if len(plan.Groups) > MaxRecords {
			_ = rows.Close()
			return Plan{}, fmt.Errorf("mailman 3 import exceeds %d records", MaxRecords)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return Plan{}, fmt.Errorf("iterate Mailman 3 lists: %w", err)
	}
	if err := rows.Close(); err != nil {
		return Plan{}, err
	}
	if err := readMailman3Templates(ctx, db, options.SourceRoot, templateContexts, templateDomains, legacyTemplateURIs, options.SkipErrors, &plan); err != nil {
		return Plan{}, err
	}
	if columns["id"] {
		if err := readMailman3MIMETypes(ctx, db, mailingListIDs, &plan); err != nil {
			return Plan{}, err
		}
	}
	if len(plan.Groups) == 0 {
		if plan.Skipped > 0 && options.SkipErrors {
			sortPlan(&plan)
			return plan, nil
		}
		return Plan{}, errors.New("mailman 3 database has no matching mailing lists")
	}
	memberRows, err := db.QueryContext(ctx, `SELECT m.mailinglist_id, a.email, m.delivery_mode FROM member m JOIN address a ON a.address_id = m.address_id ORDER BY m.mailinglist_id, a.email`)
	if err != nil {
		return Plan{}, fmt.Errorf("read mailman 3 members: %w", err)
	}
	for memberRows.Next() {
		var listID, address, delivery string
		if err := memberRows.Scan(&listID, &address, &delivery); err != nil {
			_ = memberRows.Close()
			return Plan{}, fmt.Errorf("read mailman 3 member row: %w", err)
		}
		group, ok := listIDs[listID]
		if !ok {
			continue
		}
		address = strings.ToLower(strings.TrimSpace(address))
		if _, err := mail.ParseAddress(address); err != nil {
			if options.SkipErrors {
				plan.Skipped++
				appendPlanError(&plan, "invalid mailman 3 member address")
				continue
			}
			_ = memberRows.Close()
			return Plan{}, errors.New("mailman 3 database contains an invalid member address")
		}
		mode := "realtime"
		if strings.EqualFold(delivery, "digest") || delivery == "1" {
			mode = "digest"
		}
		plan.Members = append(plan.Members, Member{Group: group, Email: address, DeliveryMode: mode})
		if len(plan.Groups)+len(plan.Members) > MaxRecords {
			_ = memberRows.Close()
			return Plan{}, fmt.Errorf("mailman 3 import exceeds %d records", MaxRecords)
		}
	}
	if err := memberRows.Err(); err != nil {
		_ = memberRows.Close()
		return Plan{}, fmt.Errorf("iterate mailman 3 members: %w", err)
	}
	if err := memberRows.Close(); err != nil {
		return Plan{}, err
	}
	if options.MboxFile != "" {
		if options.List == "" && len(plan.Groups) != 1 {
			return Plan{}, errors.New("mailman 3 archive import requires a single-list filter when multiple lists match")
		}
		groupName := plan.Groups[0].Name
		if options.List != "" {
			for _, group := range plan.Groups {
				if group.Name == strings.ToLower(strings.ReplaceAll(options.List, "_", "-")) {
					groupName = group.Name
					break
				}
			}
		}
		file, err := openBounded(options.SourceRoot, options.MboxFile)
		if err != nil {
			return Plan{}, err
		}
		defer func() {
			if err := file.Close(); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("close Mailman 3 archive: %w", err))
			}
		}()
		articles, skipped, problems, err := ParseMbox(ctx, file, groupName, options.SkipErrors)
		if err != nil {
			return Plan{}, fmt.Errorf("parse Mailman 3 archive: %w", err)
		}
		plan.Articles = articles
		plan.Skipped += skipped
		for _, problem := range problems {
			appendPlanError(&plan, problem)
		}
	}
	sortPlan(&plan)
	return plan, nil
}

const mailman3TemplateMapFile = "mailman3-template-map.json"

type mailman3TemplateMapFileData struct {
	Templates []mailman3TemplateMapEntry `json:"templates"`
}

type mailman3TemplateMapEntry struct {
	Scope   string `json:"scope"`
	Context string `json:"context"`
	Name    string `json:"name"`
	URIHash string `json:"uri_sha256"`
	File    string `json:"file"`
}

func readMailman3Templates(ctx context.Context, db *sql.DB, root string, selected, domains map[string]string, legacy map[string]map[string]string, skipErrors bool, plan *Plan) error {
	mappings, err := readMailman3TemplateMap(root)
	if err != nil {
		return err
	}
	urisByScope := make(map[string]map[string]string, len(legacy))
	for context, values := range legacy {
		scopeKey := mailman3TemplateScopeKey("list", context)
		urisByScope[scopeKey] = make(map[string]string, len(values))
		for name, uri := range values {
			if uri != "" {
				urisByScope[scopeKey][name] = uri
			}
		}
	}
	domainContexts := make(map[string]struct{}, len(domains))
	for _, domain := range domains {
		domainContexts[domain] = struct{}{}
	}
	templateColumns, err := sqlTableColumns(ctx, db, "template")
	if err == nil {
		for _, required := range []string{"context", "name", "uri"} {
			if !templateColumns[required] {
				return fmt.Errorf("mailman 3 template table is missing %q", required)
			}
		}
		rows, queryErr := db.QueryContext(ctx, `SELECT context, name, uri FROM template ORDER BY context, name`)
		if queryErr != nil {
			return fmt.Errorf("read mailman 3 template URIs: %w", queryErr)
		}
		count := 0
		for rows.Next() {
			var rawContext sql.NullString
			var name, uri string
			if scanErr := rows.Scan(&rawContext, &name, &uri); scanErr != nil {
				_ = rows.Close()
				return fmt.Errorf("read mailman 3 template URI row: %w", scanErr)
			}
			if !supportedMailman3ListTemplate(name) || uri == "" {
				continue
			}
			scope, templateContext := "site", ""
			if rawContext.Valid {
				templateContext = rawContext.String
				if _, ok := selected[templateContext]; ok {
					scope = "list"
				} else if _, ok := domainContexts[templateContext]; ok {
					scope = "domain"
				} else {
					continue
				}
			}
			count++
			if count > MaxRecords {
				_ = rows.Close()
				return fmt.Errorf("mailman 3 templates exceed %d records", MaxRecords)
			}
			scopeKey := mailman3TemplateScopeKey(scope, templateContext)
			if urisByScope[scopeKey] == nil {
				urisByScope[scopeKey] = make(map[string]string)
			}
			if legacyURI := urisByScope[scopeKey][name]; scope == "list" && legacyURI != "" && legacyURI != uri {
				_ = rows.Close()
				return fmt.Errorf("mailman 3 list %q has conflicting %s template URIs", selected[templateContext], name)
			}
			urisByScope[scopeKey][name] = uri
		}
		if rowsErr := rows.Err(); rowsErr != nil {
			_ = rows.Close()
			return fmt.Errorf("iterate mailman 3 template URIs: %w", rowsErr)
		}
		if closeErr := rows.Close(); closeErr != nil {
			return fmt.Errorf("close mailman 3 template URIs: %w", closeErr)
		}
	} else if !isMissingSQLTable(err) {
		return fmt.Errorf("inspect mailman 3 template table: %w", err)
	}
	groupIndexes := make(map[string]int, len(plan.Groups))
	for index, group := range plan.Groups {
		groupIndexes[group.Name] = index
	}
	for templateContext, groupName := range selected {
		groupIndex, ok := groupIndexes[groupName]
		if !ok {
			continue
		}
		effective := make(map[string]struct {
			uri   string
			scope string
			value string
		})
		candidates := []struct{ scope, value string }{
			{scope: "list", value: templateContext},
			{scope: "domain", value: domains[templateContext]},
			{scope: "site"},
		}
		for _, candidate := range candidates {
			for name, uri := range urisByScope[mailman3TemplateScopeKey(candidate.scope, candidate.value)] {
				if _, exists := effective[name]; !exists {
					effective[name] = struct {
						uri   string
						scope string
						value string
					}{uri: uri, scope: candidate.scope, value: candidate.value}
				}
			}
		}
		for name, source := range effective {
			uri := source.uri
			if uri == "" || isMailman3BuiltInTemplate(name, uri) {
				continue
			}
			entry, found := mappings[mailman3TemplateKey(source.scope, source.value, name)]
			if !supportedMailman3TemplateURI(uri) || !found || entry.URIHash != mailman3TemplateURIHash(uri) {
				message := fmt.Sprintf("mailman 3 list %q has an unmapped %s template URI", groupName, name)
				if !skipErrors {
					return errors.New(message + "; add a matching entry to " + mailman3TemplateMapFile + " or use --skip-errors")
				}
				plan.Skipped++
				appendPlanError(plan, message)
				continue
			}
			body, readErr := readMailman3TemplateBody(root, entry.File)
			if readErr != nil {
				message := fmt.Sprintf("mailman 3 list %q %s template body is unavailable", groupName, name)
				if !skipErrors {
					return fmt.Errorf("%s: %w", message, readErr)
				}
				plan.Skipped++
				appendPlanError(plan, message)
				continue
			}
			template := body
			if name == "list:user:notice:welcome" {
				plan.Groups[groupIndex].WelcomeTemplate = &template
			} else {
				plan.Groups[groupIndex].GoodbyeTemplate = &template
			}
		}
	}
	return nil
}

func readMailman3TemplateMap(root string) (mappings map[string]mailman3TemplateMapEntry, resultErr error) {
	file, err := openBounded(root, mailman3TemplateMapFile)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]mailman3TemplateMapEntry{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", mailman3TemplateMapFile, err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close %s: %w", mailman3TemplateMapFile, err))
		}
	}()
	data, err := io.ReadAll(io.LimitReader(file, MaxMailman3TemplateMapBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", mailman3TemplateMapFile, err)
	}
	if int64(len(data)) > MaxMailman3TemplateMapBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", mailman3TemplateMapFile, MaxMailman3TemplateMapBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var document mailman3TemplateMapFileData
	if err := decoder.Decode(&document); err != nil {
		return nil, fmt.Errorf("decode %s: %w", mailman3TemplateMapFile, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s must contain one JSON object", mailman3TemplateMapFile)
	}
	if len(document.Templates) > MaxRecords {
		return nil, fmt.Errorf("%s exceeds %d entries", mailman3TemplateMapFile, MaxRecords)
	}
	mappings = make(map[string]mailman3TemplateMapEntry, len(document.Templates))
	for _, entry := range document.Templates {
		validContext := entry.Scope == "site" && entry.Context == "" || (entry.Scope == "list" || entry.Scope == "domain") && strings.TrimSpace(entry.Context) != ""
		if !validContext || !supportedMailman3ListTemplate(entry.Name) || !fsSafeRelative(entry.File) || len(entry.URIHash) != sha256.Size*2 {
			return nil, fmt.Errorf("%s contains an invalid scope, context, template name, URI hash, or relative file path", mailman3TemplateMapFile)
		}
		if _, err := hex.DecodeString(entry.URIHash); err != nil || entry.URIHash != strings.ToLower(entry.URIHash) {
			return nil, fmt.Errorf("%s contains an invalid SHA-256 URI hash", mailman3TemplateMapFile)
		}
		key := mailman3TemplateKey(entry.Scope, entry.Context, entry.Name)
		if _, exists := mappings[key]; exists {
			return nil, fmt.Errorf("%s contains a duplicate list template mapping", mailman3TemplateMapFile)
		}
		mappings[key] = entry
	}
	return mappings, nil
}

func readMailman3TemplateBody(root, relative string) (bodyText string, resultErr error) {
	file, err := openBounded(root, relative)
	if err != nil {
		return "", err
	}
	defer func() {
		if err := file.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close template body: %w", err))
		}
	}()
	body, err := io.ReadAll(io.LimitReader(file, MaxMailman3TemplateBodyBytes+1))
	if err != nil {
		return "", err
	}
	if len(body) > MaxMailman3TemplateBodyBytes || !utf8.Valid(body) || bytes.IndexByte(body, 0) >= 0 {
		return "", errors.New("template body must be UTF-8 text no larger than 256 KiB")
	}
	return string(body), nil
}

func mailman3TemplateKey(scope, context, name string) string {
	return mailman3TemplateScopeKey(scope, context) + "\x00" + name
}

func mailman3TemplateScopeKey(scope, context string) string {
	return scope + "\x00" + context
}

func mailman3TemplateURIHash(uri string) string {
	hash := sha256.Sum256([]byte(uri))
	return hex.EncodeToString(hash[:])
}

func supportedMailman3TemplateURI(uri string) bool {
	parsed, err := url.Parse(uri)
	if err != nil || strings.ContainsAny(uri, "\r\n") {
		return false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https", "file", "mailman":
		return true
	default:
		return false
	}
}

func supportedMailman3ListTemplate(name string) bool {
	return name == "list:user:notice:welcome" || name == "list:user:notice:goodbye"
}

func isMailman3BuiltInTemplate(name, uri string) bool {
	return name == "list:user:notice:welcome" && uri == "mailman:///welcome.txt" ||
		name == "list:user:notice:goodbye" && uri == "mailman:///goodbye.txt"
}

func isMissingSQLTable(err error) bool {
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "no such table") || strings.Contains(message, "does not exist") || strings.Contains(message, "undefined table") || strings.Contains(message, "unknown table")
}

func validateMailmanSchema(ctx context.Context, db *sql.DB) error {
	for _, table := range []string{"mailinglist", "member", "address"} {
		rows, err := db.QueryContext(ctx, "SELECT 1 FROM "+table+" LIMIT 0")
		if err == nil {
			closeErr := rows.Close()
			if closeErr != nil {
				return closeErr
			}
			continue
		}
		return fmt.Errorf("mailman 3 database is missing required table %q", table)
	}
	return nil
}

func sqlTableColumns(ctx context.Context, db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, "SELECT * FROM "+table+" LIMIT 0")
	if err != nil {
		return nil, err
	}
	columns, err := rows.Columns()
	closeErr := rows.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	result := make(map[string]bool, len(columns))
	for _, column := range columns {
		result[strings.ToLower(column)] = true
	}
	return result, nil
}

func scanSQLRow(rows *sql.Rows, count int) ([]any, error) {
	values := make([]any, count)
	destinations := make([]any, count)
	for index := range values {
		destinations[index] = &values[index]
	}
	if err := rows.Scan(destinations...); err != nil {
		return nil, err
	}
	return values, nil
}

func readMailman3MIMETypes(ctx context.Context, db *sql.DB, listIDs map[int64]string, plan *Plan) error {
	columns, err := sqlTableColumns(ctx, db, "contentfilter")
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no such table") || strings.Contains(strings.ToLower(err.Error()), "does not exist") {
			return nil
		}
		return fmt.Errorf("inspect Mailman 3 MIME filter schema: %w", err)
	}
	if !columns["mailing_list_id"] || !columns["filter_type"] || !columns["filter_pattern"] {
		return nil
	}
	rows, err := db.QueryContext(ctx, `SELECT mailing_list_id, filter_pattern FROM contentfilter WHERE filter_type = 'pass_mime' ORDER BY mailing_list_id, filter_pattern`)
	if err != nil {
		return fmt.Errorf("read Mailman 3 allowed MIME types: %w", err)
	}
	byName := make(map[string][]string)
	for rows.Next() {
		var rawID any
		var mimeType sql.NullString
		if err := rows.Scan(&rawID, &mimeType); err != nil {
			if closeErr := rows.Close(); closeErr != nil {
				return fmt.Errorf("read Mailman 3 MIME filter row: %w (also failed to close rows: %v)", err, closeErr)
			}
			return fmt.Errorf("read Mailman 3 MIME filter row: %w", err)
		}
		id, ok := sqlInt64(rawID)
		name := listIDs[id]
		if ok && name != "" && mimeType.Valid && strings.TrimSpace(mimeType.String) != "" {
			byName[name] = append(byName[name], strings.TrimSpace(mimeType.String))
		}
	}
	if err := rows.Err(); err != nil {
		if closeErr := rows.Close(); closeErr != nil {
			return fmt.Errorf("iterate Mailman 3 MIME filters: %w (also failed to close rows: %v)", err, closeErr)
		}
		return fmt.Errorf("iterate Mailman 3 MIME filters: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close Mailman 3 MIME filter rows: %w", err)
	}
	for index := range plan.Groups {
		plan.Groups[index].AllowedMIMETypes = byName[plan.Groups[index].Name]
	}
	return nil
}

func mailman2ReplyTo(settings map[string]any) string {
	policy := strings.ToLower(strings.TrimSpace(fmt.Sprint(settings["reply_goes_to_list"])))
	if policy == "1" || policy == "true" || policy == "yes" || policy == "point_to_list" || policy == "this list" {
		return "list"
	}
	if policy == "2" || policy == "explicit_header" || policy == "explicit_header_only" || policy == "explicit address" {
		return firstText(settings, "reply_to_address")
	}
	return ""
}

func mailman2SubjectPrefix(value any) (string, error) {
	if value == nil {
		return "", nil
	}
	prefix, ok := value.(string)
	if !ok {
		return "", errors.New("subject_prefix must be text")
	}
	if strings.ContainsAny(prefix, "\r\n\x00") {
		return "", errors.New("subject_prefix contains an invalid control character")
	}
	return prefix, nil
}

func mailman3ReplyTo(row map[string]any) string {
	policy := strings.ToLower(strings.TrimSpace(sqlText(row["reply_goes_to_list"])))
	if policy == "point_to_list" || policy == "1" {
		return "list"
	}
	if policy == "explicit_header" || policy == "explicit_header_only" || policy == "2" || policy == "3" {
		return sqlText(row["reply_to_address"])
	}
	return ""
}

func mailman2MessageLimit(value any) int64 {
	amount, ok := numericValue(value)
	if !ok || amount <= 0 || amount > math.MaxInt64/1024 {
		return 0
	}
	return amount * 1024
}

func mailman3MessageLimit(value any) int64 {
	amount, ok := numericValue(value)
	if !ok || amount <= 0 || amount > math.MaxInt64/1024 {
		return 0
	}
	return amount * 1024
}

func checkedMessageLimit(value int64) error {
	if value < 0 {
		return errors.New("message size limit is invalid")
	}
	return nil
}

func numericValue(value any) (int64, bool) {
	switch typed := value.(type) {
	case int:
		return int64(typed), true
	case int32:
		return int64(typed), true
	case int64:
		return typed, true
	case []byte:
		parsed, err := strconv.ParseInt(string(typed), 10, 64)
		return parsed, err == nil
	case string:
		parsed, err := strconv.ParseInt(typed, 10, 64)
		return parsed, err == nil
	default:
		return 0, false
	}
}

func sqlInt64(value any) (int64, bool) {
	return numericValue(value)
}

func sqlText(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case []byte:
		return string(typed)
	default:
		return ""
	}
}

func parseMailmanAllowListPosts(value any) (bool, bool) {
	switch typed := value.(type) {
	case bool:
		return typed, true
	case int64:
		return typed == 1, typed == 0 || typed == 1
	case int:
		return typed == 1, typed == 0 || typed == 1
	case []byte:
		return parseMailmanAllowListPosts(string(typed))
	case string:
		switch strings.ToLower(strings.TrimSpace(typed)) {
		case "1", "true", "yes", "on":
			return true, true
		case "0", "false", "no", "off":
			return false, true
		default:
			return false, false
		}
	default:
		return false, false
	}
}

func sourceValueText(value any) string {
	text := strings.ToValidUTF8(strings.TrimSpace(fmt.Sprint(value)), "�")
	text = strings.Map(func(char rune) rune {
		if char < 0x20 || char == 0x7f {
			return ' '
		}
		return char
	}, text)
	if runes := []rune(text); len(runes) > 256 {
		text = string(runes[:256])
	}
	return text
}

func optionalSQLText(value any, enabled bool) *string {
	text := sqlText(value)
	if !enabled || text == "" {
		return nil
	}
	return &text
}

func optionalText(values map[string]any, key string) *string {
	text := firstText(values, key)
	if text == "" {
		return nil
	}
	return &text
}

func stringList(value any) []string {
	var values []any
	switch typed := value.(type) {
	case []any:
		values = typed
	case []string:
		result := append([]string(nil), typed...)
		return result
	default:
		return nil
	}
	result := make([]string, 0, len(values))
	for _, item := range values {
		text := strings.TrimSpace(fmt.Sprint(item))
		if text != "" {
			result = append(result, text)
		}
	}
	return result
}

func resolveDirectory(root, relative string) (string, error) {
	if !fsSafeRelative(relative) {
		return "", errors.New("directory path must be relative to the selected import root")
	}
	full := filepath.Join(root, filepath.FromSlash(relative))
	resolved, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", err
	}
	if !withinDirectory(root, resolved) {
		return "", errors.New("directory resolves outside the selected import root")
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", errors.New("source is not a directory")
	}
	return resolved, nil
}

func withinDirectory(root, candidate string) bool {
	rel, err := filepath.Rel(root, candidate)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func firstText(values map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := values[key].(string); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func asBool(value any) bool {
	switch item := value.(type) {
	case bool:
		return item
	case int64:
		return item != 0
	case string:
		return strings.EqualFold(item, "true") || item == "1" || strings.EqualFold(item, "yes")
	default:
		return false
	}
}

// decodePrimitivePickle accepts only scalar and container opcodes. In
// particular, executable object construction opcodes are rejected.
func decodePrimitivePickle(data []byte) (any, error) {
	decoder := &pickleDecoder{reader: bufio.NewReader(bytes.NewReader(data)), memo: make(map[uint32]any)}
	return decoder.decode()
}

type pickleMark struct{}

type pickleDecoder struct {
	reader *bufio.Reader
	stack  []any
	memo   map[uint32]any
	nextID uint32
}

func (p *pickleDecoder) decode() (any, error) {
	for count := 0; count < 10_000_000; count++ {
		opcode, err := p.reader.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("truncated pickle: %w", err)
		}
		switch opcode {
		case 0x80:
			if _, err := p.reader.ReadByte(); err != nil {
				return nil, err
			}
		case 0x95:
			frameSize, err := readPickleUint64(p.reader)
			if err != nil {
				return nil, err
			}
			if frameSize > uint64(MaxSourceBytes) {
				return nil, errors.New("pickle frame exceeds the source size limit")
			}
		case '.':
			if len(p.stack) != 1 {
				return nil, errors.New("pickle stack is invalid")
			}
			return p.stack[0], nil
		case '(':
			p.stack = append(p.stack, pickleMark{})
		case 'N':
			p.push(nil)
		case 0x88:
			p.push(true)
		case 0x89:
			p.push(false)
		case 'I':
			line, err := p.line()
			if err != nil {
				return nil, err
			}
			if line == "00" || line == "01" {
				p.push(line == "01")
			} else {
				value, err := strconv.ParseInt(line, 10, 64)
				if err != nil {
					return nil, errors.New("pickle integer is invalid")
				}
				p.push(value)
			}
		case 'J':
			value, err := readPickleUint32(p.reader)
			if err != nil {
				return nil, err
			}
			p.push(int64(int32(value)))
		case 'K':
			value, err := p.reader.ReadByte()
			if err != nil {
				return nil, err
			}
			p.push(int64(value))
		case 'M':
			value, err := readPickleUint16(p.reader)
			if err != nil {
				return nil, err
			}
			p.push(int64(value))
		case 0x8a, 0x8b:
			var size uint64
			if opcode == 0x8a {
				length, err := p.reader.ReadByte()
				if err != nil {
					return nil, err
				}
				size = uint64(length)
			} else {
				length, err := readPickleUint32(p.reader)
				if err != nil {
					return nil, err
				}
				size = uint64(length)
			}
			data, err := p.readBytes(size)
			if err != nil {
				return nil, err
			}
			value, err := decodePickleInt(data)
			if err != nil {
				return nil, err
			}
			p.push(value)
		case 'F':
			line, err := p.line()
			if err != nil {
				return nil, err
			}
			value, err := strconv.ParseFloat(line, 64)
			if err != nil {
				return nil, errors.New("pickle float is invalid")
			}
			p.push(value)
		case 'G':
			var data [8]byte
			if _, err := io.ReadFull(p.reader, data[:]); err != nil {
				return nil, err
			}
			p.push(math.Float64frombits(binary.BigEndian.Uint64(data[:])))
		case 'S':
			line, err := p.line()
			if err != nil {
				return nil, err
			}
			value, err := decodePickleString(line)
			if err != nil {
				return nil, errors.New("pickle string is invalid")
			}
			p.push(value)
		case 'V':
			line, err := p.line()
			if err != nil {
				return nil, err
			}
			p.push(line)
		case 'U':
			size, err := p.reader.ReadByte()
			if err != nil {
				return nil, err
			}
			value, err := p.readBytes(uint64(size))
			if err != nil {
				return nil, err
			}
			p.push(string(value))
		case 'T', 'X':
			size, err := readPickleUint32(p.reader)
			if err != nil {
				return nil, err
			}
			value, err := p.readBytes(uint64(size))
			if err != nil {
				return nil, err
			}
			p.push(string(value))
		case 0x8c:
			size, err := p.reader.ReadByte()
			if err != nil {
				return nil, err
			}
			value, err := p.readBytes(uint64(size))
			if err != nil {
				return nil, err
			}
			p.push(string(value))
		case 0x8d:
			size, err := readPickleUint64(p.reader)
			if err != nil {
				return nil, err
			}
			value, err := p.readBytes(size)
			if err != nil {
				return nil, err
			}
			p.push(string(value))
		case ']', ')', '}':
			switch opcode {
			case ']':
				p.push([]any{})
			case ')':
				p.push([]any{})
			default:
				p.push(map[string]any{})
			}
		case 0x85, 0x86, 0x87:
			count := int(opcode - 0x84)
			if len(p.stack) < count {
				return nil, errors.New("pickle tuple stack underflow")
			}
			start := len(p.stack) - count
			items := append([]any(nil), p.stack[start:]...)
			p.stack = p.stack[:start]
			p.push(items)
		case 'l', 't', 'd':
			values, err := p.popMark()
			if err != nil {
				return nil, err
			}
			if opcode == 'd' {
				mapping, err := pickleMap(values)
				if err != nil {
					return nil, err
				}
				p.push(mapping)
			} else {
				p.push(values)
			}
		case 'a':
			value, err := p.pop()
			if err != nil {
				return nil, err
			}
			list, ok := p.peek().([]any)
			if !ok {
				return nil, errors.New("pickle APPEND target is not a list")
			}
			p.stack[len(p.stack)-1] = append(list, value)
		case 'e':
			values, err := p.popMark()
			if err != nil {
				return nil, err
			}
			list, err := p.pop()
			if err != nil || list == nil {
				return nil, errors.New("pickle APPENDS target is missing")
			}
			items, ok := list.([]any)
			if !ok {
				return nil, errors.New("pickle APPENDS target is not a list")
			}
			p.push(append(items, values...))
		case 's':
			value, err := p.pop()
			if err != nil {
				return nil, err
			}
			key, err := p.pop()
			if err != nil {
				return nil, err
			}
			mapping, ok := p.peek().(map[string]any)
			keyText, keyOK := key.(string)
			if !ok || !keyOK {
				return nil, errors.New("pickle SETITEM requires a primitive dictionary and string key")
			}
			mapping[keyText] = value
		case 'u':
			values, err := p.popMark()
			if err != nil {
				return nil, err
			}
			mapping, ok := p.peek().(map[string]any)
			if !ok {
				return nil, errors.New("pickle SETITEMS target is not a dictionary")
			}
			items, err := pickleMap(values)
			if err != nil {
				return nil, err
			}
			for key, value := range items {
				mapping[key] = value
			}
		case 'q', 'r', 'p', 0x94:
			var id uint32
			switch opcode {
			case 'q':
				value, err := p.reader.ReadByte()
				if err != nil {
					return nil, err
				}
				id = uint32(value)
			case 'p':
				line, err := p.line()
				if err != nil {
					return nil, err
				}
				value, err := strconv.ParseUint(line, 10, 32)
				if err != nil {
					return nil, err
				}
				id = uint32(value)
			case 'r':
				value, err := readPickleUint32(p.reader)
				if err != nil {
					return nil, err
				}
				id = value
			default:
				id = p.nextID
				p.nextID++
			}
			if opcode == 0x94 {
				if len(p.stack) == 0 {
					return nil, errors.New("pickle MEMOIZE stack is empty")
				}
				p.memo[id] = p.stack[len(p.stack)-1]
			} else {
				value, err := p.peekValue()
				if err != nil {
					return nil, err
				}
				p.memo[id] = value
			}
			if id >= p.nextID {
				p.nextID = id + 1
			}
		case 'h', 'j', 'g':
			var id uint32
			switch opcode {
			case 'h':
				value, err := p.reader.ReadByte()
				if err != nil {
					return nil, err
				}
				id = uint32(value)
			case 'j':
				value, err := readPickleUint32(p.reader)
				if err != nil {
					return nil, err
				}
				id = value
			default:
				line, err := p.line()
				if err != nil {
					return nil, err
				}
				value, err := strconv.ParseUint(line, 10, 32)
				if err != nil {
					return nil, err
				}
				id = uint32(value)
			}
			value, ok := p.memo[id]
			if !ok {
				return nil, errors.New("pickle memo reference is invalid")
			}
			p.push(value)
		case '0':
			if _, err := p.pop(); err != nil {
				return nil, err
			}
		case '1':
			if _, err := p.popMark(); err != nil {
				return nil, err
			}
		case '2':
			value, err := p.peekValue()
			if err != nil {
				return nil, err
			}
			p.push(value)
		default:
			return nil, fmt.Errorf("unsupported or unsafe pickle opcode 0x%02x", opcode)
		}
	}
	return nil, errors.New("pickle opcode limit exceeded")
}

func (p *pickleDecoder) line() (string, error) {
	value, err := p.reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	if len(value) > 1<<20 {
		return "", errors.New("pickle line exceeds 1 MiB")
	}
	return strings.TrimSuffix(value, "\n"), nil
}

func (p *pickleDecoder) readBytes(size uint64) ([]byte, error) {
	if size > 20<<20 {
		return nil, errors.New("pickle value exceeds 20 MiB")
	}
	value := make([]byte, int(size))
	if _, err := io.ReadFull(p.reader, value); err != nil {
		return nil, err
	}
	return value, nil
}

func (p *pickleDecoder) push(value any) { p.stack = append(p.stack, value) }
func (p *pickleDecoder) peek() any {
	if len(p.stack) == 0 {
		return nil
	}
	return p.stack[len(p.stack)-1]
}
func (p *pickleDecoder) pop() (any, error) {
	if len(p.stack) == 0 {
		return nil, errors.New("pickle stack underflow")
	}
	index := len(p.stack) - 1
	value := p.stack[index]
	p.stack = p.stack[:index]
	return value, nil
}
func (p *pickleDecoder) peekValue() (any, error) {
	if len(p.stack) == 0 {
		return nil, errors.New("pickle stack underflow")
	}
	return p.stack[len(p.stack)-1], nil
}
func (p *pickleDecoder) popMark() ([]any, error) {
	for index := len(p.stack) - 1; index >= 0; index-- {
		if _, ok := p.stack[index].(pickleMark); ok {
			values := append([]any(nil), p.stack[index+1:]...)
			p.stack = p.stack[:index]
			return values, nil
		}
	}
	return nil, errors.New("pickle MARK is missing")
}
func pickleMap(values []any) (map[string]any, error) {
	if len(values)%2 != 0 {
		return nil, errors.New("pickle dictionary has an odd item count")
	}
	result := make(map[string]any, len(values)/2)
	for index := 0; index < len(values); index += 2 {
		key, ok := values[index].(string)
		if !ok {
			return nil, errors.New("pickle dictionary keys must be strings")
		}
		result[key] = values[index+1]
	}
	return result, nil
}

func readPickleUint16(reader io.Reader) (uint16, error) {
	var data [2]byte
	_, err := io.ReadFull(reader, data[:])
	return binary.LittleEndian.Uint16(data[:]), err
}
func readPickleUint32(reader io.Reader) (uint32, error) {
	var data [4]byte
	_, err := io.ReadFull(reader, data[:])
	return binary.LittleEndian.Uint32(data[:]), err
}
func readPickleUint64(reader io.Reader) (uint64, error) {
	var data [8]byte
	_, err := io.ReadFull(reader, data[:])
	return binary.LittleEndian.Uint64(data[:]), err
}

func decodePickleInt(data []byte) (int64, error) {
	if len(data) > 8 {
		return 0, errors.New("pickle integer exceeds 64 bits")
	}
	var value uint64
	for index := len(data) - 1; index >= 0; index-- {
		value = value<<8 | uint64(data[index])
	}
	if len(data) > 0 && len(data) < 8 && data[len(data)-1]&0x80 != 0 {
		value |= ^uint64(0) << uint(len(data)*8)
	}
	return int64(value), nil
}
