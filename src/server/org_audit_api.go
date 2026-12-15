package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

const (
	organizationAuditDefaultPageSize = 50
	organizationAuditMaximumPageSize = 100
	organizationAuditMaximumExport   = 10000
	organizationAuditExportTTL       = 24 * time.Hour
)

type organizationAuditPrincipal struct {
	org        store.Organization
	user       store.User
	admin      store.Admin
	isAdmin    bool
	session    store.UserSession
	adminSess  store.Session
	adminScope string
	userScope  string
	orgScope   string
}

type organizationAuditExportInfo struct {
	OrgID      string    `json:"org_id"`
	OrgSlug    string    `json:"org_slug"`
	Exported   time.Time `json:"exported_at"`
	ExportedBy string    `json:"exported_by"`
	DateRange  struct {
		From string `json:"from,omitempty"`
		To   string `json:"to,omitempty"`
	} `json:"date_range"`
	TotalEvents int    `json:"total_events"`
	Hash        string `json:"hash"`
}

func (a *App) organizationAuditAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := a.organizationAuditPrincipal(w, r)
	if !ok {
		return
	}
	if principal.isAdmin {
		a.recordOrganizationAuditView(r, principal)
	}
	if r.Method == http.MethodGet {
		if err := a.Store.PruneOrganizationAudit(r.Context(), principal.org.ID, time.Now().UTC()); err != nil {
			a.internalError(w, r, err)
			return
		}
		filter, page, err := organizationAuditFilterFromRequest(r)
		if err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Audit filters or pagination are invalid.")
			return
		}
		items, total, err := a.Store.ListOrganizationAudit(r.Context(), principal.org.ID, filter)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"events": items, "page": page, "per_page": filter.Limit, "total": total}})
		return
	}
	w.Header().Set("Allow", "GET")
	writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not allowed.")
}

func (a *App) organizationAuditExportAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := a.organizationAuditPrincipal(w, r)
	if !ok {
		return
	}
	if principal.isAdmin {
		a.recordOrganizationAuditView(r, principal)
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not allowed.")
		return
	}
	if !principal.canWrite() {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow export requests.")
		return
	}
	if !a.organizationAuditCSRFValid(r, principal) {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Request verification failed.")
		return
	}
	a.organizationAuditExportRequest(w, r, principal)
}

func (a *App) organizationAuditRetentionAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := a.organizationAuditPrincipal(w, r)
	if !ok {
		return
	}
	if principal.isAdmin {
		a.recordOrganizationAuditView(r, principal)
	}
	if r.Method == http.MethodGet {
		retention, err := a.Store.OrganizationAuditRetention(r.Context(), principal.org.ID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"retention_days": retention}})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not allowed.")
		return
	}
	if principal.isAdmin || principal.org.YourRole != "owner" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Only the organization owner may update audit retention.")
		return
	}
	if !principal.canWrite() {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow retention changes.")
		return
	}
	if !a.organizationAuditCSRFValid(r, principal) {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Request verification failed.")
		return
	}
	var input struct {
		RetentionDays *int `json:"retention_days"`
	}
	if err := decodeOrganizationAuditJSON(w, r, &input); err != nil || input.RetentionDays == nil || *input.RetentionDays < 90 {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Retention must be an integer of at least 90 days.")
		return
	}
	if err := a.Store.SetOrganizationAuditRetention(r.Context(), principal.org.ID, *input.RetentionDays); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Retention must be an integer of at least 90 days and fit in a time duration.")
		return
	}
	a.recordAudit(r, audit.Entry{Event: "org.audit_retention_updated", Category: "organizations", Severity: "info", Actor: audit.Actor{Type: "user", ID: principal.user.ID}, Target: map[string]any{"type": "organization", "id": principal.org.ID, "org_id": principal.org.ID}, Details: map[string]any{"retention_days": *input.RetentionDays}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"retention_days": *input.RetentionDays}})
}

func (a *App) organizationAuditExportDownloadAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := a.organizationAuditPrincipal(w, r)
	if !ok {
		return
	}
	if principal.isAdmin {
		a.recordOrganizationAuditView(r, principal)
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not allowed.")
		return
	}
	item, err := a.Store.OrganizationAuditExport(r.Context(), principal.org.ID, chi.URLParam(r, "id"))
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Audit export was not found or has expired.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	contentType, extension := organizationAuditExportType(item.Format)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="organization-audit-`+principal.org.Slug+`-`+item.ID+extension+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(item.Payload)))
	_, _ = w.Write(item.Payload)
}

func (a *App) organizationAuditPrincipal(w http.ResponseWriter, r *http.Request) (organizationAuditPrincipal, bool) {
	if a.Store == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization audit storage is unavailable.")
		return organizationAuditPrincipal{}, false
	}
	principal := organizationAuditPrincipal{}
	principal.adminSess, principal.admin, principal.isAdmin = a.currentAdmin(r)
	if !principal.isAdmin {
		if admin, token, ok := a.adminAPIIdentity(r); ok {
			principal.admin, principal.isAdmin = admin, true
			principal.adminScope = token.Scope
		}
	}
	if !principal.isAdmin {
		principal.session, principal.user, _ = a.currentUser(r)
		if principal.user.ID == "" {
			writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
			return organizationAuditPrincipal{}, false
		}
		if token, ok := r.Context().Value(organizationTokenContextKey{}).(organizationTokenPrincipal); ok {
			principal.orgScope = token.Token.Scope
		} else if fields := strings.Fields(r.Header.Get("Authorization")); len(fields) == 2 && strings.EqualFold(fields[0], "Bearer") && strings.HasPrefix(fields[1], userTokenPrefix) {
			if token, err := a.Store.UserAPITokenByHash(r.Context(), service.HashToken(fields[1]), time.Now()); err == nil {
				principal.userScope = token.Scope
			}
		}
	}
	viewerID := principal.user.ID
	org, err := a.Store.OrganizationBySlug(r.Context(), chi.URLParam(r, "slug"), viewerID, principal.isAdmin)
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Organization was not found.")
		return organizationAuditPrincipal{}, false
	}
	if err != nil {
		a.internalError(w, r, err)
		return organizationAuditPrincipal{}, false
	}
	if !principal.isAdmin && org.YourRole != "owner" && org.YourRole != "admin" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Organization owner or admin access is required.")
		return organizationAuditPrincipal{}, false
	}
	principal.org = org
	return principal, true
}

func (a *App) organizationAuditCSRFValid(r *http.Request, principal organizationAuditPrincipal) bool {
	if principal.isAdmin {
		if principal.adminSess.TokenHash == "" {
			return true
		}
		return a.validSessionCSRF(r, principal.adminSess)
	}
	if principal.session.TokenHash == "" {
		return true
	}
	cookie, err := r.Cookie(userCSRFCookie)
	if err != nil || principal.session.CSRFHash == "" || !service.CSRFMatches(cookie.Value, principal.session.CSRFHash) {
		return false
	}
	token := r.Header.Get("X-CSRF-Token")
	if token == "" {
		token = r.FormValue("csrf_token")
	}
	return subtleCompare(cookie.Value, token) == 1
}

func (principal organizationAuditPrincipal) canWrite() bool {
	return principal.adminScope != "read" && principal.userScope != "read" && principal.orgScope != "read"
}

func (a *App) recordOrganizationAuditView(r *http.Request, principal organizationAuditPrincipal) {
	a.recordAudit(r, audit.Entry{Event: "admin.org_audit_viewed", Category: "security", Severity: "info", Actor: audit.Actor{Type: "admin", ID: principal.admin.Username}, Target: map[string]any{"type": "organization", "id": principal.org.ID, "slug": principal.org.Slug, "org_id": principal.org.ID}, Result: "success"})
}

func (a *App) organizationAuditExportRequest(w http.ResponseWriter, r *http.Request, principal organizationAuditPrincipal) {
	var input struct {
		Format string `json:"format"`
		From   string `json:"from"`
		To     string `json:"to"`
		Event  string `json:"event"`
		Actor  string `json:"actor"`
		Target string `json:"target"`
		Search string `json:"search"`
	}
	if err := decodeOrganizationAuditJSON(w, r, &input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid export request is required.")
		return
	}
	input.Format = strings.ToLower(strings.TrimSpace(input.Format))
	if input.Format == "" {
		input.Format = "json"
	}
	if input.Format != "json" && input.Format != "csv" && input.Format != "pdf" {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Export format must be json, csv, or pdf.")
		return
	}
	from, err := parseOrganizationAuditTime(input.From)
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The start date must be an RFC 3339 timestamp.")
		return
	}
	to, err := parseOrganizationAuditTime(input.To)
	if err != nil || (!from.IsZero() && !to.IsZero() && from.After(to)) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The end date must be an RFC 3339 timestamp after the start date.")
		return
	}
	filter := store.OrganizationAuditFilter{Event: strings.TrimSpace(input.Event), Actor: strings.TrimSpace(input.Actor), Target: strings.TrimSpace(input.Target), Search: strings.TrimSpace(input.Search), From: from, To: to, Limit: 100}
	if len(filter.Event) > 255 || len(filter.Actor) > 255 || len(filter.Target) > 4096 || len(filter.Search) > 4096 {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Audit export filters exceed their maximum length.")
		return
	}
	firstPage, total, err := a.Store.ListOrganizationAudit(r.Context(), principal.org.ID, filter)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if total > organizationAuditMaximumExport {
		writeAPIError(w, http.StatusRequestEntityTooLarge, "EXPORT_TOO_LARGE", "Narrow the date range or filters to export no more than 10,000 events.")
		return
	}
	events := make([]store.OrganizationAuditEvent, 0, total)
	encodedSize := 0
	appendPage := func(page []store.OrganizationAuditEvent) bool {
		for _, event := range page {
			encoded, marshalErr := json.Marshal(event)
			if marshalErr != nil {
				return false
			}
			encodedSize += len(encoded) + 1
			if encodedSize > 16<<20 {
				return false
			}
			events = append(events, event)
		}
		return true
	}
	if !appendPage(firstPage) {
		writeAPIError(w, http.StatusRequestEntityTooLarge, "EXPORT_TOO_LARGE", "The selected events exceed the 16 MiB export limit.")
		return
	}
	for offset := len(events); offset < total; offset += filter.Limit {
		filter.Offset = offset
		page, _, listErr := a.Store.ListOrganizationAudit(r.Context(), principal.org.ID, filter)
		if listErr != nil {
			a.internalError(w, r, listErr)
			return
		}
		if !appendPage(page) {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "EXPORT_TOO_LARGE", "The selected events exceed the 16 MiB export limit.")
			return
		}
	}
	created := time.Now().UTC()
	actorType := "user"
	actor := principal.user.ID
	if principal.isAdmin {
		actorType = "admin"
		actor = principal.admin.Username
	}
	payload, err := renderOrganizationAuditExport(input.Format, principal.org, actor, created, from, to, events)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if len(payload) > 16<<20 {
		writeAPIError(w, http.StatusRequestEntityTooLarge, "EXPORT_TOO_LARGE", "The generated audit export exceeds 16 MiB.")
		return
	}
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		a.internalError(w, r, err)
		return
	}
	id := hex.EncodeToString(idBytes)
	export := store.OrganizationAuditExport{ID: id, Format: input.Format, Payload: payload, CreatedAt: created, ExpiresAt: created.Add(organizationAuditExportTTL)}
	if err := a.Store.CreateOrganizationAuditExport(r.Context(), principal.org.ID, export); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "org.audit_export_created", Category: "organizations", Severity: "info", Actor: audit.Actor{Type: actorType, ID: actor}, Target: map[string]any{"type": "audit_export", "id": id, "org_id": principal.org.ID}, Details: map[string]any{"format": input.Format, "event_count": len(events)}, Result: "success"})
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"id": id, "status": "ready", "format": input.Format, "event_count": len(events), "download_url": "/api/" + a.configSnapshot().Server.APIVersion + "/orgs/" + url.PathEscape(principal.org.Slug) + "/security/audit/export/" + id, "expires_at": export.ExpiresAt}})
}

func organizationAuditFilterFromRequest(r *http.Request) (store.OrganizationAuditFilter, int, error) {
	query := r.URL.Query()
	page := 1
	if value := query.Get("page"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 1000000 {
			return store.OrganizationAuditFilter{}, 0, errors.New("invalid page")
		}
		page = parsed
	}
	limit := organizationAuditDefaultPageSize
	if value := query.Get("per_page"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > organizationAuditMaximumPageSize {
			return store.OrganizationAuditFilter{}, 0, errors.New("invalid page size")
		}
		limit = parsed
	}
	from, err := parseOrganizationAuditTime(query.Get("from"))
	if err != nil {
		return store.OrganizationAuditFilter{}, 0, err
	}
	to, err := parseOrganizationAuditTime(query.Get("to"))
	if err != nil || (!from.IsZero() && !to.IsZero() && from.After(to)) {
		return store.OrganizationAuditFilter{}, 0, errors.New("invalid date range")
	}
	filter := store.OrganizationAuditFilter{Event: strings.TrimSpace(query.Get("event")), Actor: strings.TrimSpace(query.Get("actor")), Target: strings.TrimSpace(query.Get("target")), Search: strings.TrimSpace(query.Get("q")), From: from, To: to, Limit: limit, Offset: (page - 1) * limit}
	if len(filter.Event) > 255 || len(filter.Actor) > 255 || len(filter.Target) > 4096 || len(filter.Search) > 4096 {
		return store.OrganizationAuditFilter{}, 0, errors.New("audit filter exceeds maximum length")
	}
	return filter, page, nil
}

func parseOrganizationAuditTime(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, nil
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, err
	}
	return parsed.UTC(), nil
}

func decodeOrganizationAuditJSON(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("multiple JSON values")
	}
	return nil
}

func renderOrganizationAuditExport(format string, org store.Organization, actor string, created, from, to time.Time, events []store.OrganizationAuditEvent) ([]byte, error) {
	eventData, err := json.Marshal(events)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(eventData)
	info := organizationAuditExportInfo{OrgID: org.ID, OrgSlug: org.Slug, Exported: created, ExportedBy: actor, TotalEvents: len(events), Hash: "sha256:" + hex.EncodeToString(digest[:])}
	if !from.IsZero() {
		info.DateRange.From = from.Format(time.RFC3339)
	}
	if !to.IsZero() {
		info.DateRange.To = to.Format(time.RFC3339)
	}
	if format == "csv" {
		return renderOrganizationAuditCSV(info, events)
	}
	if format == "pdf" {
		return renderOrganizationAuditPDF(info, events), nil
	}
	return json.MarshalIndent(map[string]any{"export_info": info, "events": events}, "", "  ")
}

func renderOrganizationAuditCSV(info organizationAuditExportInfo, events []store.OrganizationAuditEvent) ([]byte, error) {
	var output bytes.Buffer
	writer := csv.NewWriter(&output)
	metadata := [][]string{
		{"export_info", "org_id", info.OrgID},
		{"export_info", "org_slug", info.OrgSlug},
		{"export_info", "exported_at", info.Exported.UTC().Format(time.RFC3339Nano)},
		{"export_info", "exported_by", info.ExportedBy},
		{"export_info", "date_from", info.DateRange.From},
		{"export_info", "date_to", info.DateRange.To},
		{"export_info", "total_events", strconv.Itoa(info.TotalEvents)},
		{"export_info", "hash", info.Hash},
		{},
	}
	for _, row := range metadata {
		if err := writer.Write(row); err != nil {
			return nil, err
		}
	}
	if err := writer.Write([]string{"id", "timestamp", "event", "category", "severity", "actor_type", "actor_id", "target", "details", "result", "node_id", "reason", "source", "source_ip", "user_agent"}); err != nil {
		return nil, err
	}
	for _, event := range events {
		if err := writer.Write([]string{event.ID, event.CreatedAt.UTC().Format(time.RFC3339Nano), event.Event, event.Category, event.Severity, event.ActorType, event.Actor, string(event.Target), string(event.Details), event.Result, event.NodeID, event.Reason, event.Source, event.SourceIP, event.UserAgent}); err != nil {
			return nil, err
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func organizationAuditExportType(format string) (string, string) {
	switch format {
	case "csv":
		return "text/csv; charset=utf-8", ".csv"
	case "pdf":
		return "application/pdf", ".pdf"
	default:
		return "application/json", ".json"
	}
}

func renderOrganizationAuditPDF(info organizationAuditExportInfo, events []store.OrganizationAuditEvent) []byte {
	lines := []string{
		"Organization security audit: " + info.OrgSlug,
		"Organization ID: " + info.OrgID,
		"Generated: " + info.Exported.UTC().Format(time.RFC3339),
		"Exported by: " + info.ExportedBy,
		"Range: " + info.DateRange.From + " - " + info.DateRange.To,
		"Events: " + strconv.Itoa(info.TotalEvents),
		"Hash: " + info.Hash,
		"",
	}
	for _, event := range events {
		lines = append(lines, wrapPDFText(event.ID+" | "+event.CreatedAt.UTC().Format(time.RFC3339)+" | "+event.Event+" | "+event.Category+" | "+event.Severity+" | "+event.ActorType+":"+event.Actor+" | "+string(event.Target)+" | "+string(event.Details)+" | "+event.Result+" | "+event.NodeID+" | "+event.Reason+" | "+event.Source+" | "+event.SourceIP+" | "+event.UserAgent, 88)...)
	}
	if len(lines) == 8 {
		lines = append(lines, "No events matched the requested filters.")
	}
	const linesPerPage = 48
	pageCount := (len(lines) + linesPerPage - 1) / linesPerPage
	objects := make([][]byte, 3+pageCount*2)
	objects[0] = []byte("<< /Type /Catalog /Pages 2 0 R >>")
	objects[2] = []byte("<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
	pageRefs := make([]string, 0, pageCount)
	for page := 0; page < pageCount; page++ {
		pageObject := 4 + page*2
		contentObject := pageObject + 1
		pageRefs = append(pageRefs, fmt.Sprintf("%d 0 R", pageObject))
		start := page * linesPerPage
		end := start + linesPerPage
		if end > len(lines) {
			end = len(lines)
		}
		var content strings.Builder
		content.WriteString("BT /F1 9 Tf 36 756 Td 12 TL\n")
		for _, line := range lines[start:end] {
			content.WriteByte('(')
			content.WriteString(pdfLiteral(line))
			content.WriteString(") Tj T*\n")
		}
		content.WriteString("ET")
		stream := content.String()
		objects[pageObject-1] = []byte(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>", contentObject))
		objects[contentObject-1] = []byte(fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(stream), stream))
	}
	objects[1] = []byte("<< /Type /Pages /Kids [" + strings.Join(pageRefs, " ") + fmt.Sprintf("] /Count %d >>", pageCount))
	var output bytes.Buffer
	output.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	offsets := make([]int, len(objects)+1)
	for index, object := range objects {
		offsets[index+1] = output.Len()
		fmt.Fprintf(&output, "%d 0 obj\n%s\nendobj\n", index+1, object)
	}
	xrefOffset := output.Len()
	fmt.Fprintf(&output, "xref\n0 %d\n0000000000 65535 f \n", len(objects)+1)
	for index := 1; index < len(offsets); index++ {
		fmt.Fprintf(&output, "%010d 00000 n \n", offsets[index])
	}
	fmt.Fprintf(&output, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xrefOffset)
	return output.Bytes()
}

func wrapPDFText(value string, width int) []string {
	clean := strings.Map(func(char rune) rune {
		if char < 32 || char > 126 {
			return '?'
		}
		return char
	}, value)
	if width < 1 || clean == "" {
		return []string{clean}
	}
	wrapped := make([]string, 0, (len(clean)+width-1)/width)
	for len(clean) > width {
		wrapped = append(wrapped, clean[:width])
		clean = clean[width:]
	}
	return append(wrapped, clean)
}

func pdfLiteral(value string) string {
	var result strings.Builder
	for _, char := range value {
		if char < 32 || char > 126 {
			char = '?'
		}
		if char == '(' || char == ')' || char == '\\' {
			result.WriteByte('\\')
		}
		result.WriteRune(char)
	}
	return result.String()
}

func appendOrganizationAuditEntry(ctx context.Context, data *store.Store, entry audit.Entry) error {
	if data == nil || entry.Target == nil {
		return nil
	}
	entry = audit.SanitizeEntry(entry)
	orgID, ok := entry.Target["org_id"].(string)
	if !ok || orgID == "" {
		return nil
	}
	if entry.ID == "" {
		id := make([]byte, 16)
		if _, err := rand.Read(id); err != nil {
			return err
		}
		entry.ID = hex.EncodeToString(id)
	}
	created := time.Now().UTC()
	if entry.Time != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, entry.Time); err == nil {
			created = parsed.UTC()
		}
	}
	target, err := json.Marshal(entry.Target)
	if err != nil {
		return err
	}
	details, err := json.Marshal(entry.Details)
	if err != nil {
		return err
	}
	return data.AppendOrganizationAudit(ctx, orgID, store.OrganizationAuditEvent{ID: entry.ID, Event: entry.Event, Category: entry.Category, Severity: entry.Severity, ActorType: entry.Actor.Type, Actor: entry.Actor.ID, Target: target, Details: details, Result: entry.Result, NodeID: entry.NodeID, Reason: entry.Reason, Source: entry.Source, SourceIP: entry.Actor.IP, UserAgent: entry.Actor.UserAgent, CreatedAt: created})
}
