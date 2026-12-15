package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type createSecurityBreachRequest struct {
	OccurredAt      string   `json:"occurred_at"`
	DiscoveredAt    string   `json:"discovered_at"`
	Severity        string   `json:"severity"`
	Type            string   `json:"type"`
	Summary         string   `json:"summary"`
	Description     string   `json:"description"`
	Containment     string   `json:"containment"`
	DetectionMethod string   `json:"detection_method"`
	AffectedData    []string `json:"affected_data"`
	AffectedCount   int      `json:"affected_count"`
}

type updateSecurityBreachRequest struct {
	Status      *string `json:"status"`
	Containment *string `json:"containment"`
}

func (a *App) securityBreachesAPI(w http.ResponseWriter, r *http.Request) {
	mutating := r.Method == http.MethodPost || r.Method == http.MethodPatch
	identity, ok := a.complianceAPIAuth(w, r, mutating)
	if !ok {
		return
	}
	id := chi.URLParam(r, "breach_id")
	action := chi.URLParam(r, "action")
	if action == "" && r.Method == http.MethodPost {
		segments := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(segments) > 0 {
			action = segments[len(segments)-1]
		}
	}
	if id == "" {
		a.securityBreachesCollectionAPI(w, r, identity)
		return
	}
	if action != "" {
		a.securityBreachActionAPI(w, r, id, action, identity)
		return
	}
	switch r.Method {
	case http.MethodGet:
		item, err := a.Store.SecurityBreachByID(r.Context(), id)
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Breach not found.")
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": item})
	case http.MethodPatch:
		a.updateSecurityBreachAPI(w, r, id, identity)
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH for a breach.")
	}
}

func (a *App) securityBreachesCollectionAPI(w http.ResponseWriter, r *http.Request, identity clientAdminIdentity) {
	switch r.Method {
	case http.MethodGet:
		items, err := a.Store.ListSecurityBreaches(r.Context())
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"items": items}})
	case http.MethodPost:
		var input createSecurityBreachRequest
		if err := decodeComplianceJSON(r, &input); err != nil || !validBreachSeverity(input.Severity) || !validComplianceText(input.Type, 1, 128) || !validComplianceText(input.Summary, 1, 500) || !validComplianceText(input.Description, 1, 4000) || !validComplianceText(input.Containment, 0, 4000) || !validBreachDetectionMethod(input.DetectionMethod) || input.AffectedCount < 0 || input.AffectedCount > 1000000000 || !validBreachData(input.AffectedData) {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Breach details are invalid.")
			return
		}
		occurred, occurredErr := time.Parse(time.RFC3339, input.OccurredAt)
		discovered, discoveredErr := time.Parse(time.RFC3339, input.DiscoveredAt)
		_, occurredOffset := occurred.Zone()
		_, discoveredOffset := discovered.Zone()
		if occurredErr != nil || discoveredErr != nil || occurredOffset != 0 || discoveredOffset != 0 || occurred.After(discovered) {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Breach timestamps must be ordered RFC3339 UTC values.")
			return
		}
		now := time.Now().UTC()
		settings, err := config.ReadComplianceSettings(a.ConfigPath)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		compliance := make([]string, 0, len(settings))
		for standard, enabled := range settings {
			if enabled {
				compliance = append(compliance, standard)
			}
		}
		deadline := breachNotificationDeadline(input.Severity, now)
		item := store.SecurityBreach{ID: uuid.NewString(), Status: "detected", Severity: input.Severity, Type: strings.TrimSpace(input.Type), Summary: strings.TrimSpace(input.Summary), Description: strings.TrimSpace(input.Description), Containment: strings.TrimSpace(input.Containment), OccurredAt: occurred.UTC(), DiscoveredAt: discovered.UTC(), DetectedAt: now, DetectedBy: "system", DetectionMethod: input.DetectionMethod, AffectedData: input.AffectedData, AffectedCount: input.AffectedCount, AffectedUsers: input.AffectedCount, Compliance: compliance, NotifyDeadline: deadline, Timeline: []store.BreachEvent{}}
		item.DetectedBy = identity.admin.Username
		event := store.BreachEvent{ID: uuid.NewString(), Type: "detected", Description: "Breach reported.", Actor: identity.admin.Username, CreatedAt: now}
		if err := a.Store.CreateSecurityBreach(r.Context(), item, event); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "security.breach_reported", Category: "security", Severity: strings.ToLower(item.Severity), Actor: audit.Actor{Type: "admin", ID: identity.admin.Username}, Target: map[string]any{"type": "breach", "id": item.ID}, Details: map[string]any{"severity": item.Severity, "affected_count": item.AffectedCount}, Result: "success"})
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": item})
	default:
		w.Header().Set("Allow", "GET, POST")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or POST for breaches.")
	}
}

func (a *App) updateSecurityBreachAPI(w http.ResponseWriter, r *http.Request, id string, identity clientAdminIdentity) {
	var input updateSecurityBreachRequest
	if err := decodeComplianceJSON(r, &input); err != nil || (input.Status == nil && input.Containment == nil) || (input.Containment != nil && !validComplianceText(*input.Containment, 0, 4000)) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Breach update is invalid.")
		return
	}
	current, err := a.Store.SecurityBreachByID(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Breach not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	oldStatus := current.Status
	if input.Status != nil {
		if !validSecurityBreachStatus(*input.Status) || !validBreachTransition(current.Status, *input.Status) {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Breach status transition is invalid.")
			return
		}
		current.Status = *input.Status
	}
	if input.Containment != nil {
		current.Containment = strings.TrimSpace(*input.Containment)
	}
	now := time.Now().UTC()
	event := store.BreachEvent{ID: uuid.NewString(), Type: "updated", Description: "Breach status or containment notes updated.", Actor: identity.admin.Username, CreatedAt: now, Details: map[string]any{"old_status": oldStatus, "new_status": current.Status}}
	if err := a.Store.UpdateSecurityBreach(r.Context(), current, event); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "security.breach_updated", Category: "security", Severity: "info", Actor: audit.Actor{Type: "admin", ID: identity.admin.Username}, Target: map[string]any{"type": "breach", "id": current.ID}, Details: map[string]any{"old_status": oldStatus, "new_status": current.Status}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": current})
}

func (a *App) securityBreachActionAPI(w http.ResponseWriter, r *http.Request, id, action string, identity clientAdminIdentity) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use POST for breach lifecycle actions.")
		return
	}
	item, err := a.Store.SecurityBreachByID(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Breach not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	target := map[string]string{"investigate": "investigating", "contain": "contained", "notify": "notifying", "resolve": "resolved"}[action]
	if target == "" || !validBreachTransition(item.Status, target) {
		writeAPIError(w, http.StatusConflict, "CONFLICT", "The breach cannot transition through this action from its current status.")
		return
	}
	now := time.Now().UTC()
	switch action {
	case "contain":
		item.ContainedAt = &now
	case "notify":
		contact := strings.TrimSpace(a.configSnapshot().Server.Contact.Security.Email)
		if contact == "" {
			writeAPIError(w, http.StatusServiceUnavailable, "NOTIFICATION_UNAVAILABLE", "No security contact is configured.")
			return
		}
		message := service.EmailMessage{To: contact, Subject: "Security breach notification: " + item.Summary, Text: item.Description + "\n\nSeverity: " + item.Severity + "\nAffected users: " + strconv.Itoa(item.AffectedUsers) + "\nNotification deadline: " + item.NotifyDeadline.Format(time.RFC3339)}
		if err := a.sendEmail(r.Context(), message); err != nil {
			a.Logger.Warn("security breach notification delivery failed", "breach_id", item.ID)
			writeAPIError(w, http.StatusServiceUnavailable, "NOTIFICATION_UNAVAILABLE", "The security notification could not be sent.")
			return
		}
		item.NotifiedAt = &now
	case "resolve":
		item.ResolvedAt = &now
	}
	item.Status = target
	event := store.BreachEvent{ID: uuid.NewString(), Type: action, Description: "Breach " + action + " action completed.", Actor: identity.admin.Username, CreatedAt: now}
	if err := a.Store.UpdateSecurityBreach(r.Context(), item, event); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "security.breach_" + action, Category: "security", Severity: "info", Actor: audit.Actor{Type: "admin", ID: identity.admin.Username}, Target: map[string]any{"type": "breach", "id": item.ID}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": item})
}

func (a *App) securityBreachReadAPI(view string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := a.complianceAPIAuth(w, r, false); !ok {
			return
		}
		id := chi.URLParam(r, "breach_id")
		item, err := a.Store.SecurityBreachByID(r.Context(), id)
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Breach not found.")
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		switch view {
		case "timeline":
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"events": item.Timeline}})
		case "affected":
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"count": item.AffectedUsers, "items": []any{}}})
		case "report":
			identity, ok := a.complianceAPIAuth(w, r, false)
			if !ok {
				return
			}
			standard := strings.TrimSpace(r.URL.Query().Get("authority"))
			settings, err := config.ReadComplianceSettings(a.ConfigPath)
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			if standard == "" || !settings[standard] {
				writeAPIError(w, http.StatusUnprocessableEntity, "AUTHORITY_NOT_ENABLED", "Choose an enabled compliance standard.")
				return
			}
			format := r.URL.Query().Get("format")
			if format == "" {
				format = "json"
			}
			if format != "json" && format != "md" {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Format must be json or md.")
				return
			}
			report := map[string]any{"breach_id": item.ID, "standard": standard, "generated_at": time.Now().UTC(), "severity": item.Severity, "type": item.Type, "summary": item.Summary, "description": item.Description, "occurred_at": item.OccurredAt, "discovered_at": item.DiscoveredAt, "notify_deadline": item.NotifyDeadline, "affected_count": item.AffectedCount, "affected_data": item.AffectedData, "containment": item.Containment, "root_cause": item.RootCause, "remediation": item.Remediation, "notifications": map[string]int{"queued": 0, "sent": 0, "failed": 0}, "timeline": item.Timeline}
			a.recordAudit(r, audit.Entry{Event: "compliance.breach_report_generated", Category: "compliance", Severity: "info", Actor: audit.Actor{Type: "admin", ID: identity.admin.Username}, Target: map[string]any{"type": "breach", "id": item.ID}, Details: map[string]any{"standard": standard, "format": format}, Result: "success"})
			if format == "json" {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Disposition", `attachment; filename="breach-`+item.ID+`.json"`)
				_ = json.NewEncoder(w).Encode(report)
				return
			}
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="breach-`+item.ID+`.md"`)
			_, _ = fmt.Fprintf(w, "# Security breach report\n\n- Breach: %s\n- Standard: %s\n- Generated: %s\n- Severity: %s\n- Type: %s\n- Occurred: %s\n- Discovered: %s\n- Notification deadline: %s\n- Affected count: %d\n- Affected data: %s\n- Notifications queued/sent/failed: 0/0/0\n\n## Summary\n\n%s\n\n## Description\n\n%s\n\n## Containment\n\n%s\n\n## Root cause\n\n%s\n\n## Remediation\n\n%s\n", item.ID, standard, time.Now().UTC().Format(time.RFC3339), item.Severity, item.Type, item.OccurredAt.Format(time.RFC3339), item.DiscoveredAt.Format(time.RFC3339), item.NotifyDeadline.Format(time.RFC3339), item.AffectedCount, strings.Join(item.AffectedData, ", "), item.Summary, item.Description, item.Containment, item.RootCause, item.Remediation)
		default:
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Breach view not found.")
		}
	}
}

func validBreachSeverity(value string) bool {
	switch value {
	case "critical", "high", "medium", "low":
		return true
	default:
		return false
	}
}

func validBreachDetectionMethod(value string) bool {
	switch value {
	case "automated", "manual", "external":
		return true
	default:
		return false
	}
}

func validSecurityBreachStatus(value string) bool {
	switch value {
	case "detected", "investigating", "contained", "notifying", "remediated", "resolved":
		return true
	default:
		return false
	}
}

func validBreachTransition(current, next string) bool {
	if current == next {
		return true
	}
	return map[string]string{"detected": "investigating", "investigating": "contained", "contained": "notifying", "notifying": "remediated", "remediated": "resolved"}[current] == next
}

func validBreachData(values []string) bool {
	if len(values) == 0 || len(values) > 32 {
		return false
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || len(value) > 128 {
			return false
		}
		if _, exists := seen[value]; exists {
			return false
		}
		seen[value] = struct{}{}
	}
	return true
}

func breachNotificationDeadline(severity string, now time.Time) time.Time {
	duration := map[string]time.Duration{"critical": 0, "high": 24 * time.Hour, "medium": 72 * time.Hour, "low": 7 * 24 * time.Hour}[severity]
	return now.Add(duration)
}
