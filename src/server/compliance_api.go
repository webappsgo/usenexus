package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

type complianceReportSnapshot struct {
	ID          string           `json:"id"`
	GeneratedAt time.Time        `json:"generated_at"`
	Standards   []map[string]any `json:"standards"`
	Scores      map[string]*int  `json:"scores"`
	Findings    []map[string]any `json:"findings"`
}

type complianceControl struct {
	Standard    string
	Label       string
	Kind        string
	Evidence    string
	Remediation string
	Check       string
}
type complianceControlResult struct {
	ID          string `json:"id"`
	Requirement string `json:"requirement"`
	Kind        string `json:"kind"`
	Status      string `json:"status"`
	Evidence    string `json:"evidence"`
	Remediation string `json:"remediation,omitempty"`
}
type complianceStandardResult struct {
	Standard string                    `json:"standard"`
	Enabled  bool                      `json:"enabled"`
	Score    *int                      `json:"score"`
	Controls []complianceControlResult `json:"controls"`
}
type complianceFinding struct {
	ControlID   string `json:"control_id"`
	Evidence    string `json:"evidence"`
	Remediation string `json:"remediation"`
	Severity    string `json:"severity"`
}

var complianceInventory = []complianceControl{
	{"gdpr", "Cookie consent", "server", "server.privacy.consent and cookie consent handling", "Enable the consent banner and ensure non-essential features wait for consent.", "consent"},
	{"gdpr", "Data export", "server", "GET /users/data/export", "Enable user accounts and the data export endpoint.", "export"},
	{"gdpr", "Data deletion", "server", "POST /users/data/delete", "Enable user accounts and the data deletion endpoint.", "delete"},
	{"gdpr", "Consent tracking", "server", "compliance.consent_updated audit event", "Enable the tamper-evident audit log.", "audit"},
	{"gdpr", "Data residency", "operator", "Operator-configured allowed regions", "Document and enforce the deployment's allowed regions.", ""},
	{"gdpr", "Privacy policy", "server", "/server/privacy page", "Publish a privacy policy page.", "privacy_page"},
	{"gdpr", "DPO contact", "server", "server.contact.dpo.* and /server/dpo", "Configure DPO contact details and publish the DPO page.", "dpo"},
	{"gdpr", "Breach notification", "operator", "Audit log and security.* events", "Maintain the operator's 72-hour notification procedure.", ""},
	{"hipaa", "PHI encryption", "server", "AES-256-GCM enc:v1 values under server.security.encryption_key", "Configure a valid encryption key.", "encryption"},
	{"hipaa", "Audit trail", "server", "Tamper-evident audit log", "Enable and retain the tamper-evident audit log.", "audit"},
	{"hipaa", "Access controls", "server", "Role-based account and administrator authorization", "Enable accounts and restrict access to minimum necessary.", "access"},
	{"hipaa", "Session timeout", "server", "server.session.user.idle_timeout", "Set user idle timeout to 15 minutes or less.", "session"},
	{"hipaa", "MFA", "server", "server.security.mfa", "Require MFA for every user.", "mfa"},
	{"hipaa", "BAA tracking", "operator", "Operator-maintained BAA records", "Maintain Business Associate Agreements outside the server.", ""},
	{"hipaa", "Breach notification", "operator", "Audit log and security.* events", "Maintain the operator's 60-day notification procedure.", ""},
	{"soc2", "Change management", "operator", "Operator approval workflow", "Require approval for configuration changes.", ""},
	{"soc2", "Access reviews", "operator", "Operator access review records", "Perform and record quarterly access reviews.", ""},
	{"soc2", "Vulnerability management", "server", "Scheduled cve_update task", "Enable the scheduled CVE and Trivy update task.", "scheduler"},
	{"soc2", "Incident response", "operator", "Operator escalation procedures", "Document incident escalation paths.", ""},
	{"soc2", "Vendor management", "operator", "Operator third-party risk records", "Maintain third-party risk tracking.", ""},
	{"soc2", "Availability monitoring", "server", "/server/healthz and /server/metrics", "Enable health and metrics endpoints.", "availability"},
	{"pci_dss", "Cardholder data", "server", "Product card data handling policy (no card data stored or logged)", "Keep payment card data out of application storage and logs.", "card_data"},
	{"pci_dss", "Network segmentation", "operator", "Operator network boundaries", "Isolate the cardholder environment.", ""},
	{"pci_dss", "Password policy", "server", "server.security.password", "Set minimum length, complexity, and rotation policy.", "password"},
	{"pci_dss", "Session timeout", "server", "server.session.user.idle_timeout", "Set user idle timeout to 15 minutes or less.", "session"},
	{"pci_dss", "Audit logging", "server", "Tamper-evident audit log", "Enable audit logging and required retention.", "audit"},
	{"pci_dss", "Vulnerability scanning", "operator", "Operator quarterly scan records", "Perform and document quarterly vulnerability scans.", ""},
	{"pci_dss", "Penetration testing", "operator", "Operator annual penetration test records", "Perform and document annual penetration testing.", ""},
	{"ccpa", "Data disclosure", "server", "GET /users/data/export and server.privacy.data", "Enable account data export and maintain the disclosure inventory.", "export"},
	{"ccpa", "Opt-out of sale", "server", "server.privacy.data.sold and ccpa_opt_out", "Configure the sale setting and expose the required notice or opt-out.", "sold"},
	{"ccpa", "Right to delete", "server", "POST /users/data/delete", "Enable user accounts and the data deletion endpoint.", "delete"},
	{"ccpa", "Non-discrimination", "operator", "Operator service policy", "Do not deny service for exercising privacy rights.", ""},
	{"ccpa", "Privacy notice", "server", "server.privacy.data.sold and /server/privacy", "Publish the privacy notice with current sale practices.", "privacy_page"},
	{"ccpa", "Verification", "server", "Identity verification before user data requests", "Enable user accounts and fresh identity verification.", "verification"},
	{"ccpa", "Response time", "operator", "Operator request deadline tracking", "Fulfill requests within 45 days, or 90 days with extension.", ""},
	{"iso27001", "Risk assessment", "operator", "Operator risk register", "Maintain a documented risk register.", ""},
	{"iso27001", "Asset inventory", "operator", "Operator data asset inventory", "Track data assets and their owners.", ""},
	{"iso27001", "Access control", "server", "Role-based account and administrator authorization", "Enable accounts and least-privilege authorization.", "access"},
	{"iso27001", "Cryptography", "server", "AES-256-GCM at rest, TLS in transit, SHA-256 token hashes", "Configure encryption and TLS.", "encryption"},
	{"iso27001", "Operations security", "operator", "Operator change management and capacity planning", "Maintain change management and capacity procedures.", ""},
	{"iso27001", "Incident management", "operator", "Operator response procedures", "Document and maintain incident response procedures.", ""},
	{"iso27001", "Business continuity", "server", "Backup/restore commands and scheduled backups", "Configure and verify backups and restore procedures.", "backup"},
	{"iso27001", "Audit logging", "server", "Tamper-evident audit log", "Enable and retain audit logs for at least three years.", "audit"},
	{"fedramp", "Authorization level", "operator", "Operator impact categorization", "Establish and document the applicable authorization impact level.", ""},
	{"fedramp", "Continuous monitoring", "operator", "Operator security scanning", "Maintain continuous security monitoring.", ""},
	{"fedramp", "FIPS 140-2", "operator", "Operator cryptographic module evidence", "Use and document an approved cryptographic module.", ""},
	{"fedramp", "Data residency", "operator", "Operator US-only data center evidence", "Keep covered data in approved US data centers.", ""},
	{"fedramp", "Personnel security", "operator", "Operator background-check records", "Track required personnel background checks.", ""},
	{"fedramp", "Incident response", "operator", "Operator US-CERT procedures", "Maintain US-CERT incident notification procedures.", ""},
	{"fedramp", "Vulnerability scanning", "operator", "Operator monthly scan records", "Perform and document monthly vulnerability scans.", ""},
	{"fedramp", "Penetration testing", "operator", "Operator annual testing records", "Perform annual third-party penetration testing.", ""},
	{"fedramp", "POA&M tracking", "operator", "Operator POA&M records", "Maintain Plans of Action and Milestones.", ""},
	{"lgpd", "Legal basis", "operator", "Operator consent or legitimate-interest records", "Document the legal basis for each processing purpose.", ""},
	{"lgpd", "Data subject rights", "server", "Data export, deletion, and owner resource editing", "Enable user accounts and data request endpoints.", "export"},
	{"lgpd", "DPO requirement", "server", "server.contact.dpo.* and /server/dpo", "Configure DPO contact details and publish the DPO page.", "dpo"},
	{"lgpd", "International transfer", "operator", "Operator transfer safeguards", "Document adequacy or other transfer safeguards.", ""},
	{"lgpd", "Breach notification", "operator", "Audit log and security.* events", "Maintain ANPD breach notification procedures.", ""},
	{"lgpd", "Privacy notice", "server", "Localized /server/privacy page", "Publish a localized privacy notice.", "privacy_page"},
	{"lgpd", "Consent", "server", "Granular consent categories", "Enable the consent banner and granular preferences.", "consent"},
	{"lgpd", "Children's data", "operator", "Operator parental consent records", "Obtain required parental consent for minors.", ""},
	{"pipeda", "Consent", "server", "Consent banner opts in non-essential processing", "Enable opt-in consent for non-essential processing.", "consent"},
	{"pipeda", "Purpose limitation", "operator", "Operator purpose records", "Use data only for stated purposes.", ""},
	{"pipeda", "Access rights", "server", "GET /users/data/export", "Enable user accounts and data export.", "export"},
	{"pipeda", "Accuracy", "server", "Owner resource edit and delete APIs", "Enable account owners to correct their resources.", "access"},
	{"pipeda", "Retention limits", "server", "Privacy retention text and cleanup tasks", "Configure retention periods and cleanup tasks.", "retention"},
	{"pipeda", "Safeguards", "server", "Encryption, hashed tokens, and audit log", "Configure encryption and audit logging.", "encryption"},
	{"pipeda", "Openness", "server", "Public /server/privacy page", "Publish a public privacy page.", "privacy_page"},
	{"pipeda", "Accountability", "operator", "Operator privacy officer assignment", "Designate a privacy officer.", ""},
	{"pipeda", "Breach notification", "operator", "Audit log and security.* events", "Maintain OPC significant-breach notification procedures.", ""},
	{"appi", "Purpose specification", "operator", "Operator purpose notices", "State purposes before collecting personal information.", ""},
	{"appi", "Use limitation", "operator", "Operator use limitation records", "Restrict processing to specified purposes.", ""},
	{"appi", "Proper acquisition", "operator", "Operator collection practices", "Avoid deceptive collection practices.", ""},
	{"appi", "Accuracy", "operator", "Operator accuracy procedures", "Keep personal information accurate and current.", ""},
	{"appi", "Security control", "server", "Encryption, hashed tokens, and audit log", "Configure encryption and audit logging.", "encryption"},
	{"appi", "Third-party oversight", "operator", "Operator processor oversight records", "Supervise processors handling personal information.", ""},
	{"appi", "Disclosure restrictions", "server", "Consent gates for analytics and third-party sharing", "Require visitor consent before non-essential sharing.", "consent"},
	{"appi", "Cross-border transfer", "operator", "Operator transfer safeguards", "Obtain consent or equivalent protection for transfers.", ""},
	{"appi", "Breach notification", "operator", "Audit log and security.* events", "Maintain PPC and affected-person notification procedures.", ""},
	{"pdpa", "Consent", "server", "Consent banner opts in non-essential processing", "Enable opt-in consent for non-essential processing.", "consent"},
	{"pdpa", "Purpose limitation", "operator", "Operator purpose notices", "Use data only for notified purposes.", ""},
	{"pdpa", "Notification", "server", "Consent banner and privacy page purposes", "State processing purposes in the consent banner and privacy page.", "privacy_page"},
	{"pdpa", "Access and correction", "server", "Data export and owner resource editing", "Enable export and owner correction workflows.", "export"},
	{"pdpa", "Accuracy", "operator", "Operator accuracy procedures", "Take reasonable steps to ensure data accuracy.", ""},
	{"pdpa", "Protection", "server", "Encryption, hashed tokens, and audit log", "Configure encryption and audit logging.", "encryption"},
	{"pdpa", "Retention limitation", "server", "Cleanup tasks and owner deletion", "Configure retention cleanup and deletion workflows.", "retention"},
	{"pdpa", "Transfer limitation", "operator", "Operator transfer safeguards", "Ensure adequate overseas transfer protection.", ""},
	{"pdpa", "DPO requirement", "operator", "Operator DPO assignment", "Appoint a DPO where required.", ""},
	{"pdpa", "Breach notification", "operator", "Audit log and security.* events", "Maintain PDPC notification procedures within three days.", ""},
}

var controlIDCleaner = regexp.MustCompile(`[^a-z0-9]+`)

func (a *App) complianceAPIAuth(w http.ResponseWriter, r *http.Request, write bool) (clientAdminIdentity, bool) {
	identity, ok := a.clientAdminAuth(w, r, write)
	if !ok {
		return identity, false
	}
	if identity.admin == nil {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Server administrator authorization is required.")
		return clientAdminIdentity{}, false
	}
	return identity, true
}

func (a *App) complianceStandardsAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.complianceAPIAuth(w, r, r.Method == http.MethodPatch)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		settings, err := config.ReadComplianceSettings(a.ConfigPath)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		standards := make([]map[string]any, 0, len(config.ComplianceStandards()))
		for _, key := range config.ComplianceStandards() {
			standards = append(standards, map[string]any{"standard": key, "enabled": settings[key]})
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"standards": standards}})
	case http.MethodPatch:
		var input struct {
			Standard string `json:"standard"`
			Enabled  *bool  `json:"enabled"`
		}
		if err := decodeComplianceJSON(r, &input); err != nil || input.Enabled == nil || strings.TrimSpace(input.Standard) != input.Standard || !validComplianceStandard(input.Standard) {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "A supported standard and boolean enabled value are required.")
			return
		}
		settings, err := config.ReadComplianceSettings(a.ConfigPath)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		previous := settings[input.Standard]
		if previous == *input.Enabled {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"standard": input.Standard, "enabled": previous}})
			return
		}
		if err := config.SaveComplianceStandard(a.ConfigPath, input.Standard, *input.Enabled); err != nil {
			a.internalError(w, r, err)
			return
		}
		if _, err := a.reloadConfiguration(r.Context(), a.ConfigPath); err != nil {
			a.internalError(w, r, err)
			return
		}
		event := "compliance.standard_disabled"
		if *input.Enabled {
			event = "compliance.standard_enabled"
		}
		if err := a.appendComplianceAudit(r.Context(), event, identity.admin.Username, map[string]any{"standard": input.Standard, "previous_enabled": previous, "enabled": *input.Enabled}, r); err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"standard": input.Standard, "enabled": *input.Enabled}})
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}

func validComplianceStandard(value string) bool {
	for _, key := range config.ComplianceStandards() {
		if value == key {
			return true
		}
	}
	return false
}

func decodeComplianceJSON(r *http.Request, target any) error {
	decoder := json.NewDecoder(io.LimitReader(r.Body, 16*1024+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.InputOffset() > 16*1024 {
		return errors.New("request body too large")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("multiple JSON values")
	}
	return nil
}

func (a *App) complianceStatusAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.complianceAPIAuth(w, r, false); !ok {
		return
	}
	settings, err := config.ReadComplianceSettings(a.ConfigPath)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	results, scores, findings := a.evaluateCompliance(settings)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"standards": results, "scores": scores, "findings": findings, "enabled_count": countEnabledStandards(settings)}})
}

func countEnabledStandards(settings config.ComplianceConfig) int {
	n := 0
	for _, enabled := range settings {
		if enabled {
			n++
		}
	}
	return n
}

func (a *App) complianceReportAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.complianceAPIAuth(w, r, r.Method == http.MethodPost)
	if !ok {
		return
	}
	if r.Method == http.MethodPost {
		var input struct {
			Standard string `json:"standard"`
		}
		if r.Body != nil && r.ContentLength != 0 {
			if err := decodeComplianceJSON(r, &input); err != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Report request is invalid.")
				return
			}
		}
		if input.Standard != "" && !validComplianceStandard(input.Standard) {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Unsupported compliance standard.")
			return
		}
		id, now := uuid.NewString(), time.Now().UTC()
		if err := a.Store.CreateComplianceReport(r.Context(), store.ComplianceReport{ID: id, Standard: input.Standard, Status: "queued", CreatedAt: now}); err != nil {
			a.internalError(w, r, err)
			return
		}
		if err := a.appendComplianceAudit(r.Context(), "compliance.report_generated", identity.admin.Username, map[string]any{"report_id": id, "standard": input.Standard}, r); err != nil {
			a.internalError(w, r, err)
			return
		}
		go a.finishComplianceReport(id, input.Standard)
		w.Header().Set("Location", "/api/"+a.configSnapshot().Server.APIVersion+"/server/"+a.configSnapshot().Server.AdminPath+"/compliance/report/"+url.PathEscape(id))
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"report_id": id}})
		return
	}
	report, err := a.Store.ComplianceReportByID(r.Context(), chi.URLParam(r, "report_id"))
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Compliance report not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if report.Status == "queued" {
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"report_id": report.ID, "status": report.Status}})
		return
	}
	var snapshot json.RawMessage
	if json.Unmarshal([]byte(report.Snapshot), &snapshot) != nil {
		a.internalError(w, r, errors.New("stored compliance report is invalid"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": snapshot})
}

func (a *App) finishComplianceReport(id, standard string) {
	settings, err := config.ReadComplianceSettings(a.ConfigPath)
	if err != nil {
		settings = a.configSnapshot().Server.Compliance
	}
	if standard != "" {
		selected := make(config.ComplianceConfig, len(settings))
		selected[standard] = settings[standard]
		settings = selected
	}
	results, scores, findings := a.evaluateCompliance(settings)
	if standard != "" {
		selectedScores := map[string]*int{standard: scores[standard]}
		selectedResults := make([]complianceStandardResult, 0, 1)
		for _, item := range results {
			if item.Standard == standard {
				selectedResults = append(selectedResults, item)
			}
		}
		selectedFindings := make([]complianceFinding, 0)
		for _, finding := range findings {
			if strings.HasPrefix(finding.ControlID, standard+"/") {
				selectedFindings = append(selectedFindings, finding)
			}
		}
		results, scores, findings = selectedResults, selectedScores, selectedFindings
	}
	snapshot := complianceReportSnapshot{ID: id, GeneratedAt: time.Now().UTC(), Standards: make([]map[string]any, 0, len(results)), Scores: scores, Findings: make([]map[string]any, 0, len(findings))}
	for _, item := range results {
		encoded, _ := json.Marshal(item)
		var value map[string]any
		_ = json.Unmarshal(encoded, &value)
		snapshot.Standards = append(snapshot.Standards, value)
	}
	for _, item := range findings {
		encoded, _ := json.Marshal(item)
		var value map[string]any
		_ = json.Unmarshal(encoded, &value)
		snapshot.Findings = append(snapshot.Findings, value)
	}
	data, _ := json.Marshal(snapshot)
	_ = a.Store.CompleteComplianceReport(context.Background(), id, string(data), time.Now().UTC())
}

func (a *App) evaluateCompliance(enabled config.ComplianceConfig) ([]complianceStandardResult, map[string]*int, []complianceFinding) {
	results := make([]complianceStandardResult, 0, len(config.ComplianceStandards()))
	scores := make(map[string]*int, len(config.ComplianceStandards()))
	findings := make([]complianceFinding, 0)
	for _, standard := range config.ComplianceStandards() {
		item := complianceStandardResult{Standard: standard, Enabled: enabled[standard], Score: nil, Controls: make([]complianceControlResult, 0)}
		passCount, partialCount, failCount := 0, 0, 0
		for _, control := range complianceInventory {
			if control.Standard != standard {
				continue
			}
			if !enabled[standard] {
				continue
			}
			id := standard + "/" + strings.Trim(controlIDCleaner.ReplaceAllString(strings.ToLower(control.Label), "-"), "-")
			status := "operator"
			if control.Kind == "server" {
				status = a.complianceControlStatus(control.Check)
				switch status {
				case "pass":
					passCount++
				case "partial":
					partialCount++
				default:
					failCount++
				}
			}
			item.Controls = append(item.Controls, complianceControlResult{ID: id, Requirement: control.Label, Kind: control.Kind, Status: status, Evidence: control.Evidence, Remediation: control.Remediation})
			if status == "fail" || status == "partial" {
				severity := "medium"
				if status == "fail" {
					severity = "high"
				}
				findings = append(findings, complianceFinding{ControlID: id, Evidence: control.Evidence, Remediation: control.Remediation, Severity: severity})
			}
		}
		if enabled[standard] {
			denominator := passCount + partialCount + failCount
			if denominator > 0 {
				score := int(math.Round(100 * (float64(passCount) + 0.5*float64(partialCount)) / float64(denominator)))
				item.Score = &score
			}
		}
		scores[standard] = item.Score
		results = append(results, item)
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return findings[i].Severity == "high"
		}
		return findings[i].ControlID < findings[j].ControlID
	})
	return results, scores, findings
}

func (a *App) complianceControlStatus(check string) string {
	cfg := a.configSnapshot()
	server := cfg.Server
	status := func(ok bool) string {
		if ok {
			return "pass"
		}
		return "fail"
	}
	switch check {
	case "consent":
		if server.Privacy.Consent.ShowUntilAcknowledged && server.Privacy.Consent.ShowPreferences {
			return "pass"
		}
		if server.Privacy.Consent.ShowUntilAcknowledged || server.Privacy.Consent.ShowPreferences {
			return "partial"
		}
		return "fail"
	case "export":
		return status(cfg.Users.Enabled && server.Privacy.Retention.ExportAvailable && a.hasRoute("GET", "/users/data/export"))
	case "delete":
		return status(cfg.Users.Enabled && server.Privacy.Retention.DeletionAvailable && a.hasRoute("POST", "/users/data/delete"))
	case "audit":
		if a.AuditLog == nil {
			return "fail"
		}
		if server.Logs.Audit.IncludeUserAgent {
			return "pass"
		}
		return "partial"
	case "privacy_page":
		return status(a.hasRoute("GET", "/server/privacy"))
	case "dpo":
		return status(strings.TrimSpace(server.Contact.DPO.Name) != "" && strings.TrimSpace(server.Contact.DPO.Email) != "" && a.hasRoute("GET", "/server/dpo"))
	case "encryption":
		return status(server.Security.EncryptionKey != "" && !server.Security.EncryptionKeyUnreadable)
	case "access":
		return status(cfg.Users.Enabled)
	case "session":
		timeout, err := time.ParseDuration(server.Session.User.IdleTimeout)
		return status(err == nil && timeout > 0 && timeout <= 15*time.Minute)
	case "mfa":
		return status(server.Security.MFA.Enabled)
	case "scheduler":
		return status(server.Scheduler.Tasks["cve_update"].Enabled)
	case "availability":
		health, metrics := a.hasRoute("GET", "/server/healthz"), server.Metrics.Enabled && a.hasRoute("GET", "/server/metrics")
		if health && metrics {
			return "pass"
		}
		if health || metrics {
			return "partial"
		}
		return "fail"
	case "card_data":
		return "pass"
	case "password":
		policy := server.Security.Password
		return status(policy.MinLength >= 12 && policy.RequireUppercase && policy.RequireLowercase && policy.RequireNumber && policy.RequireSpecial && policy.MaxAgeDays > 0 && policy.MaxAgeDays <= 90)
	case "sold":
		return status(a.hasRoute("GET", "/server/privacy") && a.hasRoute("POST", "/server/ccpa"))
	case "verification":
		return status(cfg.Users.Enabled && cfg.Users.RequireEmailVerification)
	case "backup":
		return status(server.Backup.Encryption.Enabled && server.Scheduler.Tasks["backup_daily"].Enabled)
	case "retention":
		return status(strings.TrimSpace(server.Privacy.Retention.Period) != "" && server.Scheduler.Tasks["security_cleanup"].Enabled && server.Scheduler.Tasks["privacy_request_cleanup"].Enabled)
	default:
		return "fail"
	}
}

func (a *App) hasRoute(method, target string) bool {
	router := a.routerSnapshot()
	if router == nil {
		return false
	}
	found := false
	_ = chi.Walk(router, func(routeMethod, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if routeMethod == method && route == target {
			found = true
		}
		return nil
	})
	return found
}

func validComplianceText(value string, minimum, maximum int) bool {
	return len(value) >= minimum && len(value) <= maximum && !strings.ContainsRune(value, '\x00')
}

func (a *App) complianceAuditAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.complianceAPIAuth(w, r, false); !ok {
		return
	}
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 100 {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Limit must be between 1 and 100.")
			return
		}
		limit = parsed
	}
	var after, before time.Time
	for _, bound := range []struct {
		names  []string
		target *time.Time
	}{{[]string{"after", "since"}, &after}, {[]string{"before", "until"}, &before}} {
		for _, name := range bound.names {
			if raw := r.URL.Query().Get(name); raw != "" {
				parsed, err := time.Parse(time.RFC3339, raw)
				if err != nil {
					writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", name+" must be RFC3339.")
					return
				}
				*bound.target = parsed.UTC()
				break
			}
		}
	}
	if !after.IsZero() && !before.IsZero() && after.After(before) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The audit time range is invalid.")
		return
	}
	items, err := a.Store.ListComplianceAudit(r.Context(), r.URL.Query().Get("event"), r.URL.Query().Get("cursor"), after, before, limit)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var next any
	if len(items) == limit {
		next = items[len(items)-1].ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"entries": items, "next_cursor": next}})
}

func (a *App) appendComplianceAudit(ctx context.Context, event, actor string, details map[string]any, r *http.Request) error {
	item, err := newComplianceAuditRecord(event, actor, details, r, a)
	if err != nil {
		return err
	}
	if err := a.Store.AppendComplianceAudit(ctx, item); err != nil {
		return err
	}
	a.recordComplianceAudit(item, details)
	return nil
}

func newComplianceAuditRecord(event, actor string, details map[string]any, r *http.Request, a *App) (store.ComplianceAudit, error) {
	encoded, err := json.Marshal(details)
	if err != nil {
		return store.ComplianceAudit{}, err
	}
	item := store.ComplianceAudit{ID: uuid.NewString(), Event: event, Actor: actor, CreatedAt: time.Now().UTC(), Details: string(encoded)}
	if r != nil {
		item.SourceIP = a.clientIP(r)
		item.UserAgent = r.UserAgent()
	}
	return item, nil
}

func (a *App) recordComplianceAudit(item store.ComplianceAudit, details map[string]any) {
	a.recordAudit(nil, audit.Entry{ID: item.ID, Time: item.CreatedAt.Format(time.RFC3339Nano), Event: item.Event, Category: "compliance", Severity: "info", Actor: audit.Actor{Type: "admin", ID: item.Actor, IP: item.SourceIP, UserAgent: item.UserAgent}, Details: details, Result: "success"})
}
