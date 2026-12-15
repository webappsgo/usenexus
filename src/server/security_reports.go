package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

const securityIDWindowSeconds = int64(48 * time.Hour / time.Second)

var contactNonceCache = struct {
	sync.Mutex
	used map[string]time.Time
}{used: make(map[string]time.Time)}

func (a *App) issueContactToken(now time.Time, purpose string) (string, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	issued := strconv.FormatInt(now.Unix(), 10)
	nonceText := hex.EncodeToString(nonce)
	mac := hmac.New(sha256.New, a.installationKey)
	_, _ = mac.Write([]byte(purpose + "|" + issued + "|" + nonceText))
	return issued + "." + nonceText + "." + hex.EncodeToString(mac.Sum(nil)), nil
}

func (a *App) validateContactToken(token, purpose string, now time.Time, minAge, maxAge time.Duration, consume bool) bool {
	return a.validateContactTokenReason(token, purpose, now, minAge, maxAge, consume) == ""
}

func (a *App) validateContactTokenReason(token, purpose string, now time.Time, minAge, maxAge time.Duration, consume bool) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(a.installationKey) < 32 {
		return "fill_time"
	}
	issuedAt, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || len(parts[1]) != 32 {
		return "fill_time"
	}
	if _, err = hex.DecodeString(parts[1]); err != nil {
		return "fill_time"
	}
	provided, err := hex.DecodeString(parts[2])
	if err != nil {
		return "fill_time"
	}
	mac := hmac.New(sha256.New, a.installationKey)
	_, _ = mac.Write([]byte(purpose + "|" + parts[0] + "|" + parts[1]))
	if !hmac.Equal(provided, mac.Sum(nil)) {
		return "fill_time"
	}
	age := now.Sub(time.Unix(issuedAt, 0))
	if age < minAge || age > maxAge {
		return "fill_time"
	}
	if !consume {
		return ""
	}
	contactNonceCache.Lock()
	defer contactNonceCache.Unlock()
	for nonce, expiry := range contactNonceCache.used {
		if now.After(expiry) {
			delete(contactNonceCache.used, nonce)
		}
	}
	if _, exists := contactNonceCache.used[parts[1]]; exists {
		return "replay"
	}
	if len(contactNonceCache.used) >= 50000 {
		return "fill_time"
	}
	contactNonceCache.used[parts[1]] = time.Unix(issuedAt, 0).Add(maxAge)
	return ""
}

func (a *App) issueSecurityReviewToken(input securityReportSubmission, flags string, now time.Time) (string, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	issued := strconv.FormatInt(now.Unix(), 10)
	nonceText := hex.EncodeToString(nonce)
	payload, err := json.Marshal(securityReviewableInput(input))
	if err != nil {
		return "", err
	}
	fieldsDigest := sha256.Sum256(payload)
	message := "contact-review|" + issued + "|" + nonceText + "|" + flags + "|" + hex.EncodeToString(fieldsDigest[:])
	mac := hmac.New(sha256.New, a.installationKey)
	_, _ = mac.Write([]byte(message))
	return issued + "." + nonceText + "." + flags + "." + hex.EncodeToString(mac.Sum(nil)), nil
}

func (a *App) consumeSecurityReviewToken(token string, input securityReportSubmission, now time.Time) (string, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 4 || (parts[2] != "" && parts[2] != "d") || len(a.installationKey) < 32 {
		return "", false
	}
	issuedAt, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || len(parts[1]) != 32 {
		return "", false
	}
	if _, err := hex.DecodeString(parts[1]); err != nil {
		return "", false
	}
	provided, err := hex.DecodeString(parts[3])
	if err != nil {
		return "", false
	}
	age := now.Sub(time.Unix(issuedAt, 0))
	if age < 2*time.Second || age > 15*time.Minute {
		return "", false
	}
	payload, err := json.Marshal(securityReviewableInput(input))
	if err != nil {
		return "", false
	}
	fieldsDigest := sha256.Sum256(payload)
	message := "contact-review|" + parts[0] + "|" + parts[1] + "|" + parts[2] + "|" + hex.EncodeToString(fieldsDigest[:])
	mac := hmac.New(sha256.New, a.installationKey)
	_, _ = mac.Write([]byte(message))
	if !hmac.Equal(provided, mac.Sum(nil)) {
		return "", false
	}
	contactNonceCache.Lock()
	defer contactNonceCache.Unlock()
	for nonce, expiry := range contactNonceCache.used {
		if now.After(expiry) {
			delete(contactNonceCache.used, nonce)
		}
	}
	if _, exists := contactNonceCache.used[parts[1]]; exists || len(contactNonceCache.used) >= 50000 {
		return "", false
	}
	contactNonceCache.used[parts[1]] = time.Unix(issuedAt, 0).Add(15 * time.Minute)
	return parts[2], true
}

func securityReviewableInput(input securityReportSubmission) securityReportSubmission {
	input.AppVersion, input.CommitHash, input.Timestamp, input.RequestUserAgent = "", "", "", ""
	return input
}

type securityReportSubmission struct {
	Name             string `json:"name"`
	Email            string `json:"email"`
	ResearcherGPG    string `json:"researcher_gpg"`
	Component        string `json:"component"`
	AffectedURL      string `json:"affected_url"`
	Severity         string `json:"severity"`
	Summary          string `json:"summary"`
	Steps            string `json:"steps"`
	Impact           string `json:"impact"`
	SuggestedFix     string `json:"suggested_fix"`
	CVERequested     bool   `json:"cve_requested"`
	TimelineDays     int    `json:"timeline_days"`
	CreditPreference string `json:"credit_preference"`
	CreditHandle     string `json:"credit_handle"`
	Agreement        bool   `json:"agreement"`
	AppVersion       string `json:"app_version,omitempty"`
	CommitHash       string `json:"commit_hash,omitempty"`
	Timestamp        string `json:"timestamp,omitempty"`
	RequestUserAgent string `json:"request_user_agent,omitempty"`
}

type securityReportContact struct {
	Name          string `json:"name"`
	Email         string `json:"email"`
	ResearcherGPG string `json:"researcher_gpg,omitempty"`
}

func (a *App) newContactCaptcha(ctx context.Context) (string, string, error) {
	left, err := rand.Int(rand.Reader, big.NewInt(20))
	if err != nil {
		return "", "", err
	}
	right, err := rand.Int(rand.Reader, big.NewInt(20))
	if err != nil {
		return "", "", err
	}
	operator, err := rand.Int(rand.Reader, big.NewInt(2))
	if err != nil {
		return "", "", err
	}
	first, second, sign := int(left.Int64())+1, int(right.Int64())+1, "+"
	answer := first + second
	if operator.Int64() == 1 {
		if second > first {
			first, second = second, first
		}
		sign, answer = "-", first-second
	}
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return "", "", err
	}
	id := hex.EncodeToString(idBytes)
	digest := sha256.Sum256([]byte(strconv.Itoa(answer)))
	err = a.Store.Write(ctx, store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO captcha_challenges (id, answer_hash, expires_at) VALUES (?, ?, ?)`, id, hex.EncodeToString(digest[:]), time.Now().UTC().Add(10*time.Minute))
		return err
	})
	if err != nil {
		return "", "", err
	}
	return id, fmt.Sprintf("What is %d %s %d?", first, sign, second), nil
}

func (a *App) consumeContactCaptcha(ctx context.Context, id, answer string) bool {
	if id == "" || answer == "" {
		return false
	}
	answerDigest := sha256.Sum256([]byte(strings.TrimSpace(answer)))
	valid := false
	err := a.Store.Write(ctx, store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		var stored string
		var expires time.Time
		err := tx.QueryRowContext(ctx, `SELECT answer_hash, expires_at FROM captcha_challenges WHERE id = ?`, id).Scan(&stored, &expires)
		if err != nil {
			return err
		}
		if expires.After(time.Now().UTC()) {
			valid = constantTimeHashMatches(stored, answerDigest[:])
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM captcha_challenges WHERE id = ?`, id)
		return err
	})
	return err == nil && valid
}

func validateSecurityReportSubmission(input securityReportSubmission) error {
	limits := []struct {
		name, value string
		max         int
		required    bool
	}{
		{"name", input.Name, 100, true}, {"email", input.Email, 254, true},
		{"researcher_gpg", input.ResearcherGPG, 16384, false}, {"component", input.Component, 255, true},
		{"affected_url", input.AffectedURL, 2048, false}, {"summary", input.Summary, 200, true},
		{"steps", input.Steps, 10000, true}, {"impact", input.Impact, 5000, true}, {"suggested_fix", input.SuggestedFix, 5000, false},
		{"credit_handle", input.CreditHandle, 100, false},
	}
	for _, field := range limits {
		value := strings.TrimSpace(field.value)
		if field.required && value == "" {
			return fmt.Errorf("%s is required", field.name)
		}
		if len([]rune(value)) > field.max {
			return fmt.Errorf("%s exceeds %d characters", field.name, field.max)
		}
		if !utf8.ValidString(value) {
			return fmt.Errorf("%s is not valid UTF-8", field.name)
		}
		for _, character := range value {
			if (character >= 0x202a && character <= 0x202e) || (character >= 0x2066 && character <= 0x2069) || character == 0x200b || character == 0x200c || character == 0x200d || character == 0xfeff {
				return fmt.Errorf("%s contains a prohibited formatting character", field.name)
			}
			if (field.name == "name" || field.name == "email" || field.name == "summary") && unicode.IsControl(character) {
				return fmt.Errorf("%s contains a control character", field.name)
			}
		}
	}
	address, err := mail.ParseAddress(strings.TrimSpace(input.Email))
	if err != nil || address.Address != strings.TrimSpace(input.Email) || strings.ContainsAny(input.Email, ",;<>\r\n") {
		return errors.New("email must contain one valid address")
	}
	if input.ResearcherGPG != "" && strings.HasPrefix(input.ResearcherGPG, "https://") {
		parsed, parseErr := url.Parse(input.ResearcherGPG)
		if parseErr != nil || parsed.Scheme != "https" || parsed.Host == "" {
			return errors.New("researcher_gpg must be an HTTPS URL or an armored public key")
		}
		if len([]rune(input.ResearcherGPG)) > 2048 {
			return errors.New("researcher_gpg URL exceeds 2048 characters")
		}
	}
	if input.ResearcherGPG != "" && !strings.HasPrefix(strings.TrimSpace(input.ResearcherGPG), "https://") && !strings.Contains(input.ResearcherGPG, "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
		return errors.New("researcher_gpg must be an HTTPS URL or an armored public key")
	}
	switch input.Severity {
	case "critical", "high", "medium", "low", "informational":
	default:
		return errors.New("severity is invalid")
	}
	switch input.CreditPreference {
	case "name", "handle", "no", "anon":
	default:
		return errors.New("credit_preference is invalid")
	}
	if input.CreditPreference == "handle" && strings.TrimSpace(input.CreditHandle) == "" {
		return errors.New("credit_handle is required for handle credit")
	}
	if input.TimelineDays == 0 {
		input.TimelineDays = 90
	}
	if input.TimelineDays < 1 || input.TimelineDays > 365 {
		return errors.New("timeline_days must be between 1 and 365")
	}
	if !input.Agreement {
		return errors.New("coordinated disclosure agreement is required")
	}
	if input.AffectedURL != "" && strings.HasPrefix(input.AffectedURL, "https://") {
		parsed, parseErr := url.Parse(input.AffectedURL)
		if parseErr != nil || parsed.Scheme != "https" || parsed.Host == "" {
			return errors.New("affected_url must be an HTTPS URL or path")
		}
	} else if input.AffectedURL != "" && !strings.HasPrefix(input.AffectedURL, "/") {
		return errors.New("affected_url must be an HTTPS URL or path")
	}
	return nil
}

func normalizeSecurityReportSubmission(input securityReportSubmission) securityReportSubmission {
	input.Name = strings.TrimSpace(input.Name)
	input.Email = strings.TrimSpace(input.Email)
	input.ResearcherGPG = strings.TrimSpace(input.ResearcherGPG)
	input.Component = strings.TrimSpace(input.Component)
	input.AffectedURL = strings.TrimSpace(input.AffectedURL)
	input.Severity = strings.ToLower(strings.TrimSpace(input.Severity))
	input.Summary = strings.TrimSpace(input.Summary)
	input.Steps = strings.TrimSpace(input.Steps)
	input.Impact = strings.TrimSpace(input.Impact)
	input.SuggestedFix = strings.TrimSpace(input.SuggestedFix)
	input.CreditPreference = strings.ToLower(strings.TrimSpace(input.CreditPreference))
	input.CreditHandle = strings.TrimSpace(input.CreditHandle)
	if input.TimelineDays == 0 {
		input.TimelineDays = 90
	}
	return input
}

func (a *App) createSecurityReport(ctx context.Context, idWindow int64, input securityReportSubmission) (string, string, error) {
	input = normalizeSecurityReportSubmission(input)
	if err := validateSecurityReportSubmission(input); err != nil {
		return "", "", err
	}
	securityPGPKeyMu.Lock()
	defer securityPGPKeyMu.Unlock()
	if err := a.recoverSecurityPGPRotationLocked(ctx); err != nil {
		return "", "", fmt.Errorf("recover security key rotation before accepting a report: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(a.configSnapshot().Server.Security.EncryptionKey)
	if err != nil || len(key) != 32 {
		return "", "", errors.New("security report encryption key is unavailable")
	}
	body, err := json.Marshal(input)
	if err != nil {
		return "", "", fmt.Errorf("encode security report: %w", err)
	}
	bodyCipher, bodyAlg, err := a.encryptSecurityReportBody(body)
	if err != nil {
		return "", "", fmt.Errorf("encrypt security report: %w", err)
	}
	contact, err := json.Marshal(securityReportContact{Name: strings.TrimSpace(input.Name), Email: strings.TrimSpace(input.Email), ResearcherGPG: strings.TrimSpace(input.ResearcherGPG)})
	if err != nil {
		return "", "", fmt.Errorf("encode security report contact: %w", err)
	}
	contactCipher, err := service.EncryptSecret(key, contact)
	if err != nil {
		return "", "", fmt.Errorf("encrypt security report contact: %w", err)
	}
	trackingID, err := securityReportTrackingID()
	if err != nil {
		return "", "", err
	}
	statusToken, tokenHash, err := newSecurityStatusToken()
	if err != nil {
		return "", "", err
	}
	var creditName any
	switch input.CreditPreference {
	case "name":
		creditName = strings.TrimSpace(input.Name)
	case "handle":
		creditName = strings.TrimSpace(input.CreditHandle)
	}
	err = a.Store.Write(ctx, store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO security_reports (tracking_id, id_window, severity, component, body_enc, body_alg, contact_enc, credit_pref, credit_name, cve_requested, token_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, trackingID, idWindow, input.Severity, strings.TrimSpace(input.Component), bodyCipher, bodyAlg, contactCipher, input.CreditPreference, creditName, input.CVERequested, tokenHash)
		return err
	})
	if err != nil {
		return "", "", fmt.Errorf("save security report: %w", err)
	}
	return trackingID, statusToken, nil
}

// securityIDForWindow returns the cluster-stable identifier published in the
// security contact URL for one 48-hour window.
func (a *App) securityIDForWindow(window int64) string {
	mac := hmac.New(sha256.New, a.installationKey)
	_, _ = mac.Write([]byte(strconv.FormatInt(window, 10)))
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

// currentSecurityID returns the identifier valid for the current time window.
func (a *App) currentSecurityID(now time.Time) string {
	return a.securityIDForWindow(now.Unix() / securityIDWindowSeconds)
}

// validSecurityID accepts the current and immediately preceding 48-hour window.
func (a *App) validSecurityID(value string, now time.Time) (int64, bool) {
	value = strings.TrimSpace(value)
	if len(value) != 16 || len(a.installationKey) < 32 {
		return 0, false
	}
	if _, err := hex.DecodeString(value); err != nil {
		return 0, false
	}
	window := now.Unix() / securityIDWindowSeconds
	for candidate := window; candidate >= 0 && candidate >= window-1; candidate-- {
		if hmac.Equal([]byte(value), []byte(a.securityIDForWindow(candidate))) {
			return candidate, true
		}
	}
	return 0, false
}

// logInvalidSecurityID records a non-reversible prefix so scrape attempts can
// be correlated without retaining the supplied identifier.
func (a *App) logInvalidSecurityID(r *http.Request, supplied string) {
	digest := sha256.Sum256([]byte(supplied))
	a.Logger.Warn("security.security_id_invalid", "ip", a.clientIP(r), "user_agent", r.UserAgent(), "id_hash_prefix", hex.EncodeToString(digest[:])[:8])
}

func (a *App) securityReportStatusPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	trackingID := chi.URLParam(r, "tracking_id")
	token, _ := r.Context().Value(securityStatusTokenContextKey{}).(string)
	if token == "" {
		token = r.URL.Query().Get("token")
	}
	if !strings.HasPrefix(trackingID, "sec_") || len(trackingID) != 20 || len(token) < 32 || len(token) > 256 {
		http.NotFound(w, r)
		return
	}
	tokenDigest := sha256.Sum256([]byte(token))
	var status, comment, disclosureDate string
	var storedTokenHash string
	var lastUsed, closedAt time.Time
	var hasLastUsed, hasClosed bool
	err := a.Store.Read(r.Context(), store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		var last sql.NullTime
		var closed sql.NullTime
		var date sql.NullTime
		err := db.QueryRowContext(ctx, `SELECT status, researcher_comment, disclosure_date, token_hash, token_last_used, closed_at FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&status, &comment, &date, &storedTokenHash, &last, &closed)
		if err != nil {
			return err
		}
		if date.Valid {
			disclosureDate = date.Time.UTC().Format("2006-01-02")
		}
		if last.Valid {
			lastUsed, hasLastUsed = last.Time, true
		}
		if closed.Valid {
			closedAt, hasClosed = closed.Time, true
		}
		return nil
	})
	if err != nil || !constantTimeHashMatches(storedTokenHash, tokenDigest[:]) {
		http.NotFound(w, r)
		return
	}
	now := time.Now().UTC()
	if hasClosed && now.After(closedAt.Add(30*24*time.Hour)) {
		http.NotFound(w, r)
		return
	}
	if hasLastUsed && lastUsed.UTC().Format("2006-01-02") == now.Format("2006-01-02") {
		http.Error(w, "This status link has already been used today. Try again tomorrow.", http.StatusTooManyRequests)
		return
	}
	err = a.Store.Write(r.Context(), store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		result, updateErr := tx.ExecContext(ctx, `UPDATE security_reports SET token_last_used = ? WHERE tracking_id = ? AND token_hash = ? AND (token_last_used IS NULL OR token_last_used <> ?)`, now.Format("2006-01-02"), trackingID, storedTokenHash, now.Format("2006-01-02"))
		if updateErr != nil {
			return updateErr
		}
		rows, updateErr := result.RowsAffected()
		if updateErr != nil {
			return updateErr
		}
		if rows != 1 {
			return errStatusTokenAlreadyUsed
		}
		return nil
	})
	if err != nil {
		http.Error(w, "This status link has already been used today. Try again tomorrow.", http.StatusTooManyRequests)
		return
	}
	labels := map[string]string{"received": "Received", "triaged": "Triaged", "confirmed": "Confirmed", "patching": "Patching", "disclosed": "Disclosed", "wont_fix": "Won't Fix"}
	label := labels[status]
	if label == "" {
		http.NotFound(w, r)
		return
	}
	text := "Current status: " + label + "."
	if comment != "" {
		text += " Maintainer update: " + comment
	}
	if disclosureDate != "" {
		text += " Expected disclosure date: " + disclosureDate
	}
	writeInfoPage(w, r, infoPageData{Title: "Security report status", Description: "Private status information for your security report.", Sections: []infoPageSection{{Title: trackingID, Text: text}}}, a)
}

var errStatusTokenAlreadyUsed = errors.New("security report status token already used today")

func constantTimeHashMatches(stored string, digest []byte) bool {
	decoded, err := hex.DecodeString(stored)
	return err == nil && hmac.Equal(decoded, digest)
}

func newSecurityStatusToken() (string, string, error) {
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", "", err
	}
	token := hex.EncodeToString(tokenBytes)
	digest := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(digest[:]), nil
}

func securityReportTrackingID() (string, error) {
	trackingBytes := make([]byte, 8)
	if _, err := rand.Read(trackingBytes); err != nil {
		return "", fmt.Errorf("generate security report tracking id: %w", err)
	}
	return "sec_" + hex.EncodeToString(trackingBytes), nil
}
