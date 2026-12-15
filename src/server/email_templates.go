package server

import (
	"embed"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
)

//go:embed template/email/*.tmpl
var defaultEmailTemplates embed.FS
var emailVariablePattern = regexp.MustCompile(`\{([a-z][a-z0-9_]*)\}`)
var allowedEmailTemplateVariables = func() map[string]bool {
	variables := strings.Fields(`admin_email admin_path admin_url admin_username affected_data affected_scope affected_users app_name app_url article_subject approve_link auto_actions backup_dir breach_date breach_id breach_summary breach_type compliance_requirements contact_email contact_phone data_dir details detection_method device dpo_contact error event excerpt expires_in expires expiry_date filename fqdn free group_name hostname i2p_address i2p_url ip location log_dir login_url message_id method mode next_retry next_run notification_deadline notify_deadline onion_address onion_url path profile_url project_name reason recipient_email recipient_username recommended_actions recovery_cause recovery_duration recovery_time regulatory_notice reject_link reset_link sender severity since size source_ip status task_name threshold_percent timestamp time trigger used_percent valid_until verify_link version year`)
	result := make(map[string]bool, len(variables))
	for _, variable := range variables {
		result[variable] = true
	}
	return result
}()

func emailExpiryLabel(value string) string {
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return value
	}
	if duration%time.Hour == 0 {
		hours := int(duration / time.Hour)
		if hours == 1 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", hours)
	}
	if duration%time.Minute == 0 {
		minutes := int(duration / time.Minute)
		if minutes == 1 {
			return "1 minute"
		}
		return fmt.Sprintf("%d minutes", minutes)
	}
	return duration.String()
}

type emailTemplates struct {
	directory string
	logger    *slog.Logger
}

// EmailMessageFromTemplate renders an embedded email template or its validated
// operator override with the configured substitution values.
func EmailMessageFromTemplate(directory string, logger *slog.Logger, name, recipient, appName, appURL, fqdn string, variables map[string]string) (service.EmailMessage, error) {
	return (emailTemplates{directory: directory, logger: logger}).messageWithVariables(name, "", recipient, "", appName, appURL, fqdn, "", "", variables)
}

func (t emailTemplates) names() ([]string, error) {
	paths, err := fs.Glob(defaultEmailTemplates, "template/email/*.tmpl")
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(paths))
	for _, path := range paths {
		name := strings.TrimSuffix(filepath.Base(path), ".tmpl")
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

func (t emailTemplates) known(name string) bool {
	if name == "" || filepath.Base(name) != name {
		return false
	}
	_, err := defaultEmailTemplates.ReadFile("template/email/" + name + ".tmpl")
	return err == nil
}

func (t emailTemplates) content(name string) ([]byte, bool, error) {
	if !t.known(name) {
		return nil, false, os.ErrNotExist
	}
	content, err := os.ReadFile(filepath.Join(t.directory, name+".tmpl"))
	if err == nil {
		return content, true, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	content, err = defaultEmailTemplates.ReadFile("template/email/" + name + ".tmpl")
	return content, false, err
}

func (t emailTemplates) save(name string, content []byte) (resultErr error) {
	if !t.known(name) {
		return os.ErrNotExist
	}
	if err := validateEmailTemplateForName(name, content); err != nil {
		return err
	}
	if err := os.MkdirAll(t.directory, 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(t.directory, ".email-template-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() {
		if err := os.Remove(temporary); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove temporary email template: %w", err))
		}
	}()
	if err := file.Chmod(0o600); err != nil {
		return errors.Join(err, file.Close())
	}
	if _, err := file.Write(content); err != nil {
		return errors.Join(err, file.Close())
	}
	if err := file.Sync(); err != nil {
		return errors.Join(err, file.Close())
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(temporary, filepath.Join(t.directory, name+".tmpl"))
}

func (t emailTemplates) reset(name string) error {
	if !t.known(name) {
		return os.ErrNotExist
	}
	err := os.Remove(filepath.Join(t.directory, name+".tmpl"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func validateEmailTemplate(content []byte) error {
	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
	if len(lines) < 3 || !strings.HasPrefix(lines[0], "Subject: ") || strings.TrimSpace(lines[1]) != "---" || strings.TrimSpace(strings.TrimPrefix(lines[0], "Subject: ")) == "" || strings.TrimSpace(strings.Join(lines[2:], "\n")) == "" {
		return fmt.Errorf("template must contain a non-empty Subject line, --- separator, and body")
	}
	if strings.Contains(lines[0], "\r") || len(lines[0]) > 998 {
		return fmt.Errorf("template subject is invalid or too long")
	}
	return nil
}

func validateEmailTemplateForName(name string, content []byte) error {
	if err := validateEmailTemplate(content); err != nil {
		return err
	}
	return validateTemplateVariables(name, strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n"))
}

func splitEmailTemplate(content []byte) (string, string, error) {
	normalized := strings.ReplaceAll(string(content), "\r\n", "\n")
	separator := strings.Index(normalized, "\n---\n")
	if separator < 0 || !strings.HasPrefix(normalized, "Subject: ") {
		return "", "", errors.New("template must contain a subject and body separated by ---")
	}
	subject := strings.TrimSpace(strings.TrimPrefix(normalized[:separator], "Subject: "))
	body := normalized[separator+len("\n---\n"):]
	if subject == "" || body == "" {
		return "", "", errors.New("template subject and body are required")
	}
	return subject, body, nil
}

func composeEmailTemplate(subject, body string) []byte {
	content := "Subject: " + strings.TrimSpace(subject) + "\n---\n" + body
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	return []byte(content)
}

func (t emailTemplates) message(name, link, recipient, username, appName, appURL, fqdn, expiry, ip string) (service.EmailMessage, error) {
	return t.messageWithVariables(name, link, recipient, username, appName, appURL, fqdn, expiry, ip, nil)
}

func (t emailTemplates) messageWithVariables(name, link, recipient, username, appName, appURL, fqdn, expiry, ip string, overrides map[string]string) (service.EmailMessage, error) {
	content, custom, err := t.content(name)
	if err != nil {
		return service.EmailMessage{}, fmt.Errorf("read email template %q: %w", name, err)
	}
	if custom {
		if err := validateEmailTemplateForName(name, content); err != nil {
			if t.logger != nil {
				t.logger.Warn("custom email template is invalid; using embedded default", "template", name, "error", err)
			}
			content, err = defaultEmailTemplates.ReadFile("template/email/" + name + ".tmpl")
			if err != nil {
				return service.EmailMessage{}, err
			}
		}
	}
	return renderEmailTemplateWithVariables(name, content, link, recipient, username, appName, appURL, fqdn, expiry, ip, overrides)
}

func renderEmailTemplate(name string, content []byte, link, recipient, username, appName, appURL, fqdn, expiry, ip string) (service.EmailMessage, error) {
	return renderEmailTemplateWithVariables(name, content, link, recipient, username, appName, appURL, fqdn, expiry, ip, nil)
}

func renderEmailTemplateWithVariables(name string, content []byte, link, recipient, username, appName, appURL, fqdn, expiry, ip string, overrides map[string]string) (service.EmailMessage, error) {
	if err := validateEmailTemplate(content); err != nil {
		return service.EmailMessage{}, fmt.Errorf("validate email template %q: %w", name, err)
	}
	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
	linkVariable := "{verify_link}"
	if name == "password_reset" || name == "password_reset_admin" {
		linkVariable = "{reset_link}"
	}
	replacements := map[string]string{
		"{app_name}": appName, "{app_url}": appURL, "{fqdn}": fqdn,
		"{onion_url}": "", "{onion_address}": "", "{i2p_url}": "", "{i2p_address}": "",
		"{admin_email}": "", "{admin_path}": "administration", "{admin_url}": appURL + "server/administration",
		"{admin_username}": "", "{affected_data}": "", "{affected_scope}": "", "{affected_users}": "",
		"{auto_actions}": "", "{backup_dir}": "", "{breach_date}": "", "{breach_id}": "", "{breach_summary}": "", "{breach_type}": "",
		"{compliance_requirements}": "", "{contact_email}": "", "{contact_phone}": "", "{data_dir}": "", "{details}": "",
		"{detection_method}": "", "{device}": "", "{dpo_contact}": "", "{error}": "", "{event}": "",
		"{expires_in}": expiry, "{expires}": expiry, "{expiry_date}": "", "{filename}": "", "{free}": "", "{hostname}": fqdn,
		"{ip}": ip, "{location}": "", "{log_dir}": "", "{login_url}": appURL + "server/auth/login", "{method}": "",
		"{mode}": "", "{next_retry}": "", "{next_run}": "", "{notification_deadline}": "", "{notify_deadline}": "",
		"{path}": "", "{profile_url}": appURL + "users/profile", "{project_name}": appName, "{reason}": "",
		"{recipient_email}": recipient, "{recipient_username}": username, "{recommended_actions}": "", "{regulatory_notice}": "",
		"{severity}": "", "{since}": "", "{size}": "", "{source_ip}": "", "{task_name}": "", "{threshold_percent}": "",
		"{timestamp}": time.Now().Format(time.RFC1123Z), "{time}": time.Now().Format(time.RFC1123Z), "{trigger}": "",
		"{used_percent}": "", "{valid_until}": "", "{version}": "", "{year}": fmt.Sprint(time.Now().Year()), linkVariable: link,
	}
	for name, value := range overrides {
		replacements["{"+name+"}"] = value
	}
	if err := validateTemplateVariables(name, lines); err != nil {
		return service.EmailMessage{}, err
	}
	pairs := make([]string, 0, len(replacements)*2)
	for key, value := range replacements {
		pairs = append(pairs, key, value)
	}
	variables := strings.NewReplacer(pairs...)
	subject := strings.TrimSpace(variables.Replace(strings.TrimPrefix(lines[0], "Subject: ")))
	textBody := strings.TrimSpace(variables.Replace(strings.Join(lines[2:], "\n")))
	if subject == "" || textBody == "" {
		return service.EmailMessage{}, fmt.Errorf("email template %q is missing its subject or body", name)
	}
	htmlBody := strings.ReplaceAll(template.HTMLEscapeString(textBody), "\n", "<br>\n")
	htmlBody = strings.ReplaceAll(htmlBody, html.EscapeString(link), `<a href="`+html.EscapeString(link)+`">`+html.EscapeString(link)+`</a>`)
	return service.EmailMessage{Subject: subject, Text: textBody, HTML: htmlBody}, nil
}

func validateTemplateVariables(name string, lines []string) error {
	linkVariable := "verify_link"
	if name == "password_reset" || name == "password_reset_admin" {
		linkVariable = "reset_link"
	}
	all := strings.Join(lines, "\n")
	for _, match := range emailVariablePattern.FindAllStringSubmatch(all, -1) {
		if !allowedEmailTemplateVariables[match[1]] {
			return fmt.Errorf("unknown variable: {%s}", match[1])
		}
	}
	body := strings.Join(lines[2:], "\n")
	accountRequired := map[string][]string{
		"welcome":                      {"app_name", "recipient_email", "fqdn", "login_url", "profile_url"},
		"password_reset":               {"app_name", "recipient_email", "fqdn", linkVariable},
		"password_reset_admin":         {"app_name", "recipient_email", "fqdn", linkVariable},
		"email_verify":                 {"app_name", "recipient_email", "fqdn", linkVariable},
		"login_alert":                  {"app_name", "recipient_email", "fqdn", "profile_url"},
		"security_alert":               {"app_name", "recipient_email", "fqdn", "profile_url"},
		"mfa_reminder":                 {"app_name", "recipient_email", "fqdn", "profile_url"},
		"2fa_enabled":                  {"app_name", "recipient_email", "fqdn", "profile_url"},
		"2fa_disabled":                 {"app_name", "recipient_email", "fqdn", "profile_url"},
		"password_changed":             {"app_name", "recipient_email", "fqdn", "profile_url"},
		"token_regenerated":            {"app_name", "recipient_email", "fqdn", "profile_url"},
		"breach_notification":          {"app_name", "recipient_email", "fqdn", "app_url"},
		"moderation_hold":              {"group_name", "message_id", "article_subject", "sender", "excerpt", "approve_link", "reject_link"},
		"moderation_rejection":         {"group_name", "message_id", "article_subject", "reason"},
		"subscription_request":         {"group_name", "app_url"},
		"subscription_request_confirm": {"group_name", "app_url"},
	}
	for _, required := range accountRequired[name] {
		if !strings.Contains(body, "{"+required+"}") {
			return fmt.Errorf("account email template must include {%s}", required)
		}
	}
	return nil
}
