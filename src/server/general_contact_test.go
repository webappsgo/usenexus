package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
)

func TestGeneralContactFormsRejectFieldsFromOtherTypes(t *testing.T) {
	if generalContactFormShape(map[string][]string{"type": {"privacy"}, "request_kind": {"access"}, "reported_url": {"https://example.test/item"}}, "privacy") {
		t.Fatal("privacy form accepted the abuse/DMCA-only reported URL field")
	}
	if !generalContactFormShape(map[string][]string{"type": {"dmca"}, "reported_url": {"https://example.test/item"}, "good_faith": {"true"}}, "dmca") {
		t.Fatal("DMCA form rejected fields in its own contract")
	}
}

func TestGeneralContactValidationRejectsExternalLinksAndMarkup(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	app := &App{Config: config.Default()}
	request := httptest.NewRequest("POST", "https://example.com/server/contact", nil)
	value := generalContactRequest{Type: "abuse", Name: "Reporter", Email: "reporter@example.test", ReportedURL: "https://example.test/article", Reason: "terms_violation", Subject: "Please review", Message: "See https://outside.example/page"}
	if err := app.validateGeneralContact(value, request); err == nil {
		t.Fatal("external link was accepted")
	}
	value.Message = "<a href=\"https://example.com\">report</a>"
	if err := app.validateGeneralContact(value, request); err == nil {
		t.Fatal("HTML markup was accepted")
	}
	value.Message = "[url=https://example.com]report[/url]"
	if err := app.validateGeneralContact(value, request); err == nil {
		t.Fatal("BBCode markup was accepted")
	}
}

func TestGeneralContactValidationDoesNotTrustForgedHostHeader(t *testing.T) {
	t.Setenv("DOMAIN", "public.example.com")
	app := &App{Config: config.Default()}
	request := httptest.NewRequest(http.MethodPost, "http://attacker.example.com/server/contact", nil)
	request.Host = "attacker.example.com"
	value := generalContactRequest{
		Type: "abuse", Name: "Reporter", Email: "reporter@example.test",
		ReportedURL: "https://attacker.example.com/article", Reason: "terms_violation",
		Subject: "Please review", Message: "This page contains abusive content.",
	}
	if err := app.validateGeneralContact(value, request); err == nil {
		t.Fatal("URL on an untrusted Host was accepted as a URL on this site")
	}
}

func TestGeneralContactValidatorRequiresDMCAStatements(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	app := &App{Config: config.Default()}
	request := httptest.NewRequest("POST", "https://example.com/server/contact", nil)
	value := generalContactRequest{Type: "dmca", Name: "Reporter", Email: "reporter@example.test", ReportedURL: "https://example.com/article", CopyrightedWork: "My work", Subject: "Notice", Message: "Details", Signature: "Reporter"}
	if err := app.validateGeneralContact(value, request); err == nil || !strings.Contains(err.Error(), "DMCA") {
		t.Fatal("DMCA form without required statements was accepted")
	}
	value.GoodFaith, value.Accuracy = true, true
	if err := app.validateGeneralContact(value, request); err != nil {
		t.Fatalf("complete DMCA submission was rejected: %v", err)
	}
}

func TestGeneralContactChooserRendersWithoutInputControls(t *testing.T) {
	response := httptest.NewRecorder()
	err := generalContactTemplate.Execute(response, generalContactPageData{Chooser: true})
	if err != nil {
		t.Fatal(err)
	}
	body := response.Body.String()
	main := body[strings.Index(body, `<main id="main-content" class="site-main">`):strings.Index(body, `</main>`)]
	if strings.Contains(main, "<input") || strings.Contains(main, "<textarea") || strings.Contains(main, "<select") {
		t.Fatal("contact chooser rendered form controls")
	}
	if !strings.Contains(body, `class="site-header"`) || !strings.Contains(body, `class="site-footer"`) || !strings.Contains(body, `href="#main-content"`) {
		t.Fatal("contact chooser omitted the shared public page shell")
	}
	if !strings.Contains(body, "/server/contact?type=abuse") || !strings.Contains(body, "/server/contact?type=dmca") || !strings.Contains(body, "/server/contact?type=privacy") {
		t.Fatal("contact chooser is missing an offered report type")
	}
	if !strings.Contains(main, "Security Issues") || !strings.Contains(main, "To report a security vulnerability") || !strings.Contains(main, `href="/server/security">security policy</a>`) || strings.Contains(main, "/.well-known/security.txt") {
		t.Fatal("contact chooser omitted the security policy section or linked to the raw security.txt file")
	}
	if !strings.Contains(main, "Abuse Reports") || !strings.Contains(main, "choose the type Abuse above") || !strings.Contains(main, "choose the type DMCA") {
		t.Fatal("contact chooser omitted the abuse and DMCA guidance")
	}
	if strings.Contains(main, "admin@example") {
		t.Fatal("contact chooser exposed the private admin email")
	}
}

func TestGeneralContactRenderedPageUsesSelectedLocale(t *testing.T) {
	app := newPreferenceTestApp(t)
	request := httptest.NewRequest(http.MethodGet, "/server/contact", nil)
	request = request.WithContext(context.WithValue(request.Context(), requestLanguageContextKey{}, "es"))
	response := httptest.NewRecorder()
	app.renderGeneralContact(response, request, generalContactPageData{Chooser: true})
	body := response.Body.String()
	for _, translated := range []string{"Elige un tipo de informe", "Informar de un abuso", "Problemas de seguridad"} {
		if !strings.Contains(body, translated) {
			t.Errorf("Spanish Contact page omitted %q", translated)
		}
	}
	if strings.Contains(body, "Choose a report type") || strings.Contains(body, "Report abuse") {
		t.Fatal("Spanish Contact page rendered untranslated report choices")
	}
	if got := translateGeneralContactCaptchaQuestion("es", "What is 8 - 3?"); got != "¿Cuánto es 8 - 3?" {
		t.Fatalf("Spanish CAPTCHA question = %q", got)
	}
}

func TestGeneralContactFormsRenderOnlyTypeSpecificFields(t *testing.T) {
	fields := map[string][]string{
		"abuse":   {"type", "name", "email", "reported_url", "reason", "subject", "message", "captcha_answer"},
		"dmca":    {"type", "name", "email", "reported_url", "copyrighted_work", "good_faith", "accuracy", "signature", "subject", "message", "captcha_answer"},
		"privacy": {"type", "name", "email", "request_kind", "subject", "message", "captcha_answer"},
	}
	for kind, expected := range fields {
		t.Run(kind, func(t *testing.T) {
			response := httptest.NewRecorder()
			data := generalContactPageData{Type: kind, FormToken: "token", CaptchaID: "captcha", CaptchaQuestion: "2 + 2?", ExampleURL: "https://example.test"}
			if err := generalContactTemplate.Execute(response, data); err != nil {
				t.Fatal(err)
			}
			body := response.Body.String()
			if (kind == "abuse" || kind == "dmca") && !strings.Contains(body, "https://example.test/...") {
				t.Error("reported URL example omitted the resolved public origin")
			}
			main := body[strings.Index(body, `<main id="main-content" class="site-main">`):strings.Index(body, `</main>`)]
			for _, field := range []string{"type", "name", "email", "reported_url", "reason", "copyrighted_work", "good_faith", "accuracy", "signature", "request_kind", "subject", "message", "captcha_answer"} {
				want := containsString(expected, field)
				got := strings.Contains(main, `name="`+field+`"`)
				if got != want {
					t.Errorf("field %q rendered=%t, want %t", field, got, want)
				}
				if want && field != "type" {
					control := main[strings.Index(main, `name="`+field+`"`):]
					control = control[:strings.Index(control, ">")]
					if !strings.Contains(control, "required") {
						t.Errorf("required field %q lacks required attribute", field)
					}
				}
			}
			if strings.Contains(main, `<select name="type"`) {
				t.Fatal("type-specific form rendered a type selector")
			}
			if !strings.Contains(main, `href="/server/security"`) {
				t.Fatal("type-specific form omitted the security pointer")
			}
			if !strings.Contains(main, "This form is only for security reports") || !strings.Contains(main, "It cannot be used for support") {
				t.Fatal("type-specific form omitted the required purpose notice")
			}
		})
	}
}

func TestGeneralContactReviewTokenBindsAllFieldsAndIsSingleUse(t *testing.T) {
	app := newPreferenceTestApp(t)
	now := time.Now()
	request := generalContactRequest{Type: "privacy", Name: "Reporter", Email: "reporter@example.test", RequestKind: "access", Subject: "Data request", Message: "Please provide my data", FormToken: "ignored", CaptchaID: "ignored", CaptchaAnswer: "ignored"}
	token, err := app.generalContactReviewToken(request, now)
	if err != nil {
		t.Fatal(err)
	}
	request.ReviewToken = token
	validAt := now.Add(time.Duration(app.configSnapshot().Server.Pages.Contact.Antispam.ReviewMinSeconds+1) * time.Second)
	if !app.validateGeneralContactReviewToken(request, validAt) {
		t.Fatal("valid review token was rejected")
	}
	if app.validateGeneralContactReviewToken(request, validAt) {
		t.Fatal("review token was reusable")
	}
	changedToken, err := app.generalContactReviewToken(request, now)
	if err != nil {
		t.Fatal(err)
	}
	changed := generalContactRequest{Type: "privacy", Name: "Reporter", Email: "reporter@example.test", RequestKind: "access", Subject: "Changed", Message: "Please provide my data", ReviewToken: changedToken}
	if app.validateGeneralContactReviewToken(changed, validAt) {
		t.Fatal("review token accepted changed submission fields")
	}
}

func TestGeneralContactJSONShapeCaptchaResponseAndHiddenFields(t *testing.T) {
	if !generalContactJSONShape(map[string]json.RawMessage{"type": {}, "name": {}, "request_kind": {}}, "privacy") {
		t.Fatal("valid privacy JSON shape was rejected")
	}
	if generalContactJSONShape(map[string]json.RawMessage{"type": {}, "website": {}}, "abuse") {
		t.Fatal("JSON API accepted the honeypot field")
	}
	request := httptest.NewRequest(http.MethodPost, "/server/contact", strings.NewReader("g-recaptcha-response=google&h-captcha-response=h&captcha_response=simple"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := request.ParseForm(); err != nil {
		t.Fatal(err)
	}
	if got := contactCaptchaResponse(request); got != "google" {
		t.Fatalf("captcha response priority = %q, want Google response", got)
	}
	hidden := generalContactHidden(generalContactRequest{Type: "dmca", Name: "Reporter", Email: "reporter@example.test", ReportedURL: "https://example.test/item", CopyrightedWork: "My work", GoodFaith: true, Accuracy: true, Signature: "Reporter", Subject: "Notice", Message: "Details"})
	for _, key := range []string{"name", "email", "reported_url", "copyrighted_work", "good_faith", "accuracy", "signature", "subject", "message", "website"} {
		if !containsString(contactHiddenKeys(hidden), key) {
			t.Errorf("DMCA review omitted hidden field %q", key)
		}
	}
}

func contactHiddenKeys(fields []contactHidden) []string {
	keys := make([]string, 0, len(fields))
	for _, field := range fields {
		keys = append(keys, field.Name)
	}
	return keys
}

func TestGeneralContactRecipientUsesPrivacyAndAbuseRoleFallbacks(t *testing.T) {
	t.Setenv("DOMAIN", "nexus.example.com")
	app := &App{Config: config.Default()}
	app.Config.Server.Contact.DPO.Email = "privacy@{fqdn}"
	app.Config.Server.Contact.Abuse.Email = "abuse@{fqdn}"
	app.Config.Server.Contact.General.Email = "general@example.test"
	if got := app.generalContactRecipient("privacy"); got != "privacy@nexus.example.com" {
		t.Fatalf("privacy recipient = %q", got)
	}
	if got := app.generalContactRecipient("abuse"); got != "abuse@nexus.example.com" {
		t.Fatalf("abuse recipient = %q", got)
	}
	app.Config.Server.Contact.Abuse.Email = "invalid recipient"
	if got := app.generalContactRecipient("dmca"); got != "general@example.test" {
		t.Fatalf("fallback recipient = %q", got)
	}
}

func TestGeneralContactNormalizeAndAPIResponse(t *testing.T) {
	value := normalizeGeneralContact(generalContactRequest{Type: " PRIVACY ", Name: " Reporter ", Email: " person@example.test ", Subject: " Request ", Message: " Details "})
	if value.Type != "privacy" || value.Name != "Reporter" || value.Email != "person@example.test" || value.Subject != "Request" || value.Message != "Details" {
		t.Fatalf("contact normalization = %#v", value)
	}
	response := httptest.NewRecorder()
	(&App{}).generalContactSuccess(response, true, "", false, httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"message":"Thank you for your message.`) {
		t.Fatalf("API success response = %d %s", response.Code, response.Body.String())
	}
}

type contactFlowEmailSender struct {
	messages []service.EmailMessage
}

func (*contactFlowEmailSender) Configured() bool           { return true }
func (*contactFlowEmailSender) Test(context.Context) error { return nil }
func (sender *contactFlowEmailSender) Send(_ context.Context, message service.EmailMessage) error {
	sender.messages = append(sender.messages, message)
	return nil
}

func TestGeneralContactAPITwoStepSubmissionDeliversOneRoutedEmail(t *testing.T) {
	resetContactAntiSpamForTest()
	app := newPreferenceTestApp(t)
	app.Config.Server.Contact.DPO.Email = "privacy@example.test"
	sender := &contactFlowEmailSender{}
	app.setEmailSender(sender)
	get := httptest.NewRequest(http.MethodGet, "https://example.test/api/v1/server/contact", nil)
	getResponse := httptest.NewRecorder()
	app.generalContactAPI(getResponse, get)
	if getResponse.Code != http.StatusOK {
		t.Fatalf("contact form API GET = %d: %s", getResponse.Code, getResponse.Body.String())
	}
	var descriptor struct {
		Data struct {
			FormToken string `json:"form_token"`
			Captcha   struct {
				ID       string `json:"captcha_id"`
				Question string `json:"question"`
			} `json:"captcha"`
		} `json:"data"`
	}
	if err := json.Unmarshal(getResponse.Body.Bytes(), &descriptor); err != nil {
		t.Fatal(err)
	}
	answer := solveContactQuestion(t, descriptor.Data.Captcha.Question)
	time.Sleep(time.Duration(app.configSnapshot().Server.Pages.Contact.Antispam.MinFillSeconds) * time.Second)
	requestBody := map[string]any{"type": "privacy", "name": "Reporter", "email": "reporter@example.test", "request_kind": "access", "subject": "Access request", "message": "Please provide my account data", "form_token": descriptor.Data.FormToken, "captcha_id": descriptor.Data.Captcha.ID, "captcha_answer": answer}
	firstBody, err := json.Marshal(requestBody)
	if err != nil {
		t.Fatal(err)
	}
	first := httptest.NewRequest(http.MethodPost, "https://example.test/api/v1/server/contact", strings.NewReader(string(firstBody)))
	first.Header.Set("Content-Type", "application/json")
	firstResponse := httptest.NewRecorder()
	app.generalContactAPI(firstResponse, first)
	if firstResponse.Code != http.StatusOK || len(sender.messages) != 0 {
		t.Fatalf("review step = %d, emails=%d: %s", firstResponse.Code, len(sender.messages), firstResponse.Body.String())
	}
	var review struct {
		Data struct {
			Token string `json:"review_token"`
			Wait  int    `json:"confirm_after_seconds"`
		} `json:"data"`
	}
	if err := json.Unmarshal(firstResponse.Body.Bytes(), &review); err != nil {
		t.Fatal(err)
	}
	if review.Data.Token == "" {
		t.Fatal("review response did not issue a token")
	}
	if review.Data.Wait > 0 {
		time.Sleep(time.Duration(review.Data.Wait) * time.Second)
	}
	requestBody["step"], requestBody["review_token"], requestBody["confirmed"] = "confirm", review.Data.Token, true
	secondBody, err := json.Marshal(requestBody)
	if err != nil {
		t.Fatal(err)
	}
	second := httptest.NewRequest(http.MethodPost, "https://example.test/api/v1/server/contact", strings.NewReader(string(secondBody)))
	second.Header.Set("Content-Type", "application/json")
	secondResponse := httptest.NewRecorder()
	app.generalContactAPI(secondResponse, second)
	if secondResponse.Code != http.StatusOK || len(sender.messages) != 1 {
		t.Fatalf("confirmation = %d, emails=%d: %s", secondResponse.Code, len(sender.messages), secondResponse.Body.String())
	}
	message := sender.messages[0]
	if message.To != "privacy@example.test" || message.ReplyTo != "reporter@example.test" || message.Subject != "[usenexus contact] Access request" || !strings.Contains(message.Text, "Please provide my account data") {
		t.Fatalf("unexpected routed contact email: %+v", message)
	}
	secondReplay := httptest.NewRequest(http.MethodPost, "https://example.test/api/v1/server/contact", strings.NewReader(string(secondBody)))
	secondReplay.Header.Set("Content-Type", "application/json")
	replayResponse := httptest.NewRecorder()
	app.generalContactAPI(replayResponse, secondReplay)
	if replayResponse.Code == http.StatusOK || len(sender.messages) != 1 {
		t.Fatalf("review replay was accepted or sent another email: %d emails=%d", replayResponse.Code, len(sender.messages))
	}
}

func TestGeneralContactAPIDisabledMethodAndShapeErrors(t *testing.T) {
	app := newPreferenceTestApp(t)
	spanish := func(request *http.Request) *http.Request {
		return request.WithContext(context.WithValue(request.Context(), requestLanguageContextKey{}, "es"))
	}
	app.Config.Server.Pages.Contact.Enabled = false
	response := httptest.NewRecorder()
	app.generalContactAPI(response, spanish(httptest.NewRequest(http.MethodGet, "/api/v1/server/contact", nil)))
	if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), "El formulario de contacto está deshabilitado.") {
		t.Fatalf("disabled contact API = %d: %s", response.Code, response.Body.String())
	}
	app.Config.Server.Pages.Contact.Enabled = true
	methodResponse := httptest.NewRecorder()
	app.generalContactAPI(methodResponse, spanish(httptest.NewRequest(http.MethodPut, "/api/v1/server/contact", nil)))
	if methodResponse.Code != http.StatusMethodNotAllowed || methodResponse.Header().Get("Allow") != "GET, POST" || !strings.Contains(methodResponse.Body.String(), "Usa GET o POST.") {
		t.Fatalf("unsupported method response = %d Allow=%q body=%s", methodResponse.Code, methodResponse.Header().Get("Allow"), methodResponse.Body.String())
	}
	body := `{"type":"privacy","reported_url":"https://example.test/item"}`
	badShape := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(body))
	badShape.Header.Set("Content-Type", "application/json")
	shapeResponse := httptest.NewRecorder()
	app.generalContactAPI(shapeResponse, spanish(badShape))
	if shapeResponse.Code != http.StatusBadRequest || !strings.Contains(shapeResponse.Body.String(), `"field":"form"`) || !strings.Contains(shapeResponse.Body.String(), `"captcha_id"`) || !strings.Contains(shapeResponse.Body.String(), "El formulario de informe no es válido.") {
		t.Fatalf("invalid shape response = %d: %s", shapeResponse.Code, shapeResponse.Body.String())
	}
	getResponse := httptest.NewRecorder()
	app.generalContactAPI(getResponse, spanish(httptest.NewRequest(http.MethodGet, "/api/v1/server/contact", nil)))
	if !strings.Contains(getResponse.Body.String(), "¿Cuánto es ") {
		t.Fatalf("Spanish Contact API CAPTCHA question was not localized: %s", getResponse.Body.String())
	}
}

func solveContactQuestion(t *testing.T, question string) string {
	t.Helper()
	parts := regexp.MustCompile(`What is ([0-9]+) ([+-]) ([0-9]+)\?`).FindStringSubmatch(question)
	if len(parts) != 4 {
		t.Fatalf("unexpected captcha question %q", question)
	}
	left, err := strconv.Atoi(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	right, err := strconv.Atoi(parts[3])
	if err != nil {
		t.Fatal(err)
	}
	if parts[2] == "+" {
		return strconv.Itoa(left + right)
	}
	return strconv.Itoa(left - right)
}

func TestSecurityContactUsesSharedPublicShell(t *testing.T) {
	app := newPreferenceTestApp(t)
	request := httptest.NewRequest("GET", "http://example.test/server/contact?security_id=valid", nil)
	request.AddCookie(&http.Cookie{Name: "theme", Value: "dark"})
	response := httptest.NewRecorder()
	app.renderSecurityContact(response, request, securityContactView{SecurityID: "valid"})
	body := response.Body.String()
	for _, required := range []string{
		`<html lang="en" dir="ltr" class="theme-dark">`,
		`href="#main-content"`,
		`href="#navigation"`,
		`class="site-header"`,
		`class="site-footer"`,
		`class="page-lead"`,
		`class="section-card"`,
		`name="csrf_token"`,
	} {
		if !strings.Contains(body, required) {
			t.Errorf("security contact page omitted shared shell element %q", required)
		}
	}
	if strings.Contains(body, "<style") || strings.Contains(body, `onclick=`) {
		t.Fatal("security contact page contains inline styling or event handlers")
	}
}
