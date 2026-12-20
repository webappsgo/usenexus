package tui

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/webappsgo/usenexus/src/common/terminal"
	commontheme "github.com/webappsgo/usenexus/src/common/theme"
)

func TestThemeSelectionAndStyles(t *testing.T) {
	if selectTheme("light") != TUIThemeLight || selectTheme("unknown") != TUIThemeDark {
		t.Fatal("theme selection did not choose configured/default themes")
	}
	if TUIThemeDark.Palette != commontheme.TerminalPaletteDark || TUIThemeLight.Palette != commontheme.TerminalPaletteLight {
		t.Fatal("TUI themes do not use the shared terminal palettes")
	}
	if got := selectTheme("system"); got != TUIThemeDark && got != TUIThemeLight {
		t.Fatalf("system theme = %+v", got)
	}
	styles := StylesFromTerminalPalette(commontheme.TerminalPaletteDark, true)
	if styles.Title.GetBold() != true || styles.Selected.GetReverse() != true || styles.Title.GetForeground() == nil {
		t.Fatal("enabled palette styles are missing color, title, or selection emphasis")
	}
	plainStyles := StylesFromTerminalPalette(commontheme.TerminalPaletteDark, false)
	_, titleIsPlain := plainStyles.Title.GetForeground().(lipgloss.NoColor)
	_, errorIsPlain := plainStyles.Error.GetForeground().(lipgloss.NoColor)
	if !titleIsPlain || !errorIsPlain || plainStyles.Selected.GetReverse() {
		t.Fatal("disabled palette styles still emit color or reverse-video attributes")
	}
	if !plainStyles.Title.GetBold() {
		t.Fatal("disabled palette styles removed non-color title emphasis")
	}
}

func TestDashboardViewKeepsPipeOutputPlainWhenColorIsForced(t *testing.T) {
	t.Setenv("TERM", "dumb")
	t.Setenv("NO_COLOR", "")
	originalStdout := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	t.Cleanup(func() {
		os.Stdout = originalStdout
		_ = reader.Close()
		_ = writer.Close()
	})

	enabled := true
	model := newDashboardModel("https://server.example", "", "v1", time.Second, "dark")
	model.colorOverride = &enabled
	model.configuredColor = &enabled
	content := model.View().Content
	for _, forbidden := range []string{"\x1b[", "🚀", "📡", "╭", "╮", "╰", "╯"} {
		if strings.Contains(content, forbidden) {
			t.Errorf("forced TUI output contains %q in dumb, non-TTY mode: %q", forbidden, content)
		}
	}
}

func TestTerminalSizeModesAndHelp(t *testing.T) {
	cases := []struct {
		width, height int
		mode          terminal.SizeMode
	}{
		{39, 24, terminal.SizeModeMicro}, {50, 12, terminal.SizeModeMinimal},
		{70, 20, terminal.SizeModeCompact}, {100, 30, terminal.SizeModeStandard},
		{150, 45, terminal.SizeModeWide}, {250, 65, terminal.SizeModeUltrawide},
		{400, 80, terminal.SizeModeMassive},
	}
	for _, test := range cases {
		if got := terminalSizeMode(test.width, test.height); got != test.mode {
			t.Errorf("terminalSizeMode(%d, %d) = %d, want %d", test.width, test.height, got, test.mode)
		}
	}
	if !strings.Contains(helpText(terminal.SizeModeMinimal, true), "?:help") || !strings.Contains(helpText(terminal.SizeModeStandard, true), "/: Search") || !strings.Contains(helpText(terminal.SizeModeStandard, false), "Up/Down") {
		t.Fatal("help text did not adapt to terminal size")
	}
}

func TestDashboardResizesFiltersAndNavigates(t *testing.T) {
	model := newDashboardModel("https://server.example", "", "v1", time.Second, "dark")
	header := model.View().Content
	if !strings.Contains(header, "usenexus-cli · devel · https://server.example") {
		t.Fatalf("TUI title bar omitted the binary, version, or server: %q", header)
	}
	for _, decoration := range []string{"🚀", "📡", "╭", "╮", "╰", "╯"} {
		if strings.Contains(header, decoration) {
			t.Errorf("TUI title bar contains banner decoration %q: %q", decoration, header)
		}
	}
	wantMenu := []string{"API root", "Server health", "Public groups", "Show group details", "Create a group", "Update group settings", "Delete a group", "Group articles", "Article by Message-ID", "Search articles", "Cancel an article", "List API tokens", "Create API token", "Revoke API token", "List NNTP peers", "Show peer status", "Add NNTP peer", "Update NNTP peer", "Remove NNTP peer", "Test NNTP peer", "List group subscribers", "Add a group subscriber", "Invite a subscriber by email", "Import subscribers from CSV", "Change subscriber delivery mode", "Remove a group subscriber", "List held articles", "Approve a held article", "Reject a held article", "Hold a sender", "Unhold a sender", "List users", "Invite a user", "Suspend a user", "Unsuspend a user", "List organizations", "Show an organization", "Create an organization", "Delete an organization", "List organization members", "Add an organization member", "Change an organization role", "Remove an organization member", "List webhooks", "Add webhook", "Show webhook", "Webhook delivery logs", "Enable webhook", "Disable webhook", "Delete webhook", "Search audit log", "Export audit log", "Reload server configuration", "Help", "Quit"}
	if strings.Join(model.filtered, "|") != strings.Join(wantMenu, "|") {
		t.Fatalf("TUI menu = %v, want CLI command order %v", model.filtered, wantMenu)
	}
	model.recalculateLayout(0, 0)
	if model.width != 1 || model.height != 1 || model.sizeMode != terminal.SizeModeMicro {
		t.Fatalf("layout did not clamp tiny dimensions: %dx%d mode %d", model.width, model.height, model.sizeMode)
	}
	model, _ = updateModel(model, tea.WindowSizeMsg{Width: 150, Height: 45})
	if model.sizeMode != terminal.SizeModeWide {
		t.Fatalf("resize produced mode %d, want wide", model.sizeMode)
	}
	model.search.SetValue("public")
	model.updateFilter()
	if len(model.filtered) != 1 || model.filtered[0] != "Public groups" {
		t.Fatalf("filter results = %v", model.filtered)
	}
	model.selected = 4
	model.updateFilter()
	if model.selected != 0 {
		t.Fatalf("selection was not clamped after filtering: %d", model.selected)
	}
	model, _ = updateModel(model, tea.KeyPressMsg(tea.Key{Text: "?", Code: '?'}))
	if !model.showHelp {
		t.Fatal("help key did not open help")
	}
	if got := model.View().Content; !strings.Contains(got, "Navigation") || !model.View().AltScreen {
		t.Fatal("help view omitted navigation or alternate screen mode")
	}
	model, _ = updateModel(model, tea.KeyPressMsg(tea.Key{Text: "?", Code: '?'}))
	if model.showHelp {
		t.Fatal("help key did not close help")
	}
	model, command := updateModel(model, tea.KeyPressMsg(tea.Key{Code: tea.KeyDown}))
	if command != nil || model.selected != 0 {
		t.Fatalf("down navigation gave selection %d and command %v", model.selected, command)
	}
	model.search.SetValue("")
	model.updateFilter()
	model, command = updateModel(model, tea.KeyPressMsg(tea.Key{Code: tea.KeyDown}))
	if command != nil || model.selected != 1 {
		t.Fatalf("down navigation gave selection %d and command %v", model.selected, command)
	}
	model.selected = len(wantMenu) - 2
	model, command = updateModel(model, tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if command == nil {
		t.Fatal("help selection did not return an update command")
	}
	model, _ = updateModel(model, command())
	if !model.showHelp {
		t.Fatal("help menu action did not open help")
	}
	model.selected = 0
	model, _ = updateModel(model, tea.KeyPressMsg(tea.Key{Code: tea.KeyTab}))
	if model.selected != 1 {
		t.Fatalf("Tab moved selection to %d, want 1", model.selected)
	}
	model, _ = updateModel(model, tea.KeyPressMsg(tea.Key{Code: tea.KeyTab, Mod: tea.ModShift}))
	if model.selected != 0 {
		t.Fatalf("Shift+Tab moved selection to %d, want 0", model.selected)
	}
}

func TestDashboardPromptSubmitsGroupRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/groups/comp.test/articles" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		_, _ = fmt.Fprint(w, `{"data":[]}`)
	}))
	defer server.Close()
	model := newDashboardModel(server.URL, "", "v1", time.Second, "dark")
	model.selected = 7
	model, command := updateModel(model, tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if command == nil {
		t.Fatal("Group articles did not open its prompt")
	}
	model, _ = updateModel(model, command())
	if model.waitingFor != "group" || !strings.Contains(model.View().Content, "Enter a group name") {
		t.Fatal("group prompt did not render")
	}
	model.actionInput.SetValue("comp.test")
	model, command = updateModel(model, tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if command == nil || model.waitingFor != "" {
		t.Fatal("group prompt did not submit")
	}
	response := command().(responseMsg)
	if response.err != nil || response.path != "/groups/comp.test/articles" {
		t.Fatalf("group prompt response = %+v", response)
	}
}

func TestDashboardUsesClusterRetryAndUserContext(t *testing.T) {
	var requests int
	cluster := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path == "/api/v1/peers" {
			_, _ = fmt.Fprint(w, `{"data":[]}`)
			return
		}
		if r.URL.Path != "/api/v1/server/healthz" {
			t.Errorf("context route = %q", r.URL.Path)
		}
		if requests == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = fmt.Fprint(w, `{"status":"healthy"}`)
	}))
	defer cluster.Close()
	model := newDashboardModelWithOptions(Options{
		Server: "http://127.0.0.1:1", Cluster: []string{cluster.URL, cluster.URL},
		Token: "secret", APIVersion: "v1", Timeout: time.Second, Retry: 1,
		Theme: "system", UserContext: "@reader", Mouse: true, Unicode: false,
	})
	response := model.requestPath("Health", "/server/healthz", http.MethodGet, "")().(responseMsg)
	if response.err != nil || requests != 2 || !strings.Contains(response.content, "healthy") {
		t.Fatalf("cluster retry response = %+v; requests=%d", response, requests)
	}
	response = model.requestPath("Peers", "/peers", http.MethodGet, "")().(responseMsg)
	if response.err != nil || response.path != "/peers" || requests != 3 {
		t.Fatalf("administrator peer route used user context or failed: %+v; requests=%d", response, requests)
	}
	if model.View().MouseMode != tea.MouseModeCellMotion {
		t.Fatal("mouse mode should be enabled")
	}
}

func TestDashboardTokenInvalidShowsRecoveryModalAndRestoresSession(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprint(w, `{"ok":false,"error":"TOKEN_INVALID","message":"Invalid token"}`)
	}))
	defer server.Close()
	clearCount := 0
	draftPath, draftMethod, draftBody := "", "", ""
	loginServer := ""
	model := newDashboardModelWithOptions(Options{
		Server: server.URL, Token: "secret", APIVersion: "v1", Timeout: time.Second, Theme: "dark",
		ClearToken: func() error {
			clearCount++
			return nil
		},
		SaveDraft: func(path, method, body string) error {
			draftPath, draftMethod, draftBody = path, method, body
			return nil
		},
		LoginCommand: func(server string) (*exec.Cmd, error) {
			loginServer = server
			return exec.Command("usenexus-relogin-test"), nil
		},
		ReloadToken: func() (string, error) { return "new-token", nil },
	})
	model.pageTitle, model.pageContent = "Group settings", "Unsaved page state"
	response := model.requestPath("Delete group", "/groups/comp.test", http.MethodDelete, `{"confirm":true}`)().(responseMsg)
	if response.tokenError != "TOKEN_INVALID" {
		t.Fatalf("invalid token response code = %q", response.tokenError)
	}
	model, _ = updateModel(model, response)
	if !model.sessionRevoked || clearCount != 1 || draftPath != "/groups/comp.test" || draftMethod != http.MethodDelete || draftBody != `{"confirm":true}` {
		t.Fatalf("recovery state=%v clears=%d draft=%s %s %q", model.sessionRevoked, clearCount, draftMethod, draftPath, draftBody)
	}
	if view := model.View().Content; !strings.Contains(view, "Your saved API token is no longer valid") || !strings.Contains(view, "Re-login") || !strings.Contains(view, "Quit") {
		t.Fatalf("token recovery modal = %q", view)
	}
	model, command := updateModel(model, tea.KeyPressMsg(tea.Key{Text: "r", Code: 'r'}))
	if command == nil || loginServer != server.URL || !model.sessionRevoked {
		t.Fatalf("re-login did not launch from the modal: command=%v server=%q", command, loginServer)
	}
	model, _ = updateModel(model, reloginFinishedMsg{token: "new-token"})
	if model.sessionRevoked || model.token != "new-token" || model.pageTitle != "Group settings" || model.pageContent != "Unsaved page state" {
		t.Fatalf("re-login did not restore the session: revoked=%v token=%q page=%q content=%q", model.sessionRevoked, model.token, model.pageTitle, model.pageContent)
	}
	model.sessionRevoked = true
	model, command = updateModel(model, tea.KeyPressMsg(tea.Key{Text: "q", Code: 'q'}))
	if command == nil {
		t.Fatal("quit did not exit from the recovery modal")
	}
}

func TestDashboardFirstRunSetup(t *testing.T) {
	saved := ""
	model := newDashboardModelWithOptions(Options{APIVersion: "v1", Timeout: time.Second, Theme: "dark", ValidateServer: func(server string) error {
		if server != "https://news.example.test" {
			return fmt.Errorf("server discovery failed")
		}
		return nil
	}})
	model.saveServer = func(server string) error {
		saved = server
		return nil
	}
	if !model.setupMode || !strings.Contains(model.View().Content, "First-run setup") {
		t.Fatal("empty server did not show first-run setup")
	}
	if model.serverInput.Placeholder != "" {
		t.Fatalf("first-run setup implied an unconfigured server: %q", model.serverInput.Placeholder)
	}
	model.serverInput.SetValue("not a URL")
	model, _ = updateModel(model, tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if !model.setupMode || model.errorText == "" || saved != "" {
		t.Fatal("invalid URL was accepted or not reported")
	}
	model.serverInput.SetValue("https://other.example.test")
	model, _ = updateModel(model, tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if !model.setupMode || model.errorText != "server discovery failed" || saved != "" {
		t.Fatal("server without a matching discovery document was accepted")
	}
	model.serverInput.SetValue("https://news.example.test/")
	model, _ = updateModel(model, tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if model.setupMode || saved != "https://news.example.test" || model.server != saved {
		t.Fatalf("server setup failed: setup=%v server=%q saved=%q", model.setupMode, model.server, saved)
	}
	model = newDashboardModel("", "", "v1", time.Second, "dark")
	model.saveServer = func(string) error { return fmt.Errorf("read-only config") }
	model.serverInput.SetValue("https://news.example.test")
	model, _ = updateModel(model, tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if !model.setupMode || !strings.Contains(model.errorText, "read-only config") {
		t.Fatal("configuration write failure was not retained in setup")
	}
}

func TestDashboardRequestsAndResponseRendering(t *testing.T) {
	if got := localizeTUIError("fr", fmt.Errorf("decode response: unexpected EOF")); !strings.Contains(got, "décoder la réponse") || !strings.Contains(got, "unexpected EOF") {
		t.Fatalf("localized TUI decode error = %q", got)
	}
	var tokenCreateBody string
	var peerCreateBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept-Language") != "es" {
			t.Errorf("Accept-Language = %q", r.Header.Get("Accept-Language"))
		}
		if r.Header.Get("Authorization") != "Bearer secret" {
			t.Errorf("authorization header = %q", r.Header.Get("Authorization"))
		}
		switch r.URL.Path {
		case "/api/v1/server/healthz":
			_, _ = fmt.Fprint(w, `{"status":"healthy"}`)
		case "/api/v1/groups":
			w.WriteHeader(http.StatusInternalServerError)
		case "/api/v1/groups/comp.test/articles":
			_, _ = fmt.Fprint(w, `{"data":[{"message_id":"<one@example.test>"}]}`)
		case "/api/v1/users/tokens":
			if r.Method == http.MethodPost {
				data, _ := io.ReadAll(r.Body)
				tokenCreateBody = string(data)
				w.WriteHeader(http.StatusCreated)
				_, _ = fmt.Fprint(w, `{"data":{"id":12,"token":"secret"}}`)
			} else {
				_, _ = fmt.Fprint(w, `{"data":[]}`)
			}
		case "/api/v1/users/tokens/12":
			w.WriteHeader(http.StatusNoContent)
		case "/api/v1/peers":
			if r.Method == http.MethodPost {
				data, _ := io.ReadAll(r.Body)
				peerCreateBody = string(data)
				w.WriteHeader(http.StatusCreated)
			}
			_, _ = fmt.Fprint(w, `{"data":[]}`)
		case "/api/v1/peers/peer-42":
			if r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			_, _ = fmt.Fprint(w, `{"data":{"id":"peer-42"}}`)
		case "/api/v1/peers/peer-42/test":
			_, _ = fmt.Fprint(w, `{"data":{"status":"connected"}}`)
		case "/api/v1/bad":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, "invalid json")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	model := newDashboardModelWithOptions(Options{Server: server.URL, Token: "secret", APIVersion: "v1", Timeout: time.Second, Theme: "dark", Lang: "es"})
	model.selected = 1
	message := model.activate()()
	response, ok := message.(responseMsg)
	if !ok || response.err != nil || !strings.Contains(response.content, "healthy") {
		t.Fatalf("health response = %#v", message)
	}
	model, _ = updateModel(model, response)
	if model.pageTitle != "Estado del servidor" || model.errorText != "" {
		t.Fatalf("successful response was not rendered: title=%q error=%q", model.pageTitle, model.errorText)
	}
	message = model.refreshPath("Groups", "/groups")()
	response = message.(responseMsg)
	if response.err == nil || !strings.Contains(response.err.Error(), "500") {
		t.Fatalf("unexpected HTTP status response: %#v", response)
	}
	message = model.refreshPath("Bad", "/bad")()
	response = message.(responseMsg)
	if response.err == nil || !strings.Contains(response.err.Error(), "decode response") {
		t.Fatalf("unexpected invalid JSON response: %#v", response)
	}
	model.server = ""
	message = model.refreshPath("Groups", "/groups")()
	response = message.(responseMsg)
	if response.err == nil || !strings.Contains(response.err.Error(), "Configura una URL de servidor") {
		t.Fatalf("missing server was not reported: %#v", response)
	}
	model.server = server.URL
	message = model.commandForInput("group", "comp.test")()
	response = message.(responseMsg)
	if response.err != nil || response.path != "/groups/comp.test/articles" {
		t.Fatalf("group articles command failed: %#v", response)
	}
	message = model.commandForInput("token_create", "automation read-write")()
	response = message.(responseMsg)
	if response.err != nil || response.method != http.MethodPost || !strings.Contains(tokenCreateBody, `"scope":"read-write"`) {
		t.Fatalf("token create command failed: %#v body=%q", response, tokenCreateBody)
	}
	message = model.commandForInput("token_revoke", "12")()
	response = message.(responseMsg)
	if response.err != nil || response.method != http.MethodDelete {
		t.Fatalf("token revoke command failed: %#v", response)
	}
	message = model.commandForInput("peer_create", "hostname=nntp.example.test auth_user=feed password_file="+writeProtectedTUITestPassword(t))()
	response = message.(responseMsg)
	if response.err != nil || response.method != http.MethodPost || response.path != "/peers" || !strings.Contains(peerCreateBody, `"password":"private-secret"`) {
		t.Fatalf("peer create command failed: %#v body=%q", response, peerCreateBody)
	}
	whitespacePassword := filepath.Join(t.TempDir(), "peer-password")
	if err := os.WriteFile(whitespacePassword, []byte("private-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	message = model.commandForInput("peer_create", "hostname=nntp.example.test auth_user=feed password_file="+whitespacePassword)()
	response = message.(responseMsg)
	if response.err == nil || response.err.Error() != model.tr("peer_password_file_whitespace") {
		t.Fatalf("peer password file with trailing whitespace was accepted: %#v", response)
	}
	message = model.commandForInput("peer_update", "peer-42 enabled=false")()
	response = message.(responseMsg)
	if response.err != nil || response.method != http.MethodPatch || response.path != "/peers/peer-42" {
		t.Fatalf("peer update command failed: %#v", response)
	}
	message = model.commandForInput("peer_test", "peer-42")()
	response = message.(responseMsg)
	if response.err != nil || response.method != http.MethodPost || response.path != "/peers/peer-42/test" {
		t.Fatalf("peer test command failed: %#v", response)
	}
	if err := model.applyPeerOptions(map[string]any{}, []string{"port=70000"}); err == nil {
		t.Fatal("out-of-range peer port was accepted in the TUI")
	}
	model.pageTitle = "Server health"
	if model.refresh() == nil {
		t.Fatal("retry did not create a request command")
	}
}

func updateModel(model dashboardModel, message tea.Msg) (dashboardModel, tea.Cmd) {
	updated, command := model.Update(message)
	return updated.(dashboardModel), command
}

func writeProtectedTUITestPassword(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "peer-password")
	if err := os.WriteFile(path, []byte("private-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestValidDeliveryModeBoundaries(t *testing.T) {
	for _, mode := range []string{"realtime", "digest", "nomail", "announcement"} {
		if !validDeliveryMode(mode) {
			t.Errorf("validDeliveryMode(%q) = false", mode)
		}
	}
	for _, mode := range []string{"", "Realtime", "DIGEST", "mail", " realtime", "nomail "} {
		if validDeliveryMode(mode) {
			t.Errorf("validDeliveryMode(%q) = true", mode)
		}
	}
}

func TestLocalizeTUIErrorKnownAndUnknownFormats(t *testing.T) {
	for _, test := range []struct {
		lang, errText, contains string
	}{
		{"en", "decode response: invalid JSON", "invalid JSON"},
		{"fr", "format response: bad payload", "bad payload"},
		{"es", "cannot reach server or cluster nodes (last error: refused)", "refused"},
		{"en", "HTTP 403: forbidden", "403"},
		{"en", "HTTP 503", "HTTP 503"},
		{"en", "an unrelated error", "an unrelated error"},
	} {
		if got := localizeTUIError(test.lang, fmt.Errorf("%s", test.errText)); !strings.Contains(got, test.contains) {
			t.Errorf("localizeTUIError(%q) = %q, want it to contain %q", test.errText, got, test.contains)
		}
	}
}

func TestApplyGroupOptionsValidationAndValues(t *testing.T) {
	model := newDashboardModel("https://server.example", "", "v1", time.Second, "dark")
	values := map[string]any{}
	if err := model.applyGroupOptions(values, []string{"name=comp.test", "description=Test", "visibility=private", "posting_policy=moderated", "peering_enabled=yes", "default_delivery_mode=digest"}); err != nil {
		t.Fatalf("valid group options: %v", err)
	}
	if values["name"] != "comp.test" || values["visibility"] != "private" || values["posting_policy"] != "moderated" || values["peering_enabled"] != true || values["default_delivery_mode"] != "digest" {
		t.Fatalf("parsed group settings = %#v", values)
	}
	for _, options := range [][]string{{"name"}, {"name="}, {"unknown=x"}, {"peering_enabled=perhaps"}} {
		if err := model.applyGroupOptions(map[string]any{}, options); err == nil {
			t.Errorf("invalid group options %v were accepted", options)
		}
	}
}

func TestCommandForInputBuildsAndRejectsGroupCommands(t *testing.T) {
	var method, path, body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.RequestURI()
		data, _ := io.ReadAll(r.Body)
		body = string(data)
		_, _ = fmt.Fprint(w, `{}`)
	}))
	defer server.Close()
	model := newDashboardModel(server.URL, "", "v1", time.Second, "dark")
	response := model.commandForInput("group_create", "comp.test description words")().(responseMsg)
	if response.err != nil || method != http.MethodPost || path != "/api/v1/groups" || !strings.Contains(body, `"description":"description words"`) || !strings.Contains(body, `"peering_enabled":true`) {
		t.Fatalf("group create result=%+v request=%s %s body=%s", response, method, path, body)
	}
	response = model.commandForInput("group_update", "comp.test visibility=private peering_enabled=no")().(responseMsg)
	if response.err != nil || method != http.MethodPatch || path != "/api/v1/groups/comp.test" || !strings.Contains(body, `"peering_enabled":false`) {
		t.Fatalf("group update result=%+v request=%s %s body=%s", response, method, path, body)
	}
	for _, input := range []string{"", "comp.test unknown=value", "comp.test peering_enabled=maybe"} {
		response = model.commandForInput("group_update", input)().(responseMsg)
		if response.err == nil {
			t.Errorf("invalid group update %q returned no error", input)
		}
	}
}

func TestActivateEmptyAndPromptActions(t *testing.T) {
	model := newDashboardModel("https://server.example", "", "v1", time.Second, "dark")
	model.filtered = nil
	if command := model.activate(); command != nil {
		t.Fatal("activate on empty menu returned a command")
	}
	model.updateFilter()
	model.selected = 3
	command := model.activate()
	if command == nil {
		t.Fatal("show group action did not return a command")
	}
	prompt, ok := command().(promptMsg)
	if !ok || prompt.action != "group_show" || prompt.title != model.tr("show_group") {
		t.Fatalf("show group activation = %#v", prompt)
	}
}
