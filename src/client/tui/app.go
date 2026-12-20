package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/webappsgo/usenexus/src/common/i18n"
	commonoutput "github.com/webappsgo/usenexus/src/common/output"
	"github.com/webappsgo/usenexus/src/common/terminal"
	commontheme "github.com/webappsgo/usenexus/src/common/theme"
	"github.com/webappsgo/usenexus/src/config"
	"golang.org/x/term"
)

type TUITheme struct {
	Name    string
	Palette commontheme.TerminalPalette
}

type Options struct {
	Lang            string
	BinaryName      string
	Version         string
	ColorOverride   *bool
	ConfiguredColor *bool
	Server          string
	Token           string
	APIVersion      string
	Timeout         time.Duration
	Theme           string
	Cluster         []string
	Retry           int
	RetryDelay      time.Duration
	Mouse           bool
	Unicode         bool
	UserContext     string
	ValidateServer  func(string) error
	ClearToken      func() error
	SaveDraft       func(path, method, body string) error
	LoginCommand    func(server string) (*exec.Cmd, error)
	ReloadToken     func() (string, error)
}

var TUIThemeDark = TUITheme{Name: "dark", Palette: commontheme.TerminalPaletteDark}
var TUIThemeLight = TUITheme{Name: "light", Palette: commontheme.TerminalPaletteLight}

type dashboardModel struct {
	lang            string
	binaryName      string
	version         string
	colorOverride   *bool
	configuredColor *bool
	server          string
	token           string
	apiVersion      string
	timeout         time.Duration
	theme           TUITheme
	width           int
	height          int
	sizeMode        terminal.SizeMode
	selected        int
	filtered        []string
	search          textinput.Model
	searchMode      bool
	showHelp        bool
	viewport        viewport.Model
	pageTitle       string
	pageContent     string
	errorText       string
	setupMode       bool
	serverInput     textinput.Model
	actionInput     textinput.Model
	waitingFor      string
	lastPath        string
	lastMethod      string
	lastBody        string
	cluster         []string
	retry           int
	retryDelay      time.Duration
	mouse           bool
	unicode         bool
	userContext     string
	saveServer      func(string) error
	validateServer  func(string) error
	clearToken      func() error
	saveDraft       func(path, method, body string) error
	loginCommand    func(server string) (*exec.Cmd, error)
	reloadToken     func() (string, error)
	sessionRevoked  bool
	sessionCode     string
	resumeTitle     string
	resumeContent   string
}

type responseMsg struct {
	title      string
	content    string
	path       string
	method     string
	body       string
	tokenError string
	err        error
}

type reloginFinishedMsg struct {
	token string
	err   error
}

type openHelpMsg struct{}

type promptMsg struct {
	title       string
	description string
	action      string
}

func Run(options Options, saveServer func(string) error) error {
	if !term.IsTerminal(int(0)) || !term.IsTerminal(int(1)) {
		return fmt.Errorf("interactive mode requires a terminal")
	}
	if options.Timeout <= 0 {
		options.Timeout = 30 * time.Second
	}
	if options.Retry < 0 || options.Retry > 10 {
		options.Retry = 0
	}
	if options.RetryDelay < 0 {
		options.RetryDelay = 0
	}
	model := newDashboardModelWithOptions(options)
	model.saveServer = saveServer
	model.validateServer = options.ValidateServer
	if _, err := tea.NewProgram(model).Run(); err != nil {
		return fmt.Errorf("run terminal client: %w", err)
	}
	return nil
}

func newDashboardModel(server, token, apiVersion string, timeout time.Duration, themeName string) dashboardModel {
	return newDashboardModelWithOptions(Options{
		Server: server, Token: token, APIVersion: apiVersion, Timeout: timeout,
		Theme: themeName, Mouse: true, Unicode: true,
	})
}

func newDashboardModelWithOptions(options Options) dashboardModel {
	if strings.TrimSpace(options.BinaryName) == "" {
		options.BinaryName = "usenexus-cli"
	}
	if strings.TrimSpace(options.Version) == "" {
		options.Version = "devel"
	}
	search := textinput.New()
	search.Prompt = "/ "
	search.Placeholder = i18n.Translate(options.Lang, "client.tui.filter_menu")
	search.CharLimit = 80
	serverInput := textinput.New()
	serverInput.Prompt = i18n.Translate(options.Lang, "client.tui.server_url")
	serverInput.CharLimit = 2048
	actionInput := textinput.New()
	actionInput.Prompt = tr(options.Lang, "input")
	actionInput.CharLimit = 2048
	viewportModel := viewport.New(viewport.WithWidth(terminal.GetTerminalSize().Cols), viewport.WithHeight(terminal.GetTerminalSize().Rows-5))
	model := dashboardModel{
		lang:       i18n.NormalizeLanguage(options.Lang),
		binaryName: options.BinaryName, version: options.Version,
		colorOverride: options.ColorOverride, configuredColor: options.ConfiguredColor,
		server: strings.TrimRight(options.Server, "/"), token: options.Token, apiVersion: strings.Trim(options.APIVersion, "/"), timeout: options.Timeout,
		theme: selectTheme(options.Theme), search: search, viewport: viewportModel,
		pageTitle: tr(options.Lang, "api_root"), pageContent: tr(options.Lang, "choose_operation"),
		setupMode: strings.TrimSpace(options.Server) == "", serverInput: serverInput, actionInput: actionInput,
		cluster: append([]string(nil), options.Cluster...), retry: options.Retry, retryDelay: options.RetryDelay,
		mouse: options.Mouse, unicode: options.Unicode, userContext: options.UserContext, validateServer: options.ValidateServer,
		clearToken: options.ClearToken, saveDraft: options.SaveDraft, loginCommand: options.LoginCommand, reloadToken: options.ReloadToken,
	}
	if model.setupMode {
		model.pageTitle = tr(options.Lang, "first_run")
		model.pageContent = tr(options.Lang, "setup_prompt")
		model.serverInput.Focus()
	}
	model.recalculateLayout(terminal.GetTerminalSize().Cols, terminal.GetTerminalSize().Rows)
	return model
}

func selectTheme(name string) TUITheme {
	if name == "light" {
		return TUIThemeLight
	}
	if name == "system" && !lipgloss.HasDarkBackground(os.Stdin, os.Stdout) {
		return TUIThemeLight
	}
	return TUIThemeDark
}

func (m dashboardModel) Init() tea.Cmd {
	if m.setupMode {
		return m.serverInput.Focus()
	}
	return nil
}

func (m dashboardModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch message := message.(type) {
	case tea.WindowSizeMsg:
		m.recalculateLayout(message.Width, message.Height)
		return m, nil
	case responseMsg:
		m.lastPath, m.lastMethod, m.lastBody = message.path, message.method, message.body
		if message.tokenError != "" {
			if !m.sessionRevoked {
				m.resumeTitle, m.resumeContent = m.pageTitle, m.pageContent
				m.sessionCode = message.tokenError
				m.sessionRevoked = true
				if m.saveDraft != nil && isStateChangingMethod(message.method) {
					if err := m.saveDraft(message.path, message.method, message.body); err != nil {
						m.errorText = i18n.TranslateFormat(m.lang, "client.tui.draft_save_failed", map[string]string{"error": err.Error()})
					}
				}
				if m.clearToken != nil {
					if err := m.clearToken(); err != nil {
						m.errorText = i18n.TranslateFormat(m.lang, "client.tui.token_clear_failed", map[string]string{"error": err.Error()})
					}
				}
			}
			return m, nil
		}
		m.pageTitle = message.title
		m.errorText = ""
		if message.err != nil {
			m.errorText = localizeTUIError(m.lang, message.err)
			m.pageContent = m.tr("request_failed")
		} else {
			m.pageContent = message.content
		}
		m.viewport.SetContent(m.pageContent)
		return m, nil
	case reloginFinishedMsg:
		if message.err != nil {
			m.errorText = i18n.TranslateFormat(m.lang, "client.tui.relogin_failed", map[string]string{"error": message.err.Error()})
			return m, nil
		}
		if strings.TrimSpace(message.token) == "" {
			m.errorText = m.tr("relogin_token_missing")
			return m, nil
		}
		m.token = message.token
		m.sessionRevoked = false
		m.sessionCode = ""
		m.errorText = ""
		m.pageTitle, m.pageContent = m.resumeTitle, m.resumeContent
		m.viewport.SetContent(m.pageContent)
		return m, nil
	case promptMsg:
		m.pageTitle, m.pageContent = message.title, message.description
		m.waitingFor = message.action
		m.errorText = ""
		m.actionInput.Prompt = "Input: "
		m.actionInput.SetValue("")
		return m, m.actionInput.Focus()
	case openHelpMsg:
		m.showHelp = true
		return m, nil
	case tea.KeyPressMsg:
		key := message.String()
		if m.sessionRevoked {
			switch key {
			case "q", "ctrl+c":
				return m, tea.Quit
			case "r", "enter":
				if m.loginCommand == nil || m.reloadToken == nil {
					m.errorText = m.tr("relogin_unavailable")
					return m, nil
				}
				command, err := m.loginCommand(m.server)
				if err != nil {
					m.errorText = i18n.TranslateFormat(m.lang, "client.tui.relogin_failed", map[string]string{"error": err.Error()})
					return m, nil
				}
				if command == nil {
					m.errorText = m.tr("relogin_unavailable")
					return m, nil
				}
				return m, tea.ExecProcess(command, func(err error) tea.Msg {
					if err != nil {
						return reloginFinishedMsg{err: err}
					}
					token, err := m.reloadToken()
					return reloginFinishedMsg{token: token, err: err}
				})
			}
			return m, nil
		}
		if m.setupMode {
			if key == "ctrl+c" || key == "esc" {
				return m, tea.Quit
			}
			if key == "enter" {
				parsed, err := url.Parse(strings.TrimSpace(m.serverInput.Value()))
				if err != nil || parsed.Host == "" || parsed.User != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") {
					m.errorText = m.tr("valid_url")
					return m, nil
				}
				server := strings.TrimRight(parsed.String(), "/")
				if m.validateServer != nil {
					if err := m.validateServer(server); err != nil {
						m.errorText = err.Error()
						return m, nil
					}
				}
				if m.saveServer != nil {
					if err := m.saveServer(server); err != nil {
						m.errorText = i18n.TranslateFormat(m.lang, "client.tui.save_failed", map[string]string{"error": err.Error()})
						return m, nil
					}
				}
				m.server = server
				m.setupMode = false
				m.errorText = ""
				m.pageTitle = "API root"
				m.pageContent = m.tr("server_saved")
				m.viewport.SetContent(m.pageContent)
				return m, nil
			}
			var command tea.Cmd
			m.serverInput, command = m.serverInput.Update(message)
			return m, command
		}
		if m.waitingFor != "" {
			if key == "esc" {
				m.waitingFor = ""
				m.errorText = ""
				return m, nil
			}
			if key == "enter" {
				action, value := m.waitingFor, strings.TrimSpace(m.actionInput.Value())
				m.waitingFor = ""
				m.actionInput.SetValue("")
				return m, m.commandForInput(action, value)
			}
			var command tea.Cmd
			m.actionInput, command = m.actionInput.Update(message)
			return m, command
		}
		if m.searchMode {
			if key == "esc" {
				m.searchMode = false
				m.search.Blur()
				m.updateFilter()
				return m, nil
			}
			if key == "enter" {
				m.searchMode = false
				m.search.Blur()
				return m, nil
			}
			var command tea.Cmd
			m.search, command = m.search.Update(message)
			m.updateFilter()
			return m, command
		}
		switch key {
		case "q", "ctrl+c":
			return m, tea.Quit
		case "?":
			m.showHelp = !m.showHelp
		case "/":
			m.searchMode = true
			return m, m.search.Focus()
		case "up", "k":
			if m.selected > 0 {
				m.selected--
			}
		case "down", "j":
			if m.selected+1 < len(m.filtered) {
				m.selected++
			}
		case "tab":
			if len(m.filtered) > 0 {
				m.selected = (m.selected + 1) % len(m.filtered)
			}
		case "shift+tab":
			if len(m.filtered) > 0 {
				m.selected = (m.selected - 1 + len(m.filtered)) % len(m.filtered)
			}
		case "enter":
			return m, m.activate()
		case "r":
			return m, m.refresh()
		default:
			var command tea.Cmd
			m.viewport, command = m.viewport.Update(message)
			return m, command
		}
	case tea.MouseClickMsg:
		if !m.mouse || m.setupMode || m.waitingFor != "" || m.showHelp || m.width < 40 || m.height < 10 || message.Button != tea.MouseLeft {
			return m, nil
		}
		menuOffset := 2
		if m.searchMode || m.search.Value() != "" {
			menuOffset++
		}
		index := message.Y - menuOffset
		if index >= 0 && index < len(m.filtered) {
			m.selected = index
			return m, m.activate()
		}
	case tea.MouseWheelMsg:
		var command tea.Cmd
		m.viewport, command = m.viewport.Update(message)
		return m, command
	}
	return m, nil
}

func (m dashboardModel) View() tea.View {
	var builder strings.Builder
	colorEnabled := commonoutput.ColorEnabled(m.colorOverride, m.configuredColor)
	styles := StylesFromTerminalPalette(m.theme.Palette, colorEnabled)
	mutedStyle := styles.Muted
	selectedStyle := styles.Selected
	separator := "·"
	marker := "›"
	if !m.unicode {
		separator, marker = "-", ">"
	}
	serverURL := m.server
	if serverURL == "" {
		serverURL = "(not configured)"
	}
	header := strings.TrimSpace(m.binaryName) + " · " + strings.TrimSpace(m.version) + " · " + serverURL
	titleStyle := styles.Title
	if !term.IsTerminal(int(os.Stdout.Fd())) {
		titleStyle = lipgloss.NewStyle()
	}
	builder.WriteString(titleStyle.Render(header))
	builder.WriteByte('\n')
	if m.sessionRevoked {
		messageKey := "session_invalid"
		if m.sessionCode == "TOKEN_REVOKED" {
			messageKey = "session_revoked"
		}
		modal := []string{m.tr(messageKey), "", "[r] " + m.tr("relogin"), "[q] " + m.tr("quit")}
		if m.errorText != "" {
			modal = append(modal, "", styles.Error.Render(m.errorText))
		}
		builder.WriteString("\n" + lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).Padding(1, 2).Render(strings.Join(modal, "\n")))
		view := tea.NewView(builder.String())
		view.AltScreen = true
		if m.mouse {
			view.MouseMode = tea.MouseModeCellMotion
		}
		return view
	}
	if m.setupMode {
		builder.WriteString("\n" + m.tr("first_run") + "\n")
		builder.WriteString(m.pageContent + "\n\n")
		builder.WriteString(m.serverInput.View())
		builder.WriteString("\nPress Enter to save " + separator + " Esc to quit")
		if m.errorText != "" {
			builder.WriteString("\n" + styles.Error.Render(m.errorText))
		}
	} else if m.waitingFor != "" {
		builder.WriteString("\n" + m.pageTitle + "\n")
		builder.WriteString(m.pageContent + "\n\n")
		builder.WriteString(m.actionInput.View())
		builder.WriteString("\nPress Enter to continue " + separator + " Esc to cancel")
		if m.errorText != "" {
			builder.WriteString("\n" + styles.Error.Render(m.errorText))
		}
	} else if m.width < 40 || m.height < 10 {
		dimensions := "40x10"
		if m.unicode {
			dimensions = "40×10"
		}
		builder.WriteString(i18n.TranslateFormat(m.lang, "client.tui.small_terminal", map[string]string{"size": dimensions}) + "\n")
		builder.WriteString(m.pageTitle + "\n")
		builder.WriteString(m.pageContent)
	} else if m.showHelp {
		if m.unicode {
			builder.WriteString("\n" + m.tr("navigation") + "\n" + m.tr("help_text") + "\n")
			builder.WriteString("\n" + m.tr("operations") + "\n" + strings.Join(m.menuLabels()[:len(m.menuLabels())-2], " · ") + "\n")
		} else {
			builder.WriteString("\n" + m.tr("navigation") + "\n" + m.tr("help_text_ascii") + "\n")
			builder.WriteString("\n" + m.tr("operations") + "\n" + strings.Join(m.menuLabels()[:len(m.menuLabels())-2], "; ") + "\n")
		}
		builder.WriteString(m.tr("layout_adapts") + "\n")
	} else {
		if m.searchMode || m.search.Value() != "" {
			builder.WriteString(m.search.View())
			builder.WriteString("\n")
		}
		menu := make([]string, 0, len(m.filtered))
		for index, item := range m.filtered {
			line := "  " + item
			if index == m.selected {
				line = selectedStyle.Render(marker + " " + item)
			}
			menu = append(menu, line)
		}
		if len(menu) == 0 {
			menu = append(menu, mutedStyle.Render(m.tr("no_results")))
		}
		if m.sizeMode.ShowSidebar() {
			left := lipgloss.NewStyle().Width(max(24, m.width/3-2)).MaxHeight(max(1, m.height-6)).Render(strings.Join(menu, "\n"))
			right := lipgloss.NewStyle().Width(max(24, m.width-m.width/3-2)).MaxHeight(max(1, m.height-6)).Render(m.pageTitle + "\n\n" + m.viewport.View())
			builder.WriteString(lipgloss.JoinHorizontal(lipgloss.Top, left, right))
		} else {
			builder.WriteString(strings.Join(menu, "\n"))
			builder.WriteString("\n\n" + selectedStyle.Render(m.pageTitle) + "\n")
			builder.WriteString(m.viewport.View())
		}
		if m.errorText != "" {
			builder.WriteString("\n" + styles.Error.Render(m.errorText))
		}
		builder.WriteString("\n" + mutedStyle.Render(helpText(m.sizeMode, m.unicode, m.lang)))
	}
	view := tea.NewView(builder.String())
	view.AltScreen = true
	if m.mouse {
		view.MouseMode = tea.MouseModeCellMotion
	}
	return view
}

func (m *dashboardModel) recalculateLayout(width, height int) {
	if width < 1 {
		width = 1
	}
	if height < 1 {
		height = 1
	}
	m.width, m.height = width, height
	m.sizeMode = terminalSizeMode(width, height)
	contentWidth := width - 2
	if m.sizeMode.ShowSidebar() {
		contentWidth = width - width/3 - 3
	}
	if contentWidth < 1 {
		contentWidth = 1
	}
	contentHeight := height - 8
	if contentHeight < 1 {
		contentHeight = 1
	}
	m.viewport.SetWidth(contentWidth)
	m.viewport.SetHeight(contentHeight)
	m.search.SetWidth(contentWidth)
	m.serverInput.SetWidth(contentWidth)
	m.actionInput.SetWidth(contentWidth)
	m.updateFilter()
}

func terminalSizeMode(width, height int) terminal.SizeMode {
	return terminal.ModeForSize(width, height)
}

func (m *dashboardModel) updateFilter() {
	items := m.menuLabels()
	query := strings.ToLower(strings.TrimSpace(m.search.Value()))
	m.filtered = m.filtered[:0]
	for _, item := range items {
		if query == "" || strings.Contains(strings.ToLower(item), query) {
			m.filtered = append(m.filtered, item)
		}
	}
	if m.selected >= len(m.filtered) {
		m.selected = max(0, len(m.filtered)-1)
	}
}

func (m dashboardModel) tr(key string) string {
	return tr(m.lang, key)
}

func tr(lang, key string) string {
	return i18n.Translate(lang, "client.tui."+key)
}

func validDeliveryMode(mode string) bool {
	return mode == "realtime" || mode == "digest" || mode == "nomail" || mode == "announcement"
}

func (m dashboardModel) menuLabels() []string {
	return []string{m.tr("api_root"), m.tr("server_health"), m.tr("public_groups"), m.tr("show_group"), m.tr("create_group"), m.tr("update_group"), m.tr("delete_group"), m.tr("group_articles"), m.tr("article_by_id"), m.tr("article_search"), m.tr("cancel_article"), m.tr("list_tokens"), m.tr("create_token"), m.tr("revoke_token"), m.tr("list_peers"), m.tr("show_peer"), m.tr("create_peer"), m.tr("update_peer"), m.tr("delete_peer"), m.tr("test_peer"), m.tr("list_subscribers"), m.tr("add_subscriber"), m.tr("subscriber_invite"), m.tr("subscriber_import"), m.tr("subscriber_mode"), m.tr("remove_subscriber"), m.tr("moderation_queue"), m.tr("approve_article"), m.tr("reject_article"), m.tr("hold_sender"), m.tr("unhold_sender"), m.tr("users_list"), m.tr("users_invite"), m.tr("users_suspend"), m.tr("users_unsuspend"), m.tr("orgs_list"), m.tr("orgs_show"), m.tr("orgs_create"), m.tr("orgs_delete"), m.tr("orgs_members"), m.tr("orgs_member_add"), m.tr("orgs_member_role"), m.tr("orgs_member_remove"), m.tr("webhooks_list"), m.tr("webhooks_add"), m.tr("webhooks_show"), m.tr("webhooks_logs"), m.tr("webhooks_enable"), m.tr("webhooks_disable"), m.tr("webhooks_delete"), m.tr("admin_audit"), m.tr("audit_export"), m.tr("config_reload"), m.tr("help"), m.tr("quit")}
}

func localizeTUIError(lang string, err error) string {
	message := err.Error()
	for _, diagnostic := range []struct{ prefix, key string }{
		{"decode response: ", "err_decode_response"},
		{"format response: ", "err_format_response"},
	} {
		if strings.HasPrefix(message, diagnostic.prefix) {
			return i18n.TranslateFormat(lang, "client.errors."+diagnostic.key, map[string]string{"error": strings.TrimPrefix(message, diagnostic.prefix)})
		}
	}
	if strings.HasPrefix(message, "cannot reach server or cluster nodes (last error: ") {
		cause := strings.TrimSuffix(strings.TrimPrefix(message, "cannot reach server or cluster nodes (last error: "), ")")
		return i18n.TranslateFormat(lang, "client.errors.err_tui_connection", map[string]string{"error": cause})
	}
	if strings.HasPrefix(message, "HTTP ") {
		statusAndMessage := strings.TrimPrefix(message, "HTTP ")
		status, details, found := strings.Cut(statusAndMessage, ": ")
		if found {
			return i18n.TranslateFormat(lang, "client.errors.err_http_status", map[string]string{"status": status, "message": details})
		}
	}
	return message
}

func (m dashboardModel) activate() tea.Cmd {
	if len(m.filtered) == 0 {
		return nil
	}
	switch m.filtered[m.selected] {
	case m.tr("api_root"):
		return m.requestPath(m.tr("api_root"), "", http.MethodGet, "")
	case m.tr("server_health"):
		return m.requestPath(m.tr("server_health"), "/server/healthz", http.MethodGet, "")
	case m.tr("public_groups"):
		return m.requestPath(m.tr("public_groups"), "/groups", http.MethodGet, "")
	case m.tr("show_group"):
		return m.prompt(m.tr("show_group"), m.tr("enter_group"), "group_show")
	case m.tr("create_group"):
		return m.prompt(m.tr("create_group"), m.tr("enter_group_create"), "group_create")
	case m.tr("update_group"):
		return m.prompt(m.tr("update_group"), m.tr("enter_group_update"), "group_update")
	case m.tr("delete_group"):
		return m.prompt(m.tr("delete_group"), m.tr("enter_group"), "group_delete")
	case m.tr("group_articles"):
		return m.prompt(m.tr("group_articles"), m.tr("enter_group"), "group")
	case m.tr("article_by_id"):
		return m.prompt(m.tr("article_by_id"), m.tr("enter_message_id"), "message_id")
	case m.tr("article_search"):
		return m.prompt(m.tr("article_search"), m.tr("enter_article_filters"), "article_search")
	case m.tr("cancel_article"):
		return m.prompt(m.tr("cancel_article"), m.tr("enter_message_id"), "article_cancel")
	case m.tr("list_tokens"):
		return m.requestPath(m.tr("list_tokens"), "/users/tokens", http.MethodGet, "")
	case m.tr("create_token"):
		return m.prompt(m.tr("create_token"), m.tr("enter_token_name"), "token_create")
	case m.tr("revoke_token"):
		return m.prompt(m.tr("revoke_token"), m.tr("enter_token_id"), "token_revoke")
	case m.tr("list_peers"):
		return m.requestPath(m.tr("list_peers"), "/peers", http.MethodGet, "")
	case m.tr("show_peer"):
		return m.prompt(m.tr("show_peer"), m.tr("enter_peer_id"), "peer_show")
	case m.tr("create_peer"):
		return m.prompt(m.tr("create_peer"), m.tr("enter_peer_options"), "peer_create")
	case m.tr("update_peer"):
		return m.prompt(m.tr("update_peer"), m.tr("enter_peer_update"), "peer_update")
	case m.tr("delete_peer"):
		return m.prompt(m.tr("delete_peer"), m.tr("enter_peer_id"), "peer_delete")
	case m.tr("test_peer"):
		return m.prompt(m.tr("test_peer"), m.tr("enter_peer_id"), "peer_test")
	case m.tr("list_subscribers"):
		return m.prompt(m.tr("list_subscribers"), m.tr("enter_moderation_group"), "subscriber_list")
	case m.tr("add_subscriber"):
		return m.prompt(m.tr("add_subscriber"), m.tr("enter_subscriber_group"), "subscriber_add")
	case m.tr("subscriber_invite"):
		return m.prompt(m.tr("subscriber_invite"), m.tr("enter_subscriber_invite"), "subscriber_invite")
	case m.tr("subscriber_import"):
		return m.prompt(m.tr("subscriber_import"), m.tr("enter_subscriber_import"), "subscriber_import")
	case m.tr("subscriber_mode"):
		return m.prompt(m.tr("subscriber_mode"), m.tr("enter_subscriber_mode"), "subscriber_mode")
	case m.tr("remove_subscriber"):
		return m.prompt(m.tr("remove_subscriber"), m.tr("enter_subscriber_remove"), "subscriber_remove")
	case m.tr("moderation_queue"):
		return m.prompt(m.tr("moderation_queue"), m.tr("enter_moderation_group"), "moderation_list")
	case m.tr("approve_article"):
		return m.prompt(m.tr("approve_article"), m.tr("enter_moderation_approval"), "moderation_approve")
	case m.tr("reject_article"):
		return m.prompt(m.tr("reject_article"), m.tr("enter_moderation_rejection"), "moderation_reject")
	case m.tr("hold_sender"):
		return m.prompt(m.tr("hold_sender"), m.tr("enter_sender_hold"), "sender_hold")
	case m.tr("unhold_sender"):
		return m.prompt(m.tr("unhold_sender"), m.tr("enter_sender_hold"), "sender_unhold")
	case m.tr("users_list"):
		return m.requestPath(m.tr("admin_users"), "/server/client-admin/users", http.MethodGet, "")
	case m.tr("users_invite"):
		return m.prompt(m.tr("users_invite"), m.tr("enter_user_invite"), "user_invite")
	case m.tr("users_suspend"), m.tr("users_unsuspend"):
		if m.filtered[m.selected] == m.tr("users_suspend") {
			return m.prompt(m.tr("users_suspend"), m.tr("enter_user_id"), "user_suspend")
		}
		return m.prompt(m.tr("users_unsuspend"), m.tr("enter_user_id"), "user_unsuspend")
	case m.tr("orgs_list"):
		return m.requestPath(m.tr("admin_orgs"), "/orgs", http.MethodGet, "")
	case m.tr("orgs_show"), m.tr("orgs_delete"), m.tr("orgs_members"):
		action := "org_show"
		title, prompt := m.tr("orgs_show"), m.tr("enter_org_slug")
		if m.filtered[m.selected] == m.tr("orgs_delete") {
			action, title = "org_delete", m.tr("orgs_delete")
		} else if m.filtered[m.selected] == m.tr("orgs_members") {
			action, title = "org_members", m.tr("orgs_members")
		}
		return m.prompt(title, prompt, action)
	case m.tr("orgs_create"):
		return m.prompt(m.tr("orgs_create"), m.tr("enter_org_slug"), "org_create")
	case m.tr("orgs_member_add"):
		return m.prompt(m.tr("orgs_member_add"), m.tr("enter_org_member_add"), "org_member_add")
	case m.tr("orgs_member_role"):
		return m.prompt(m.tr("orgs_member_role"), m.tr("enter_org_member_role"), "org_member_role")
	case m.tr("orgs_member_remove"):
		return m.prompt(m.tr("orgs_member_remove"), m.tr("enter_org_member_remove"), "org_member_remove")
	case m.tr("webhooks_list"):
		return m.requestPath(m.tr("webhooks_list"), "/webhooks", http.MethodGet, "")
	case m.tr("webhooks_add"):
		return m.prompt(m.tr("webhooks_add"), m.tr("enter_webhook_create"), "webhook_create")
	case m.tr("webhooks_logs"):
		return m.prompt(m.tr("webhooks_logs"), m.tr("enter_webhook_logs"), "webhook_logs")
	case m.tr("webhooks_show"), m.tr("webhooks_enable"), m.tr("webhooks_disable"), m.tr("webhooks_delete"):
		label := m.filtered[m.selected]
		action, title := "show", m.tr("webhooks_show")
		switch label {
		case m.tr("webhooks_enable"):
			action, title = "enable", m.tr("webhooks_enable")
		case m.tr("webhooks_disable"):
			action, title = "disable", m.tr("webhooks_disable")
		case m.tr("webhooks_delete"):
			action, title = "delete", m.tr("webhooks_delete")
		}
		return m.prompt(title, m.tr("enter_webhook_id"), "webhook_"+action)
	case m.tr("admin_audit"):
		return m.prompt(m.tr("admin_audit"), m.tr("enter_article_filters"), "audit_search")
	case m.tr("audit_export"):
		return m.prompt(m.tr("audit_export"), m.tr("enter_article_filters"), "audit_export")
	case m.tr("config_reload"):
		return m.requestPath(m.tr("config_reload"), "/server/config/reload", http.MethodPost, "{}")
	case m.tr("help"):
		return func() tea.Msg { return openHelpMsg{} }
	default:
		return tea.Quit
	}
}

func (m dashboardModel) refresh() tea.Cmd {
	if m.lastMethod != http.MethodGet {
		return nil
	}
	return m.requestPath(m.pageTitle, m.lastPath, m.lastMethod, m.lastBody)
}

func (m dashboardModel) refreshPath(title, route string) tea.Cmd {
	return m.requestPath(title, route, http.MethodGet, "")
}

func (m dashboardModel) prompt(title, description, action string) tea.Cmd {
	return func() tea.Msg { return promptMsg{title: title, description: description, action: action} }
}

func (m dashboardModel) commandForInput(action, value string) tea.Cmd {
	switch action {
	case "article_search", "audit_search", "audit_export":
		filters := url.Values{}
		for _, option := range strings.Fields(value) {
			key, setting, found := strings.Cut(option, "=")
			if !found || setting == "" {
				return m.promptError(m.tr("enter_article_filters"))
			}
			allowed := map[string]bool{"group": true, "sender": true, "subject": true, "from": true, "to": true, "limit": true, "actor": true, "resource_type": true, "category": true, "severity": true, "range": true, "ip": true, "q": true}
			if !allowed[key] || filters.Has(key) {
				return m.promptError(m.tr("enter_article_filters"))
			}
			filters.Set(key, setting)
		}
		route := "/articles/search"
		title := m.tr("article_search")
		if action == "audit_search" || action == "audit_export" {
			route, title = "/audit-logs", m.tr("admin_audit")
		}
		if action == "audit_export" {
			route, title = "/audit-logs/export", m.tr("audit_export")
			filters.Set("format", "csv")
		}
		if encoded := filters.Encode(); encoded != "" {
			route += "?" + encoded
		}
		return m.requestPath(title, route, http.MethodGet, "")
	case "article_cancel":
		if value == "" {
			return m.promptError(m.tr("message_required"))
		}
		return m.requestPath(m.tr("cancel_article"), "/articles/"+url.PathEscape(value)+"/cancel", http.MethodPost, "{}")
	case "webhook_show", "webhook_enable", "webhook_disable", "webhook_delete":
		id := strings.TrimSpace(value)
		if id == "" {
			return m.promptError(m.tr("enter_webhook_id"))
		}
		method, title := http.MethodGet, m.tr("webhooks_show")
		if action == "webhook_enable" || action == "webhook_disable" {
			method, title = http.MethodPatch, m.tr("webhooks_enable")
			enabled := action == "webhook_enable"
			body, err := json.Marshal(map[string]bool{"enabled": enabled})
			if err != nil {
				return m.promptError(m.tr("token_encode_failed"))
			}
			return m.requestPath(title, "/webhooks/"+url.PathEscape(id), method, string(body))
		}
		if action == "webhook_delete" {
			method, title = http.MethodDelete, m.tr("webhooks_delete")
		}
		return m.requestPath(title, "/webhooks/"+url.PathEscape(id), method, "")
	case "webhook_create":
		parts := strings.Fields(value)
		if len(parts) != 3 || !strings.HasPrefix(parts[1], "events=") || !strings.HasPrefix(parts[2], "secret_file=") {
			return m.promptError(m.tr("enter_webhook_create"))
		}
		file := strings.TrimPrefix(parts[2], "secret_file=")
		info, err := os.Stat(file)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 16384 {
			return m.promptError(m.tr("webhook_secret_file_invalid"))
		}
		secret, err := os.ReadFile(file)
		if err != nil || len(secret) > 16384 || len(strings.TrimSpace(string(secret))) < 32 {
			return m.promptError(m.tr("webhook_secret_file_invalid"))
		}
		events := strings.Split(strings.TrimPrefix(parts[1], "events="), ",")
		for index := range events {
			events[index] = strings.TrimSpace(events[index])
			if events[index] == "" {
				return m.promptError(m.tr("enter_webhook_create"))
			}
		}
		payload, err := json.Marshal(map[string]any{"endpoint_url": parts[0], "events": events, "secret": strings.TrimSpace(string(secret))})
		if err != nil {
			return m.promptError(m.tr("token_encode_failed"))
		}
		return m.requestPath(m.tr("webhooks_add"), "/webhooks", http.MethodPost, string(payload))
	case "webhook_logs":
		parts := strings.Fields(value)
		if len(parts) < 1 || len(parts) > 2 {
			return m.promptError(m.tr("enter_webhook_logs"))
		}
		limit := "20"
		if len(parts) == 2 {
			setting := strings.TrimPrefix(parts[1], "limit=")
			parsed, err := strconv.Atoi(setting)
			if !strings.HasPrefix(parts[1], "limit=") || err != nil || parsed < 1 || parsed > 100 {
				return m.promptError(m.tr("enter_webhook_logs"))
			}
			limit = strconv.Itoa(parsed)
		}
		return m.requestPath(m.tr("webhooks_logs"), "/webhooks/"+url.PathEscape(parts[0])+"?limit="+limit, http.MethodGet, "")
	case "user_invite":
		parts := strings.Fields(value)
		if len(parts) != 2 || !strings.Contains(parts[1], "@") {
			return m.promptError(m.tr("enter_user_invite"))
		}
		body, err := json.Marshal(map[string]string{"username": parts[0], "email": parts[1]})
		if err != nil {
			return m.promptError(m.tr("token_encode_failed"))
		}
		return m.requestPath(m.tr("users_invite"), "/server/client-admin/users", http.MethodPost, string(body))
	case "user_suspend", "user_unsuspend":
		if value == "" {
			return m.promptError(m.tr("enter_user_id"))
		}
		suspended := action == "user_suspend"
		body, err := json.Marshal(map[string]bool{"suspended": suspended})
		if err != nil {
			return m.promptError(m.tr("token_encode_failed"))
		}
		title := m.tr("users_suspend")
		if !suspended {
			title = m.tr("users_unsuspend")
		}
		return m.requestPath(title, "/server/client-admin/users/"+url.PathEscape(value), http.MethodPatch, string(body))
	case "org_show", "org_delete", "org_members":
		if value == "" {
			return m.promptError(m.tr("enter_org_slug"))
		}
		route, method, title := "/orgs/"+url.PathEscape(value), http.MethodGet, m.tr("orgs_show")
		switch action {
		case "org_delete":
			method, title = http.MethodDelete, m.tr("orgs_delete")
		case "org_members":
			route, title = route+"/members", m.tr("orgs_members")
		}
		return m.requestPath(title, route, method, "")
	case "org_create":
		parts := strings.Fields(value)
		if len(parts) == 0 {
			return m.promptError(m.tr("enter_org_slug"))
		}
		values := map[string]string{"slug": parts[0]}
		for _, item := range parts[1:] {
			key, setting, found := strings.Cut(item, "=")
			if !found || setting == "" || key != "name" && key != "description" {
				return m.promptError(m.tr("enter_org_slug"))
			}
			values[key] = setting
		}
		body, err := json.Marshal(values)
		if err != nil {
			return m.promptError(m.tr("token_encode_failed"))
		}
		return m.requestPath(m.tr("orgs_create"), "/orgs", http.MethodPost, string(body))
	case "org_member_add", "org_member_role", "org_member_remove":
		parts := strings.Fields(value)
		if len(parts) < 2 {
			return m.promptError(m.tr("enter_org_member_add"))
		}
		route := "/orgs/" + url.PathEscape(parts[0]) + "/members"
		method, title := http.MethodPost, m.tr("orgs_member_add")
		values := map[string]string{}
		if action == "org_member_add" {
			for _, option := range parts[1:] {
				key, setting, found := strings.Cut(option, "=")
				if !found || setting == "" || key != "username" && key != "role" {
					return m.promptError(m.tr("enter_org_member_add"))
				}
				values[key] = setting
			}
			if values["username"] == "" {
				return m.promptError(m.tr("enter_org_member_add"))
			}
		} else {
			route += "/" + url.PathEscape(parts[1])
			if action == "org_member_remove" {
				method, title = http.MethodDelete, m.tr("orgs_member_remove")
			} else {
				method, title = http.MethodPatch, m.tr("orgs_member_role")
				if len(parts) != 3 || !strings.HasPrefix(parts[2], "role=") {
					return m.promptError(m.tr("enter_org_member_role"))
				}
				role := strings.TrimPrefix(parts[2], "role=")
				if role != "owner" && role != "admin" && role != "moderator" {
					return m.promptError(m.tr("enter_org_member_role"))
				}
				values["role"] = role
			}
		}
		body, err := json.Marshal(values)
		if err != nil {
			return m.promptError(m.tr("token_encode_failed"))
		}
		return m.requestPath(title, route, method, string(body))
	case "sender_hold", "sender_unhold":
		parts := strings.Fields(value)
		if len(parts) != 2 {
			return m.promptError(m.tr("enter_sender_hold"))
		}
		operation := "hold"
		title := m.tr("hold_sender")
		if action == "sender_unhold" {
			operation, title = "unhold", m.tr("unhold_sender")
		}
		body, err := json.Marshal(map[string]string{"sender_pattern": parts[1]})
		if err != nil {
			return m.promptError(m.tr("token_encode_failed"))
		}
		return m.requestPath(title, "/groups/"+url.PathEscape(parts[0])+"/senders/"+operation, http.MethodPost, string(body))
	case "group_show", "group_delete":
		group := strings.TrimSpace(value)
		if group == "" {
			return m.promptError(m.tr("group_required"))
		}
		method, title := http.MethodGet, m.tr("show_group")
		if action == "group_delete" {
			method, title = http.MethodDelete, m.tr("delete_group")
		}
		return m.requestPath(title, "/groups/"+url.PathEscape(group), method, "")
	case "group_create", "group_update":
		parts := strings.Fields(value)
		minimum := 1
		if action == "group_update" {
			minimum = 2
		}
		if len(parts) < minimum {
			return m.promptError(m.tr("group_settings_invalid"))
		}
		group := parts[0]
		settings := map[string]any{}
		method, route, title := http.MethodPost, "/groups", m.tr("create_group")
		if action == "group_create" {
			settings = map[string]any{"name": group, "visibility": "public", "posting_policy": "open", "peering_enabled": true, "default_delivery_mode": "realtime"}
			if len(parts) > 1 && !strings.Contains(parts[1], "=") {
				settings["description"] = strings.Join(parts[1:], " ")
			} else if err := m.applyGroupOptions(settings, parts[1:]); err != nil {
				return m.promptError(err.Error())
			}
		} else {
			method, route, title = http.MethodPatch, "/groups/"+url.PathEscape(group), m.tr("update_group")
			if err := m.applyGroupOptions(settings, parts[1:]); err != nil {
				return m.promptError(err.Error())
			}
			if len(settings) == 0 {
				return m.promptError(m.tr("group_settings_invalid"))
			}
		}
		body, err := json.Marshal(settings)
		if err != nil {
			return m.promptError(m.tr("token_encode_failed"))
		}
		return m.requestPath(title, route, method, string(body))
	case "subscriber_list", "moderation_list":
		group := strings.TrimSpace(value)
		if group == "" {
			return m.promptError(m.tr("moderation_group_required"))
		}
		if action == "subscriber_list" {
			return m.requestPath(m.tr("list_subscribers"), "/groups/"+url.PathEscape(group)+"/subscribers", http.MethodGet, "")
		}
		return m.requestPath(m.tr("moderation_queue"), "/groups/"+url.PathEscape(group)+"/moderation", http.MethodGet, "")
	case "subscriber_add", "subscriber_mode", "subscriber_remove":
		parts := strings.Fields(value)
		if len(parts) < 2 {
			return m.promptError(m.tr("subscriber_input_invalid"))
		}
		group := parts[0]
		settings := map[string]string{}
		for _, part := range parts[1:] {
			key, setting, found := strings.Cut(part, "=")
			if !found || setting == "" || (key != "user_id" && key != "delivery_mode") {
				return m.promptError(m.tr("subscriber_input_invalid"))
			}
			settings[key] = setting
		}
		if settings["user_id"] == "" {
			return m.promptError(m.tr("subscriber_input_invalid"))
		}
		method := http.MethodPost
		title := m.tr("add_subscriber")
		if action == "subscriber_mode" {
			if !validDeliveryMode(settings["delivery_mode"]) {
				return m.promptError(m.tr("subscriber_mode_invalid"))
			}
			method, title = http.MethodPatch, m.tr("subscriber_mode")
		} else if action == "subscriber_remove" {
			method, title = http.MethodDelete, m.tr("remove_subscriber")
			delete(settings, "delivery_mode")
		} else if len(settings) > 2 || settings["delivery_mode"] != "" && !validDeliveryMode(settings["delivery_mode"]) {
			return m.promptError(m.tr("subscriber_input_invalid"))
		}
		body, err := json.Marshal(settings)
		if err != nil {
			return m.promptError(m.tr("token_encode_failed"))
		}
		return m.requestPath(title, "/groups/"+url.PathEscape(group)+"/subscribers", method, string(body))
	case "subscriber_import":
		parts := strings.Fields(value)
		if len(parts) < 2 || len(parts) > 3 || len(parts) == 3 && parts[2] != "--dry-run" {
			return m.promptError(m.tr("enter_subscriber_import"))
		}
		info, err := os.Stat(parts[1])
		if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
			return m.promptError(m.tr("subscriber_import_file_invalid"))
		}
		data, err := os.ReadFile(parts[1])
		if err != nil || len(data) > 1<<20 {
			return m.promptError(m.tr("subscriber_import_file_invalid"))
		}
		route := "/groups/" + url.PathEscape(parts[0]) + "/subscribers/import"
		if len(parts) == 3 {
			route += "?dry_run=true"
		}
		return m.requestPath(m.tr("subscriber_import"), route, http.MethodPost, string(data))
	case "subscriber_invite":
		parts := strings.Fields(value)
		if len(parts) < 2 || len(parts) > 3 || !strings.HasPrefix(parts[1], "email=") || !strings.Contains(strings.TrimPrefix(parts[1], "email="), "@") {
			return m.promptError(m.tr("enter_subscriber_invite"))
		}
		values := map[string]string{"email": strings.TrimPrefix(parts[1], "email=")}
		if len(parts) == 3 {
			key, mode, found := strings.Cut(parts[2], "=")
			if !found || key != "delivery_mode" || !validDeliveryMode(mode) {
				return m.promptError(m.tr("subscriber_mode_invalid"))
			}
			values[key] = mode
		}
		body, err := json.Marshal(values)
		if err != nil {
			return m.promptError(m.tr("token_encode_failed"))
		}
		return m.requestPath(m.tr("subscriber_invite"), "/groups/"+url.PathEscape(parts[0])+"/subscribers", http.MethodPost, string(body))
	case "moderation_approve", "moderation_reject":
		parts := strings.Fields(value)
		if len(parts) < 2 || action == "moderation_approve" && len(parts) != 2 {
			if action == "moderation_reject" {
				return m.promptError(m.tr("moderation_rejection_invalid"))
			}
			return m.promptError(m.tr("moderation_approval_invalid"))
		}
		decision, title := "approved", m.tr("approve_article")
		reason := ""
		if action == "moderation_reject" {
			decision, title, reason = "rejected", m.tr("reject_article"), strings.Join(parts[2:], " ")
		}
		body, err := json.Marshal(map[string]string{"decision": decision, "reason": reason})
		if err != nil {
			return m.promptError(m.tr("token_encode_failed"))
		}
		route := "/groups/" + url.PathEscape(parts[0]) + "/moderation/" + url.PathEscape(parts[1])
		return m.requestPath(title, route, http.MethodPost, string(body))
	case "group":
		if value == "" {
			return m.promptError(m.tr("group_required"))
		}
		return m.requestPath("Group articles", "/groups/"+url.PathEscape(value)+"/articles", http.MethodGet, "")
	case "message_id":
		if value == "" {
			return m.promptError(m.tr("message_required"))
		}
		return m.requestPath("Article by Message-ID", "/articles/"+url.PathEscape(value), http.MethodGet, "")
	case "token_create":
		parts := strings.Fields(value)
		if len(parts) == 0 || len(parts) > 2 {
			return m.promptError(m.tr("token_name_required"))
		}
		scope := "read"
		if len(parts) == 2 {
			scope = parts[1]
		}
		body, err := json.Marshal(map[string]string{"name": parts[0], "scope": scope})
		if err != nil {
			return m.promptError(m.tr("token_encode_failed"))
		}
		return m.requestPath("Create API token", "/users/tokens", http.MethodPost, string(body))
	case "token_revoke":
		if value == "" {
			return m.promptError(m.tr("token_id_required"))
		}
		return m.requestPath("Revoke API token", "/users/tokens/"+url.PathEscape(value), http.MethodDelete, "")
	case "peer_show", "peer_delete", "peer_test":
		if value == "" {
			return m.promptError(m.tr("peer_id_required"))
		}
		route := "/peers/" + url.PathEscape(value)
		title := m.tr("show_peer")
		method := http.MethodGet
		if action == "peer_delete" {
			title, method = m.tr("delete_peer"), http.MethodDelete
		}
		if action == "peer_test" {
			title, method, route = m.tr("test_peer"), http.MethodPost, route+"/test"
		}
		return m.requestPath(title, route, method, "")
	case "peer_create", "peer_update":
		options := strings.Fields(value)
		peerID := ""
		if action == "peer_update" {
			if len(options) < 2 {
				return m.promptError(m.tr("peer_update_required"))
			}
			peerID, options = options[0], options[1:]
		}
		values := map[string]any{}
		if action == "peer_create" {
			values = map[string]any{"direction": "both", "tls": true, "wildmat": "*", "enabled": true}
		}
		if err := m.applyPeerOptions(values, options); err != nil {
			return m.promptError(err.Error())
		}
		if action == "peer_create" {
			if _, ok := values["hostname"]; !ok {
				return m.promptError(m.tr("peer_hostname_required"))
			}
			if _, ok := values["port"]; !ok {
				values["port"] = 563
			}
			body, err := json.Marshal(values)
			if err != nil {
				return m.promptError(m.tr("token_encode_failed"))
			}
			return m.requestPath(m.tr("create_peer"), "/peers", http.MethodPost, string(body))
		}
		if len(values) == 0 {
			return m.promptError(m.tr("peer_update_required"))
		}
		if clear, _ := values["clear_password"].(bool); clear {
			if _, hasPassword := values["password"]; hasPassword {
				return m.promptError(m.tr("peer_password_conflict"))
			}
		}
		body, err := json.Marshal(values)
		if err != nil {
			return m.promptError(m.tr("token_encode_failed"))
		}
		return m.requestPath(m.tr("update_peer"), "/peers/"+url.PathEscape(peerID), http.MethodPatch, string(body))
	default:
		return nil
	}
}

func (m dashboardModel) applyGroupOptions(values map[string]any, options []string) error {
	for _, option := range options {
		key, value, found := strings.Cut(option, "=")
		if !found || value == "" {
			return fmt.Errorf("%s", m.tr("group_settings_invalid"))
		}
		switch key {
		case "name", "description", "visibility", "posting_policy", "default_delivery_mode":
			values[key] = value
		case "peering_enabled":
			boolean, err := config.ParseBool(value, false)
			if err != nil {
				return fmt.Errorf("%s", m.tr("group_boolean_invalid"))
			}
			values[key] = boolean
		default:
			return fmt.Errorf("%s", m.tr("group_settings_invalid"))
		}
	}
	return nil
}

func (m dashboardModel) applyPeerOptions(values map[string]any, options []string) error {
	for _, option := range options {
		key, value, found := strings.Cut(option, "=")
		if !found || value == "" {
			return fmt.Errorf("%s", m.tr("peer_option_required"))
		}
		switch key {
		case "hostname", "direction", "auth_user", "wildmat":
			values[key] = value
		case "port":
			port, err := strconv.Atoi(value)
			if err != nil || port < 1 || port > 65535 {
				return fmt.Errorf("%s", m.tr("peer_port_invalid"))
			}
			values[key] = port
		case "tls", "enabled", "clear_password":
			boolean, err := config.ParseBool(value, false)
			if err != nil {
				return fmt.Errorf("%s", m.tr("peer_boolean_invalid"))
			}
			values[key] = boolean
		case "password_file":
			info, err := os.Stat(value)
			if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
				return fmt.Errorf("%s", m.tr("peer_password_file_invalid"))
			}
			data, err := os.ReadFile(value)
			if err != nil {
				return fmt.Errorf("%s", m.tr("peer_password_file_invalid"))
			}
			password := string(data)
			if strings.TrimSpace(password) != password {
				return fmt.Errorf("%s", m.tr("peer_password_file_whitespace"))
			}
			if password == "" {
				return fmt.Errorf("%s", m.tr("peer_password_file_empty"))
			}
			values["password"] = password
		default:
			return fmt.Errorf("%s", i18n.TranslateFormat(m.lang, "client.tui.peer_unknown_option", map[string]string{"key": key}))
		}
	}
	return nil
}

func (m dashboardModel) promptError(message string) tea.Cmd {
	return func() tea.Msg { return responseMsg{title: m.pageTitle, err: fmt.Errorf("%s", message)} }
}

func (m dashboardModel) requestPath(title, route, method, body string) tea.Cmd {
	return func() tea.Msg {
		result := responseMsg{title: title, path: route, method: method, body: body}
		if m.server == "" {
			result.err = fmt.Errorf("%s", m.tr("configure_server"))
			return result
		}
		servers := []string{m.server}
		for _, server := range m.cluster {
			server = strings.TrimRight(strings.TrimSpace(server), "/")
			if server == "" || server == m.server || contains(servers, server) {
				continue
			}
			servers = append(servers, server)
		}
		var lastErr error
		for _, server := range servers {
			for attempt := 0; attempt <= m.retry; attempt++ {
				if attempt > 0 && m.retryDelay > 0 {
					time.Sleep(m.retryDelay)
				}
				ctx, cancel := context.WithTimeout(context.Background(), m.timeout)
				apiRoute := contextRoute(m.userContext, route)
				if strings.HasPrefix(route, "/peers") || strings.HasPrefix(route, "/server/") || strings.HasPrefix(route, "/audit-logs") || strings.HasPrefix(route, "/webhooks") || strings.HasPrefix(route, "/articles/") || strings.Contains(route, "/subscribers") || strings.Contains(route, "/moderation") || strings.Contains(route, "/senders/") || strings.HasPrefix(route, "/orgs") {
					apiRoute = route
				}
				if path, query, found := strings.Cut(apiRoute, "?"); found {
					apiRoute = path + "?" + query
				}
				endpoint := strings.TrimRight(server, "/") + "/api/" + url.PathEscape(m.apiVersion) + apiRoute
				request, err := http.NewRequestWithContext(ctx, method, endpoint, strings.NewReader(body))
				if err != nil {
					cancel()
					result.err = err
					return result
				}
				request.Header.Set("Accept", "application/json")
				request.Header.Set("Accept-Language", m.lang)
				if body != "" {
					contentType := "application/json"
					if strings.Contains(route, "/subscribers/import") {
						contentType = "text/csv"
					}
					request.Header.Set("Content-Type", contentType)
				}
				if m.token != "" {
					request.Header.Set("Authorization", "Bearer "+m.token)
				}
				response, err := (&http.Client{Timeout: m.timeout}).Do(request)
				if err != nil {
					cancel()
					lastErr = err
					continue
				}
				if response.StatusCode >= 500 && attempt < m.retry {
					_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
					_ = response.Body.Close()
					cancel()
					continue
				}
				if response.StatusCode < 200 || response.StatusCode >= 300 {
					data, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
					_ = response.Body.Close()
					cancel()
					result.tokenError = invalidTokenResponse(response.StatusCode, m.token, data)
					result.err = httpError(response.StatusCode, data, readErr)
					return result
				}
				if response.StatusCode == http.StatusNoContent || response.ContentLength == 0 {
					_ = response.Body.Close()
					cancel()
					result.content = m.tr("request_success")
					return result
				}
				if !strings.Contains(strings.ToLower(response.Header.Get("Content-Type")), "json") {
					data, readErr := io.ReadAll(io.LimitReader(response.Body, 8<<20))
					_ = response.Body.Close()
					cancel()
					if readErr != nil {
						result.err = fmt.Errorf("read response: %w", readErr)
						return result
					}
					result.content = string(data)
					return result
				}
				var value any
				if err := json.NewDecoder(io.LimitReader(response.Body, 8<<20)).Decode(&value); err != nil {
					_ = response.Body.Close()
					cancel()
					result.err = fmt.Errorf("decode response: %w", err)
					return result
				}
				_ = response.Body.Close()
				cancel()
				data, err := json.MarshalIndent(value, "", "  ")
				if err != nil {
					result.err = fmt.Errorf("format response: %w", err)
					return result
				}
				result.content = string(data)
				return result
			}
		}
		result.err = fmt.Errorf("cannot reach server or cluster nodes (last error: %w)", lastErr)
		return result
	}
}

func invalidTokenResponse(status int, token string, body []byte) string {
	if status != http.StatusUnauthorized || strings.TrimSpace(token) == "" {
		return ""
	}
	var response struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return ""
	}
	switch response.Error {
	case "TOKEN_INVALID", "TOKEN_EXPIRED", "TOKEN_REVOKED":
		return response.Error
	default:
		return ""
	}
}

func isStateChangingMethod(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	default:
		return method != ""
	}
}

func httpError(status int, data []byte, readErr error) error {
	var apiError struct {
		Message string `json:"message"`
		Detail  string `json:"detail"`
		Title   string `json:"title"`
	}
	_ = json.Unmarshal(data, &apiError)
	message := strings.TrimSpace(apiError.Message)
	if message == "" {
		message = strings.TrimSpace(apiError.Detail)
	}
	if message == "" {
		message = strings.TrimSpace(apiError.Title)
	}
	if message == "" && readErr == nil {
		message = strings.TrimSpace(string(data))
	}
	if message == "" {
		message = http.StatusText(status)
	}
	return fmt.Errorf("HTTP %d: %s", status, message)
}

func contextRoute(userContext, route string) string {
	if userContext == "" {
		return route
	}
	prefix := "/users/"
	if strings.HasPrefix(userContext, "+") {
		prefix = "/orgs/"
	}
	name := strings.TrimLeft(userContext, "@+")
	return prefix + url.PathEscape(name) + route
}

func contains(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func helpText(mode terminal.SizeMode, unicode bool, language ...string) string {
	if len(language) > 0 && i18n.NormalizeLanguage(language[0]) != "en" {
		if unicode {
			return tr(language[0], "help_text")
		}
		return tr(language[0], "help_text_ascii")
	}
	if !unicode {
		switch mode {
		case terminal.SizeModeMicro, terminal.SizeModeMinimal:
			return "?:help q:quit"
		case terminal.SizeModeCompact:
			return "up/down/tab:nav enter:select ?:help q:quit"
		default:
			return "Up/Down or Tab: Navigate; Enter: Select; /: Search; ?: Help; r: Retry read; q: Quit"
		}
	}
	switch mode {
	case terminal.SizeModeMicro, terminal.SizeModeMinimal:
		return "?:help q:quit"
	case terminal.SizeModeCompact:
		return "↑↓/tab:nav enter:select ?:help q:quit"
	default:
		return "↑/↓ or Tab: Navigate · Enter: Select · /: Search · ?: Help · r: Retry read · q: Quit"
	}
}
