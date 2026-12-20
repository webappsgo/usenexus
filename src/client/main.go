package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/webappsgo/usenexus/src/client/tui"
	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/config"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

const projectName = "usenexus"

var outputLanguage = "en"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, formatCLIError(outputLanguage, filepath.Base(os.Args[0]), err))
		os.Exit(exitCode(err))
	}
}

type cliError struct {
	code int
	err  error
}

func (e *cliError) Error() string { return e.err.Error() }
func (e *cliError) Unwrap() error { return e.err }

func formatCLIError(lang, name string, err error) string {
	message := "Error: " + localizeCLIError(lang, err).Error()
	if exitCode(err) != 2 {
		return message
	}
	usage := i18n.TranslateFormat(lang, "client.cli.usage", map[string]string{"name": name})
	return message + "\n" + usage
}

func exitCode(err error) int {
	var ce *cliError
	if errors.As(err, &ce) {
		return ce.code
	}
	return 1
}

func run(args []string) error {
	var updateFrom string
	args, updateFrom, err := extractCLIUpdateRestart(args)
	if err != nil {
		return &cliError{2, err}
	}
	name := filepath.Base(os.Args[0])
	if len(args) >= 3 && args[0] == "--lang" && args[2] == "--shell" {
		outputLanguage = i18n.NormalizeLanguage(args[1])
		return shellCommand(args[3:], name)
	}
	if len(args) > 0 && args[0] == "--shell" {
		outputLanguage = resolveLanguage("", "", os.Getenv("LC_ALL"), os.Getenv("LANG"))
		return shellCommand(args[1:], name)
	}
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	serverFlag := flags.String("server", "", "Server URL")
	tokenFlag := flags.String("token", "", "API bearer token")
	tokenFileFlag := flags.String("token-file", "", "Read API token from a protected file")
	configFlag := flags.String("config", "", "Configuration profile or file")
	userFlag := flags.String("user", "", "Target user or organization (@user, +org)")
	outputFlag := flags.String("output", "", "Output format: json, plain, table, csv")
	colorFlag := flags.String("color", "", "Color output: auto, on, off, or another boolean value")
	langFlag := flags.String("lang", "", "Output language")
	debugFlag := flags.Bool("debug", false, "Show debug information")
	updateFlag := flags.String("update", "", "Check for updates or apply an available CLI update")
	jsonFlag := flags.Bool("json", false, "Print JSON responses (alias for --output json)")
	showVersion := flags.Bool("version", false, "Show version")
	flags.BoolVar(showVersion, "v", false, "Show version")
	showHelp := flags.Bool("help", false, "Show help")
	flags.BoolVar(showHelp, "h", false, "Show help")
	flags.Usage = func() { printUsage(name, flags, languageForHelp(*langFlag, *configFlag)) }
	if err := flags.Parse(args); err != nil {
		return &cliError{2, fmt.Errorf("%w\nRun '%s --help' for usage", err, name)}
	}
	outputLanguage = resolveLanguage(*langFlag, "", os.Getenv("LC_ALL"), os.Getenv("LANG"))
	if *showHelp {
		printUsage(name, flags, languageForHelp(*langFlag, *configFlag))
		return nil
	}
	if *showVersion {
		lang := languageForHelp(*langFlag, *configFlag)
		outputLanguage = lang
		fmt.Printf("%s %s (%s)\n%s: %s\n%s: %s\n%s: %s/%s\n", name, Version, CommitID, i18n.Translate(lang, "client.errors.version_built"), BuildDate, i18n.Translate(lang, "client.errors.version_go"), runtime.Version(), i18n.Translate(lang, "client.errors.version_os_arch"), runtime.GOOS, runtime.GOARCH)
		return nil
	}
	configPath, err := resolveConfigPath(*configFlag)
	if err != nil {
		return &cliError{78, err}
	}
	cfg, err := loadCLIConfig(configPath)
	if err != nil {
		return &cliError{78, err}
	}
	lang := resolveLanguage(*langFlag, cfg.Lang, os.Getenv("LC_ALL"), os.Getenv("LANG"))
	outputLanguage = lang
	if err := ensureClientDirs(); err != nil {
		return fmt.Errorf("initialize client directories: %w", err)
	}
	recordCLIUpdateRestart(updateFrom)
	if _, err := os.Stat(configPath); errors.Is(err, os.ErrNotExist) {
		if err := saveCLIConfig(configPath, cfg); err != nil {
			return fmt.Errorf("create configuration: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("inspect configuration: %w", err)
	}
	configuredServer := cfg.Server.Primary
	requestedColor := *colorFlag
	if err := applyCLIEnvironment(&cfg, serverFlag, outputFlag, colorFlag); err != nil {
		return err
	}
	if _, err := parseColor(*colorFlag); err != nil {
		return &cliError{2, err}
	}
	var colorOverride, configuredColor *bool
	if strings.TrimSpace(requestedColor) != "" && !strings.EqualFold(strings.TrimSpace(requestedColor), "auto") {
		enabled, _ := config.ParseBool(requestedColor, false)
		colorOverride = &enabled
	}
	if value := strings.TrimSpace(cfg.Output.Color); value != "" && !strings.EqualFold(value, "auto") {
		enabled, err := config.ParseBool(value, false)
		if err != nil {
			return &cliError{78, errors.New("output.color must be auto or a boolean value")}
		}
		configuredColor = &enabled
	}
	if *debugFlag || envTruthy(os.Getenv("USENEXUS_DEBUG")) {
		cfg.Debug = true
	}
	terminalAvailable := os.Getenv("TERM") != "dumb" && isTerminalInputOutput()
	displayAvailable := nativeGUIAvailable()
	interactive := len(flags.Args()) == 0 && (terminalAvailable || displayAvailable)
	resolvedServer, triedServers, resolveErr := resolveServerAddress(*serverFlag, os.Getenv("USENEXUS_SERVER_PRIMARY"), os.Getenv("DOMAIN"), os.Getenv("PORT"), configuredServer, cfg.Server.Cluster, OfficialSite)
	if resolveErr != nil {
		return &cliError{69, resolveErr}
	}
	if resolvedServer == "" && (len(flags.Args()) == 0 || flags.Args()[0] != "logout") && (terminalAvailable || displayAvailable) {
		interactive = true
	}
	if resolvedServer == "" && !interactive && (len(flags.Args()) == 0 || flags.Args()[0] != "logout") {
		return &cliError{78, fmt.Errorf("no verified server found; provide --server, USENEXUS_SERVER_PRIMARY, DOMAIN, server.primary, server.cluster, or a valid OfficialSite (tried: %s)", strings.Join(triedServers, ", "))}
	}
	cfg.Server.Primary = resolvedServer
	for _, candidate := range cfg.Server.Cluster {
		parsedServer, parseErr := url.Parse(candidate)
		if parseErr != nil || parsedServer.Host == "" || (parsedServer.Scheme != "https" && parsedServer.Scheme != "http") {
			return &cliError{78, errors.New("every server.cluster entry must be a valid http:// or https:// URL")}
		}
	}
	configuredServerVerified := configuredServer == *serverFlag
	if *serverFlag != "" && configuredServer != "" && !configuredServerVerified {
		configuredServerVerified = validateServerAddress(configuredServer) == nil
	}
	if *serverFlag != "" && !configuredServerVerified {
		if err := saveCLIConfig(configPath, cfg); err != nil {
			return fmt.Errorf("save server configuration: %w", err)
		}
	}
	credential := *tokenFlag
	if credential == "" && *tokenFileFlag != "" {
		credential, err = readProtectedToken(*tokenFileFlag)
	}
	if credential == "" {
		credential = os.Getenv("USENEXUS_TOKEN")
	}
	if credential == "" {
		credential = os.Getenv("TOKEN")
	}
	if credential == "" {
		credential = cfg.Auth.Token
	}
	if credential == "" && cfg.Auth.TokenFile != "" {
		credential, err = readProtectedToken(cfg.Auth.TokenFile)
	}
	if credential == "" && err == nil {
		credential, err = resolveToken("", "")
	}
	if err != nil {
		return &cliError{78, err}
	}
	if *tokenFlag != "" && cfg.Auth.Token == "" {
		cfg.Auth.Token = *tokenFlag
		if err := saveCLIConfig(configPath, cfg); err != nil {
			return fmt.Errorf("save configuration: %w", err)
		}
	}
	if cfg.Display.Mode != "auto" && cfg.Display.Mode != "gui" && cfg.Display.Mode != "tui" {
		return &cliError{78, errors.New("display.mode must be auto, gui, or tui")}
	}
	if cfg.TUI.Theme != "dark" && cfg.TUI.Theme != "light" && cfg.TUI.Theme != "system" {
		return &cliError{78, errors.New("tui.theme must be dark, light, or system")}
	}
	if cfg.Update.CheckInterval != "per_invocation" {
		return &cliError{78, errors.New("update.check_interval must be per_invocation")}
	}
	if *updateFlag != "" && *updateFlag != "check" && *updateFlag != "yes" {
		return &cliError{2, errors.New("--update accepts check or yes")}
	}
	if *updateFlag != "" && len(flags.Args()) != 0 {
		return &cliError{2, errors.New("--update cannot be combined with a command")}
	}
	updateServer := cfg.Server.Primary
	if updateServer == "" {
		updateServer = resolvedServer
	}
	if updateServer != "" {
		stop, updateErr := maybeUpdateCLI(updateServer, cfg.Server.APIVersion, credential, cfg, *updateFlag, interactive, lang)
		if updateErr != nil {
			return updateErr
		}
		if stop {
			return nil
		}
	} else if *updateFlag != "" {
		return &cliError{78, errors.New("--update requires a configured server URL")}
	}
	if interactive {
		mode := cfg.Display.Mode
		if mode == "auto" {
			if displayAvailable {
				mode = "gui"
			} else if terminalAvailable {
				mode = "tui"
			} else {
				return &cliError{2, errors.New("interactive mode requires a display or terminal")}
			}
		}
		base := resolvedServer
		if base == "" && len(cfg.Server.Cluster) > 0 {
			base = cfg.Server.Cluster[0]
		}
		options := tui.Options{
			Server: base, Token: credential, APIVersion: cfg.Server.APIVersion,
			Timeout: time.Duration(cfg.Server.Timeout), Theme: cfg.TUI.Theme,
			Lang: lang, BinaryName: name, Version: Version,
			ColorOverride: colorOverride, ConfiguredColor: configuredColor,
			Cluster: cfg.Server.Cluster, Retry: cfg.Server.Retry,
			RetryDelay: time.Duration(cfg.Server.RetryDelay), Mouse: cfg.TUI.Mouse,
			Unicode: cfg.TUI.Unicode, UserContext: strings.TrimSpace(*userFlag), ValidateServer: validateServerAddress,
			ClearToken: func() error { return clearCachedToken(configPath) },
			SaveDraft:  func(path, method, body string) error { return saveTUIDraft(configPath, path, method, body) },
			LoginCommand: func(server string) (*exec.Cmd, error) {
				executable, err := os.Executable()
				if err != nil {
					return nil, fmt.Errorf("find client executable: %w", err)
				}
				return exec.Command(executable, "--config", configPath, "--server", server, "--lang", lang, "login"), nil
			},
			ReloadToken: func() (string, error) {
				reloaded, err := loadCLIConfig(configPath)
				if err != nil {
					return "", err
				}
				if reloaded.Auth.Token == "" {
					return "", errors.New("login completed without saving a token")
				}
				return reloaded.Auth.Token, nil
			},
		}
		saveServer := func(server string) error {
			if configuredServer == "" || validateServerAddress(configuredServer) != nil {
				cfg.Server.Primary = server
				return saveCLIConfig(configPath, cfg)
			}
			return nil
		}
		if mode == "gui" {
			if !displayAvailable {
				return &cliError{2, errors.New("native GUI is unavailable in this build or display environment")}
			}
			return launchNativeGUI(options, saveServer)
		}
		if !terminalAvailable {
			return &cliError{2, errors.New("terminal interface requires an interactive terminal")}
		}
		return tui.Run(options, saveServer)
	}
	if len(flags.Args()) == 0 {
		return &cliError{2, errors.New("interactive mode requires a display or terminal")}
	}
	if flags.Args()[0] == "login" {
		if len(flags.Args()) != 1 {
			return &cliError{2, errors.New("login takes no arguments; credentials are prompted securely")}
		}
		base := resolvedServer
		return loginCLI(configPath, cfg, base, lang)
	}
	if flags.Args()[0] == "logout" {
		if err := clearCachedToken(configPath); err != nil {
			return fmt.Errorf("clear cached credentials: %w", err)
		}
		if _, err := fmt.Fprintln(os.Stdout, "Signed out; cached credentials removed."); err != nil {
			return fmt.Errorf("write sign-out confirmation: %w", err)
		}
		return nil
	}
	command, err := resolveCommand(flags.Args())
	if err != nil {
		return &cliError{2, fmt.Errorf("%w\nRun '%s --help' for usage", err, name)}
	}
	if command.authRequired && credential == "" {
		return &cliError{77, errors.New("authentication required; provide --token or run 'usenexus-cli login'")}
	}
	command.lang = lang
	if command.progress {
		fmt.Fprintln(os.Stderr, "Import submitted; waiting for the server to process records.")
	}
	base := resolvedServer
	target := strings.TrimSpace(*userFlag)
	if target != "" && !command.serverAdmin {
		contextName := strings.TrimLeft(target, "@+")
		kind := targetType(target)
		if kind == "org" {
			command.path = "/orgs/" + url.PathEscape(contextName) + command.path
		} else {
			command.path = "/users/" + url.PathEscape(contextName) + command.path
		}
	}
	client := &http.Client{Timeout: time.Duration(cfg.Server.Timeout)}
	responseBody, status, requestErr := doRequest(client, base, command, credential, cfg.Server.Retry, cfg.Server.APIVersion)
	if requestErr == nil && status == http.StatusNotFound && target != "" && targetType(target) == "auto" && !command.serverAdmin {
		contextName := strings.TrimLeft(target, "@+")
		orgCommand := command
		orgCommand.path = "/orgs/" + url.PathEscape(contextName) + strings.TrimPrefix(command.path, "/users/"+url.PathEscape(contextName))
		responseBody, status, requestErr = doRequest(client, base, orgCommand, credential, cfg.Server.Retry, cfg.Server.APIVersion)
	}
	if requestErr != nil || status >= http.StatusInternalServerError {
		lastErr := requestErr
		if lastErr == nil {
			lastErr = fmt.Errorf("primary server returned HTTP %d after retries", status)
		}
		for _, candidate := range cfg.Server.Cluster {
			if candidate == base {
				continue
			}
			responseBody, status, requestErr = doRequest(client, candidate, command, credential, cfg.Server.Retry, cfg.Server.APIVersion)
			if requestErr == nil && status < http.StatusInternalServerError {
				break
			}
			if requestErr == nil {
				lastErr = fmt.Errorf("cluster server %s returned HTTP %d after retries", candidate, status)
			} else {
				lastErr = requestErr
			}
		}
		if requestErr != nil || status >= http.StatusInternalServerError {
			return &cliError{69, fmt.Errorf("cannot reach usenexus at any of %d configured URLs (last error: %w)", len(cfg.Server.Cluster)+1, lastErr)}
		}
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		if credential != "" && (strings.Contains(strings.ToUpper(string(responseBody)), "TOKEN_REVOKED") || strings.Contains(strings.ToUpper(string(responseBody)), "TOKEN_EXPIRED") || strings.Contains(strings.ToUpper(string(responseBody)), "TOKEN_INVALID")) {
			if clearErr := clearCachedToken(configPath); clearErr != nil {
				return &cliError{78, fmt.Errorf("token was revoked but cached credentials could not be removed: %w", clearErr)}
			}
			return &cliError{77, errors.New("your API token is no longer valid; run 'usenexus-cli login' to re-authenticate")}
		}
		if status == http.StatusUnauthorized {
			return &cliError{77, fmt.Errorf("authentication failed: %s", strings.TrimSpace(string(responseBody)))}
		}
		return &cliError{77, fmt.Errorf("permission denied: %s", strings.TrimSpace(string(responseBody)))}
	}
	if status == http.StatusNotFound {
		return &cliError{66, fmt.Errorf("resource not found: %s", strings.Join(flags.Args(), " "))}
	}
	if status >= 400 {
		code := 1
		if status == 400 || status == 422 {
			code = 65
		}
		return &cliError{code, fmt.Errorf("server returned HTTP %d: %s", status, strings.TrimSpace(string(responseBody)))}
	}
	if command.progress {
		if err := writeImportProgress(os.Stderr, responseBody); err != nil {
			return &cliError{1, fmt.Errorf("write import progress: %w", err)}
		}
	}
	format := *outputFlag
	if *jsonFlag {
		format = "json"
	}
	if format == "" {
		format = cfg.Output.Format
	}
	return printResponse(responseBody, format)
}

func writeImportProgress(output io.Writer, responseBody []byte) error {
	var envelope struct {
		Data struct {
			DryRun     bool           `json:"dry_run"`
			Imported   map[string]int `json:"imported"`
			Planned    map[string]int `json:"planned"`
			Duplicates int            `json:"duplicates"`
			Skipped    int            `json:"skipped"`
			Warnings   []string       `json:"warnings"`
		} `json:"data"`
	}
	if err := json.Unmarshal(responseBody, &envelope); err != nil {
		_, writeErr := fmt.Fprintln(output, "Import complete.")
		return writeErr
	}
	if envelope.Data.DryRun {
		if _, err := fmt.Fprintf(output, "Import plan: %d groups, %d members, %d articles; no records changed.\n",
			envelope.Data.Planned["groups"], envelope.Data.Planned["members"], envelope.Data.Planned["articles"]); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(output, "Import complete: %d groups, %d members, %d articles imported; %d duplicates, %d skipped.\n",
			envelope.Data.Imported["groups"], envelope.Data.Imported["members"], envelope.Data.Imported["articles"], envelope.Data.Duplicates, envelope.Data.Skipped); err != nil {
			return err
		}
	}
	for _, warning := range envelope.Data.Warnings {
		if _, err := fmt.Fprintf(output, "Warning: %s\n", warning); err != nil {
			return err
		}
	}
	return nil
}

func saveTUIDraft(configPath, route, method, body string) error {
	directory := filepath.Join(filepath.Dir(configPath), "draft")
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create draft directory: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(directory, 0700); err != nil {
			return fmt.Errorf("protect draft directory: %w", err)
		}
	}
	created := time.Now().UTC()
	digest := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%d", route, method, body, created.UnixNano())))
	draft := struct {
		CreatedAt time.Time `json:"created_at"`
		Path      string    `json:"path"`
		Method    string    `json:"method"`
		Body      string    `json:"body"`
	}{created, route, method, body}
	data, err := json.MarshalIndent(draft, "", "  ")
	if err != nil {
		return fmt.Errorf("encode draft: %w", err)
	}
	path := filepath.Join(directory, created.Format("20060102T150405.000000000Z")+"-"+hex.EncodeToString(digest[:8])+".json")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("create draft: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write draft: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("close draft: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0600); err != nil {
			_ = os.Remove(path)
			return fmt.Errorf("protect draft: %w", err)
		}
	}
	return nil
}

func applyCLIEnvironment(cfg *clientConfig, serverFlag, outputFlag, colorFlag *string) error {
	if value := os.Getenv("USENEXUS_SERVER_PRIMARY"); value != "" && *serverFlag == "" {
		cfg.Server.Primary = value
	}
	if value := os.Getenv("USENEXUS_SERVER_TIMEOUT"); value != "" {
		timeout, err := time.ParseDuration(value)
		if err != nil || timeout <= 0 {
			return &cliError{78, errors.New("USENEXUS_SERVER_TIMEOUT must be a positive duration")}
		}
		cfg.Server.Timeout = durationValue(timeout)
	}
	if value := os.Getenv("USENEXUS_OUTPUT_FORMAT"); value != "" && *outputFlag == "" {
		*outputFlag = value
	}
	if value := os.Getenv("USENEXUS_OUTPUT_EMOJI"); value != "" && strings.TrimSpace(value) != "" {
		enabled, err := config.ParseBool(value, false)
		if err != nil {
			return &cliError{78, errors.New("USENEXUS_OUTPUT_EMOJI must be a boolean value")}
		}
		cfg.Output.Emoji = &enabled
	}
	if value := os.Getenv("USENEXUS_OUTPUT_COLOR"); value != "" && *colorFlag == "" {
		cfg.Output.Color = value
	}
	if *colorFlag == "" {
		*colorFlag = cfg.Output.Color
	}
	if *colorFlag == "" {
		*colorFlag = "auto"
	}
	if envTruthy(os.Getenv("USENEXUS_DEBUG")) {
		cfg.Debug = true
	}
	return nil
}

func isTerminalInputOutput() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
}

func loginCLI(configPath string, cfg clientConfig, base, lang string) error {
	if base == "" {
		return &cliError{78, errors.New("login requires a server URL; configure server.primary or pass --server")}
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return &cliError{2, errors.New("login requires an interactive terminal to read credentials securely")}
	}
	reader := bufio.NewReader(os.Stdin)
	fmt.Fprint(os.Stderr, "Username or email: ")
	identifier, err := reader.ReadString('\n')
	if err != nil {
		return fmt.Errorf("read login identifier: %w", err)
	}
	fmt.Fprint(os.Stderr, "Password: ")
	password, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return fmt.Errorf("read login password: %w", err)
	}
	identifier = strings.TrimSpace(identifier)
	if identifier == "" || len(password) == 0 {
		return &cliError{2, errors.New("login identifier and password are required")}
	}
	payload, err := json.Marshal(map[string]string{"identifier": identifier, "password": string(password)})
	for index := range password {
		password[index] = 0
	}
	if err != nil {
		return fmt.Errorf("encode login request: %w", err)
	}
	command := apiCommand{method: http.MethodPost, path: "/server/auth/login", body: string(payload), lang: lang}
	client := &http.Client{Timeout: time.Duration(cfg.Server.Timeout)}
	response, status, err := doRequest(client, base, command, "", cfg.Server.Retry, cfg.Server.APIVersion)
	if err != nil {
		return &cliError{69, fmt.Errorf("cannot reach usenexus server: %w", err)}
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return &cliError{77, errors.New("authentication failed")}
	}
	if status < 200 || status >= 300 {
		return &cliError{1, fmt.Errorf("login failed with HTTP %d: %s", status, strings.TrimSpace(string(response)))}
	}
	var envelope struct {
		Data struct {
			AccessToken string `json:"access_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response, &envelope); err != nil || envelope.Data.AccessToken == "" {
		return &cliError{1, errors.New("login response did not contain an access token")}
	}
	cfg.Auth.Token = envelope.Data.AccessToken
	if err := saveCLIConfig(configPath, cfg); err != nil {
		return fmt.Errorf("save login credentials: %w", err)
	}
	dir, err := defaultConfigDir()
	if err != nil {
		return err
	}
	tokenPath := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenPath, []byte(envelope.Data.AccessToken+"\n"), 0600); err != nil {
		return fmt.Errorf("write token file: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tokenPath, 0600); err != nil {
			return fmt.Errorf("protect token file: %w", err)
		}
	}
	if _, err := fmt.Fprintln(os.Stdout, "Login successful; credentials saved with restrictive permissions."); err != nil {
		return fmt.Errorf("write login confirmation: %w", err)
	}
	return nil
}

type apiCommand struct {
	method       string
	path         string
	lang         string
	query        url.Values
	body         string
	contentType  string
	authRequired bool
	serverAdmin  bool
	progress     bool
}

func resolveCommand(args []string) (apiCommand, error) {
	c := apiCommand{method: http.MethodGet, query: make(url.Values)}
	if len(args) == 1 {
		switch args[0] {
		case "status":
			c.path, c.authRequired, c.serverAdmin = "/server/healthz", true, true
		case "api":
			c.path = ""
		case "import":
			return apiCommand{}, errors.New("import requires inn, mailman2, mailman3, or mbox")
		case "groups":
			c.path = "/groups"
		case "peers":
			c.path, c.authRequired, c.serverAdmin = "/peers", true, true
		case "logout":
			return apiCommand{}, errors.New("logout is handled locally")
		case "tokens":
			c.path, c.authRequired = "/users/tokens", true
		case "users":
			c.path, c.authRequired, c.serverAdmin = "/server/client-admin/users", true, true
		case "orgs":
			c.path, c.authRequired, c.serverAdmin = "/orgs", true, true
		case "webhooks":
			c.path, c.authRequired, c.serverAdmin = "/webhooks", true, true
		case "audit":
			c.path, c.authRequired, c.serverAdmin = "/audit-logs", true, true
		default:
			return apiCommand{}, fmt.Errorf("unknown command %q", strings.Join(args, " "))
		}
		return c, nil
	}
	if len(args) == 2 && args[0] == "groups" && args[1] == "list" {
		c.path = "/groups"
		return c, nil
	}
	if len(args) == 2 && args[0] == "config" && args[1] == "reload" {
		c.path, c.method, c.authRequired, c.serverAdmin = "/server/config/reload", http.MethodPost, true, true
		c.body = "{}"
		return c, nil
	}
	if len(args) == 2 && args[0] == "peers" && args[1] == "list" {
		c.path, c.authRequired, c.serverAdmin = "/peers", true, true
		return c, nil
	}
	if len(args) == 2 && args[0] == "users" && args[1] == "list" {
		c.path, c.authRequired, c.serverAdmin = "/server/client-admin/users", true, true
		return c, nil
	}
	if len(args) == 2 && args[0] == "orgs" && args[1] == "list" {
		c.path, c.authRequired, c.serverAdmin = "/orgs", true, true
		return c, nil
	}
	if len(args) == 2 && args[0] == "webhooks" && args[1] == "list" {
		c.path, c.authRequired, c.serverAdmin = "/webhooks", true, true
		return c, nil
	}
	if len(args) >= 2 && (args[0] == "audit" || args[0] == "audit-logs") && (args[1] == "list" || args[1] == "search" || args[1] == "export") {
		c.path, c.authRequired, c.serverAdmin = "/audit-logs", true, true
		if args[1] == "export" {
			c.path += "/export"
		}
		for _, option := range args[2:] {
			key, value, found := strings.Cut(option, "=")
			if !found || value == "" || (key != "actor" && key != "resource_type" && key != "from" && key != "to" && key != "category" && key != "severity" && key != "range" && key != "ip" && key != "q" && key != "format") {
				return apiCommand{}, errors.New("audit filters accept actor, resource_type, from, to, category, severity, range, ip, q, and format key=value")
			}
			c.query.Set(key, value)
		}
		return c, nil
	}
	if len(args) >= 3 && args[0] == "articles" && args[1] == "search" {
		c.path = "/articles/search"
		for _, item := range args[2:] {
			key, value, found := strings.Cut(item, "=")
			if !found || value == "" || (key != "group" && key != "sender" && key != "subject" && key != "from" && key != "to" && key != "limit") {
				return apiCommand{}, errors.New("article search accepts group, sender, subject, from, to, and limit key=value filters")
			}
			c.query.Set(key, value)
		}
		return c, nil
	}
	if len(args) >= 2 && args[0] == "import" {
		return resolveImportCommand(args[1:])
	}
	if len(args) == 3 && args[0] == "moderation" && args[1] == "list" {
		c.path, c.authRequired, c.serverAdmin = "/groups/"+url.PathEscape(args[2])+"/moderation", true, true
		return c, nil
	}
	if len(args) == 3 && args[0] == "subscribers" && args[1] == "list" {
		c.path, c.authRequired, c.serverAdmin = "/groups/"+url.PathEscape(args[2])+"/subscribers", true, true
		return c, nil
	}
	if len(args) >= 4 && args[0] == "subscribers" && args[1] == "import" {
		if len(args) > 5 || len(args) == 5 && args[4] != "--dry-run" {
			return apiCommand{}, errors.New("subscribers import accepts GROUP FILE.csv [--dry-run]")
		}
		info, err := os.Stat(args[3])
		if err != nil {
			return apiCommand{}, fmt.Errorf("inspect subscriber CSV: %w", err)
		}
		if !info.Mode().IsRegular() || info.Size() > 1<<20 {
			return apiCommand{}, errors.New("subscriber CSV must be a regular file no larger than 1 MiB")
		}
		data, err := os.ReadFile(args[3])
		if err != nil {
			return apiCommand{}, fmt.Errorf("read subscriber CSV: %w", err)
		}
		if len(data) > 1<<20 {
			return apiCommand{}, errors.New("subscriber CSV must not exceed 1 MiB")
		}
		c.path, c.method, c.authRequired, c.serverAdmin = "/groups/"+url.PathEscape(args[2])+"/subscribers/import", http.MethodPost, true, true
		c.contentType, c.body = "text/csv", string(data)
		if len(args) == 5 {
			c.query.Set("dry_run", "true")
		}
		return c, nil
	}
	if len(args) >= 4 && args[0] == "subscribers" && args[1] == "invite" {
		if len(args) > 5 {
			return apiCommand{}, errors.New("subscribers invite accepts GROUP email=ADDRESS [delivery_mode=MODE]")
		}
		values := make(map[string]string)
		for _, option := range args[3:] {
			key, value, found := strings.Cut(option, "=")
			if !found || value == "" || key != "email" && key != "delivery_mode" || values[key] != "" {
				return apiCommand{}, errors.New("subscribers invite accepts GROUP email=ADDRESS [delivery_mode=MODE]")
			}
			values[key] = value
		}
		if !strings.Contains(values["email"], "@") || values["delivery_mode"] != "" && !validDeliveryModeCLI(values["delivery_mode"]) {
			return apiCommand{}, errors.New("subscribers invite requires email=ADDRESS and a valid optional delivery_mode")
		}
		c.path, c.method, c.authRequired, c.serverAdmin = "/groups/"+url.PathEscape(args[2])+"/subscribers", http.MethodPost, true, true
		payload, err := json.Marshal(values)
		if err != nil {
			return apiCommand{}, fmt.Errorf("encode subscriber invite: %w", err)
		}
		c.body = string(payload)
		return c, nil
	}
	if len(args) >= 3 {
		resource, action, name := args[0], args[1], args[2]
		switch resource + " " + action {
		case "groups articles":
			c.path = "/groups/" + url.PathEscape(name) + "/articles"
		case "orgs show", "orgs get":
			c.path, c.authRequired, c.serverAdmin = "/orgs/"+url.PathEscape(name), true, true
		case "orgs delete", "orgs remove":
			c.path, c.method, c.authRequired, c.serverAdmin = "/orgs/"+url.PathEscape(name), http.MethodDelete, true, true
		case "orgs members":
			c.path, c.authRequired, c.serverAdmin = "/orgs/"+url.PathEscape(name)+"/members", true, true
		case "orgs member-add":
			c.path, c.method, c.authRequired, c.serverAdmin = "/orgs/"+url.PathEscape(name)+"/members", http.MethodPost, true, true
			values := make(map[string]string)
			for _, option := range args[3:] {
				key, value, found := strings.Cut(option, "=")
				if !found || value == "" || (key != "username" && key != "role") {
					return apiCommand{}, errors.New("org member-add accepts username=NAME and role=ROLE")
				}
				values[key] = value
			}
			if values["username"] == "" {
				return apiCommand{}, errors.New("org member-add requires username=NAME")
			}
			payload, err := json.Marshal(values)
			if err != nil {
				return apiCommand{}, err
			}
			c.body = string(payload)
		case "orgs member-role", "orgs member-remove":
			if len(args) < 4 {
				return apiCommand{}, errors.New("org member operation requires a user ID")
			}
			c.path, c.authRequired, c.serverAdmin = "/orgs/"+url.PathEscape(name)+"/members/"+url.PathEscape(args[3]), true, true
			if action == "member-remove" {
				c.method = http.MethodDelete
			} else {
				c.method = http.MethodPatch
				if len(args) != 5 || !strings.HasPrefix(args[4], "role=") || strings.TrimPrefix(args[4], "role=") == "" {
					return apiCommand{}, errors.New("org member-role requires role=owner|admin|moderator")
				}
				payload, err := json.Marshal(map[string]string{"role": strings.TrimPrefix(args[4], "role=")})
				if err != nil {
					return apiCommand{}, err
				}
				c.body = string(payload)
			}
		case "users suspend", "users unsuspend":
			c.path, c.method, c.authRequired, c.serverAdmin = "/server/client-admin/users/"+url.PathEscape(name), http.MethodPatch, true, true
			payload, err := json.Marshal(map[string]bool{"suspended": action == "suspend"})
			if err != nil {
				return apiCommand{}, err
			}
			c.body = string(payload)
		case "users invite":
			if len(args) < 4 {
				return apiCommand{}, errors.New("users invite requires USERNAME EMAIL")
			}
			c.path, c.method, c.authRequired, c.serverAdmin = "/server/client-admin/users", http.MethodPost, true, true
			payload, err := json.Marshal(map[string]string{"username": name, "email": args[3]})
			if err != nil {
				return apiCommand{}, err
			}
			c.body = string(payload)
		case "orgs create":
			c.path, c.method, c.authRequired, c.serverAdmin = "/orgs", http.MethodPost, true, true
			values := map[string]string{"slug": name, "name": name}
			for _, option := range args[3:] {
				key, value, found := strings.Cut(option, "=")
				if !found || value == "" || (key != "name" && key != "description" && key != "visibility") {
					return apiCommand{}, errors.New("org create accepts name, description, and visibility key=value options")
				}
				values[key] = value
			}
			payload, err := json.Marshal(values)
			if err != nil {
				return apiCommand{}, err
			}
			c.body = string(payload)
		case "articles cancel":
			c.path, c.method, c.authRequired, c.serverAdmin = "/articles/"+url.PathEscape(name)+"/cancel", http.MethodPost, true, true
		case "moderation hold", "moderation unhold":
			if len(args) < 4 {
				return apiCommand{}, errors.New("sender moderation requires GROUP and an email address or pattern")
			}
			c.path, c.method, c.authRequired, c.serverAdmin = "/groups/"+url.PathEscape(name)+"/senders/"+action, http.MethodPost, true, true
			payload, err := json.Marshal(map[string]string{"sender_pattern": args[3]})
			if err != nil {
				return apiCommand{}, err
			}
			c.body = string(payload)
		case "groups show", "groups get":
			c.path = "/groups/" + url.PathEscape(name)
		case "groups create":
			c.path, c.method, c.authRequired = "/groups", http.MethodPost, true
			values := map[string]any{"name": name, "visibility": "public", "posting_policy": "open", "peering_enabled": true, "default_delivery_mode": "realtime"}
			if err := applyGroupCLIOptions(values, args[3:], true); err != nil {
				return apiCommand{}, err
			}
			payload, err := json.Marshal(values)
			if err != nil {
				return apiCommand{}, fmt.Errorf("encode group settings: %w", err)
			}
			c.body = string(payload)
		case "groups update":
			c.path, c.method, c.authRequired = "/groups/"+url.PathEscape(name), http.MethodPatch, true
			values := map[string]any{}
			if err := applyGroupCLIOptions(values, args[3:], false); err != nil {
				return apiCommand{}, err
			}
			if len(values) == 0 {
				return apiCommand{}, errors.New("groups update requires at least one key=value setting")
			}
			payload, err := json.Marshal(values)
			if err != nil {
				return apiCommand{}, fmt.Errorf("encode group settings: %w", err)
			}
			c.body = string(payload)
		case "groups delete", "groups remove":
			c.path, c.method, c.authRequired = "/groups/"+url.PathEscape(name), http.MethodDelete, true
		case "subscribers add":
			c.path, c.method, c.authRequired, c.serverAdmin = "/groups/"+url.PathEscape(name)+"/subscribers", http.MethodPost, true, true
			values := map[string]string{}
			for _, option := range args[3:] {
				key, value, found := strings.Cut(option, "=")
				if !found || value == "" || key != "user_id" && key != "delivery_mode" {
					return apiCommand{}, errors.New("subscriber add accepts user_id=ID and optional delivery_mode=MODE")
				}
				values[key] = value
			}
			if values["user_id"] == "" {
				return apiCommand{}, errors.New("subscriber add requires user_id=ID")
			}
			if mode := values["delivery_mode"]; mode != "" && !validDeliveryModeCLI(mode) {
				return apiCommand{}, errors.New("delivery_mode must be realtime, digest, nomail, or announcement")
			}
			payload, err := json.Marshal(values)
			if err != nil {
				return apiCommand{}, fmt.Errorf("encode subscriber settings: %w", err)
			}
			c.body = string(payload)
		case "subscribers remove", "subscribers delete", "subscribers mode":
			if len(args) < 4 {
				return apiCommand{}, errors.New("subscriber command requires user_id=ID")
			}
			values := map[string]string{}
			for _, option := range args[3:] {
				key, value, found := strings.Cut(option, "=")
				if !found || value == "" || key != "user_id" && key != "delivery_mode" {
					return apiCommand{}, errors.New("subscriber command accepts user_id=ID and delivery_mode=MODE")
				}
				values[key] = value
			}
			if values["user_id"] == "" {
				return apiCommand{}, errors.New("subscriber command requires user_id=ID")
			}
			if action == "mode" {
				if !validDeliveryModeCLI(values["delivery_mode"]) {
					return apiCommand{}, errors.New("subscriber mode requires delivery_mode=realtime|digest|nomail|announcement")
				}
				c.method = http.MethodPatch
			} else {
				c.method = http.MethodDelete
				delete(values, "delivery_mode")
			}
			c.path, c.authRequired, c.serverAdmin = "/groups/"+url.PathEscape(name)+"/subscribers", true, true
			payload, err := json.Marshal(values)
			if err != nil {
				return apiCommand{}, fmt.Errorf("encode subscriber request: %w", err)
			}
			c.body = string(payload)
		case "moderation approve", "moderation reject":
			if len(args) < 4 {
				return apiCommand{}, errors.New("moderation review requires GROUP MESSAGE-ID and an optional rejection reason")
			}
			decision := "approved"
			reason := ""
			if action == "reject" {
				decision = "rejected"
				if len(args) > 4 {
					reason = strings.TrimSpace(strings.Join(args[4:], " "))
				}
			} else if len(args) != 4 {
				return apiCommand{}, errors.New("moderation approve does not accept a reason")
			}
			c.path, c.method, c.authRequired, c.serverAdmin = "/groups/"+url.PathEscape(name)+"/moderation/"+url.PathEscape(args[3]), http.MethodPost, true, true
			payload, err := json.Marshal(map[string]string{"decision": decision, "reason": reason})
			if err != nil {
				return apiCommand{}, fmt.Errorf("encode moderation decision: %w", err)
			}
			c.body = string(payload)
		case "articles show", "articles get":
			c.path = "/articles/" + url.PathEscape(name)
		case "webhooks show", "webhooks get":
			c.path, c.authRequired, c.serverAdmin = "/webhooks/"+url.PathEscape(name), true, true
		case "webhooks logs":
			if len(args) != 3 && len(args) != 4 {
				return apiCommand{}, errors.New("webhooks logs requires ID and optional limit=1..100")
			}
			limit := 20
			if len(args) == 4 {
				value := strings.TrimPrefix(args[3], "limit=")
				parsed, parseErr := strconv.Atoi(value)
				if !strings.HasPrefix(args[3], "limit=") || parseErr != nil || parsed < 1 || parsed > 100 {
					return apiCommand{}, errors.New("webhook log limit must be between 1 and 100")
				}
				limit = parsed
			}
			c.path, c.authRequired, c.serverAdmin = "/webhooks/"+url.PathEscape(name), true, true
			c.query.Set("limit", strconv.Itoa(limit))
		case "webhooks add", "webhooks create":
			if len(args) != 5 {
				return apiCommand{}, errors.New("webhooks add requires URL events=EVENT,... secret_file=PATH")
			}
			values := make(map[string]string)
			for _, option := range args[3:] {
				key, value, found := strings.Cut(option, "=")
				if !found || value == "" || key != "events" && key != "secret_file" || values[key] != "" {
					return apiCommand{}, errors.New("webhooks add requires URL events=EVENT,... secret_file=PATH")
				}
				values[key] = value
			}
			if values["events"] == "" || values["secret_file"] == "" {
				return apiCommand{}, errors.New("webhooks add requires URL events=EVENT,... secret_file=PATH")
			}
			secret, err := readProtectedToken(values["secret_file"])
			if err != nil || len(secret) < 32 {
				return apiCommand{}, errors.New("webhook secret file must be protected and contain at least 32 characters")
			}
			events := strings.Split(values["events"], ",")
			for index := range events {
				events[index] = strings.TrimSpace(events[index])
				if events[index] == "" {
					return apiCommand{}, errors.New("webhook events must be comma-separated non-empty names")
				}
			}
			c.path, c.method, c.authRequired, c.serverAdmin = "/webhooks", http.MethodPost, true, true
			payload, err := json.Marshal(map[string]any{"endpoint_url": name, "events": events, "secret": secret})
			if err != nil {
				return apiCommand{}, fmt.Errorf("encode webhook: %w", err)
			}
			c.body = string(payload)
		case "webhooks delete", "webhooks remove", "webhooks enable", "webhooks disable":
			c.path, c.authRequired, c.serverAdmin = "/webhooks/"+url.PathEscape(name), true, true
			if action == "delete" || action == "remove" {
				c.method = http.MethodDelete
			} else {
				c.method = http.MethodPatch
				payload, err := json.Marshal(map[string]bool{"enabled": action == "enable"})
				if err != nil {
					return apiCommand{}, err
				}
				c.body = string(payload)
			}
		case "tokens revoke", "tokens delete":
			c.path, c.method, c.authRequired = "/users/tokens/"+url.PathEscape(name), http.MethodDelete, true
		case "tokens create":
			c.path, c.method, c.authRequired = "/users/tokens", http.MethodPost, true
			scope := "read"
			if len(args) > 3 {
				scope = args[3]
			}
			payload, _ := json.Marshal(map[string]string{"name": name, "scope": scope})
			c.body = string(payload)
		case "peers show", "peers get":
			c.path, c.authRequired, c.serverAdmin = "/peers/"+url.PathEscape(name), true, true
		case "peers create":
			c.path, c.method, c.authRequired, c.serverAdmin = "/peers", http.MethodPost, true, true
			values := map[string]any{"direction": "both", "tls": true, "wildmat": "*", "enabled": true}
			if err := applyPeerCLIOptions(values, args[2:], false); err != nil {
				return apiCommand{}, err
			}
			if _, ok := values["hostname"]; !ok {
				return apiCommand{}, errors.New("peers create requires hostname=VALUE")
			}
			if _, ok := values["port"]; !ok {
				values["port"] = 563
			}
			payload, err := json.Marshal(values)
			if err != nil {
				return apiCommand{}, fmt.Errorf("encode peer settings: %w", err)
			}
			c.body = string(payload)
		case "peers update":
			c.path, c.method, c.authRequired, c.serverAdmin = "/peers/"+url.PathEscape(name), http.MethodPatch, true, true
			values := map[string]any{}
			if err := applyPeerCLIOptions(values, args[3:], true); err != nil {
				return apiCommand{}, err
			}
			if clear, _ := values["clear_password"].(bool); clear {
				if _, hasPassword := values["password"]; hasPassword {
					return apiCommand{}, errors.New("peer update cannot set and clear a password together")
				}
			}
			if len(values) == 0 {
				return apiCommand{}, errors.New("peers update requires at least one key=value setting")
			}
			payload, err := json.Marshal(values)
			if err != nil {
				return apiCommand{}, fmt.Errorf("encode peer settings: %w", err)
			}
			c.body = string(payload)
		case "peers delete", "peers remove":
			c.path, c.method, c.authRequired, c.serverAdmin = "/peers/"+url.PathEscape(name), http.MethodDelete, true, true
		case "peers test":
			c.path, c.method, c.authRequired, c.serverAdmin = "/peers/"+url.PathEscape(name)+"/test", http.MethodPost, true, true
		default:
			return apiCommand{}, fmt.Errorf("command %q is not available in the server API", strings.Join(args, " "))
		}
		return c, nil
	}

	if len(args) == 2 && args[0] == "tokens" && args[1] == "list" {
		c.path, c.authRequired = "/users/tokens", true
		return c, nil
	}
	return apiCommand{}, fmt.Errorf("unknown command %q", strings.Join(args, " "))
}

func resolveImportCommand(args []string) (apiCommand, error) {
	if len(args) < 1 {
		return apiCommand{}, errors.New("import requires inn, mailman2, mailman3, or mbox")
	}
	format := strings.ToLower(args[0])
	allowed := map[string]map[string]string{
		"inn":      {"spool_dir": "string", "active_file": "string", "newsgroups_file": "string", "peer_config_file": "string", "group_filter": "string"},
		"mailman2": {"lists_dir": "string", "list": "string", "skip_archives": "bool", "mbox_file": "string"},
		"mailman3": {"database_dsn": "string", "mbox_file": "string", "list": "string"},
		"mbox":     {"mbox_file": "string", "group": "string", "create_group": "bool"},
	}
	fields, ok := allowed[format]
	if !ok {
		return apiCommand{}, errors.New("import format must be inn, mailman2, mailman3, or mbox")
	}
	values := make(map[string]any, len(args))
	for _, option := range args[1:] {
		if option == "--dry-run" {
			if _, exists := values["dry_run"]; exists {
				return apiCommand{}, errors.New("import option --dry-run was repeated")
			}
			values["dry_run"] = true
			continue
		}
		if option == "--skip-errors" {
			if _, exists := values["skip_errors"]; exists {
				return apiCommand{}, errors.New("import option --skip-errors was repeated")
			}
			values["skip_errors"] = true
			continue
		}
		key, value, found := strings.Cut(option, "=")
		kind, valid := fields[key]
		if !found || !valid || value == "" {
			return apiCommand{}, fmt.Errorf("import %s accepts only its documented key=value options, --dry-run, and --skip-errors", format)
		}
		if _, exists := values[key]; exists {
			return apiCommand{}, fmt.Errorf("import option %q was repeated", key)
		}
		if kind == "bool" {
			parsed, err := config.ParseBool(value, false)
			if err != nil {
				return apiCommand{}, fmt.Errorf("import option %q must be true or false", key)
			}
			values[key] = parsed
		} else {
			values[key] = value
		}
	}
	required := map[string][]string{
		"inn": {"spool_dir", "active_file"}, "mailman2": {"lists_dir"},
		"mailman3": {"database_dsn"}, "mbox": {"mbox_file", "group"},
	}
	for _, key := range required[format] {
		if value, exists := values[key]; !exists || value == "" {
			return apiCommand{}, fmt.Errorf("import %s requires %s=VALUE", format, key)
		}
	}
	payload, err := json.Marshal(values)
	if err != nil {
		return apiCommand{}, fmt.Errorf("encode import options: %w", err)
	}
	return apiCommand{
		method: http.MethodPost, path: "/imports/" + format,
		query: make(url.Values), body: string(payload), contentType: "application/json",
		authRequired: true, serverAdmin: true, progress: true,
	}, nil
}

func validDeliveryModeCLI(mode string) bool {
	return mode == "realtime" || mode == "digest" || mode == "nomail" || mode == "announcement"
}

func applyPeerCLIOptions(values map[string]any, options []string, allowClearPassword bool) error {
	for _, option := range options {
		key, value, found := strings.Cut(option, "=")
		if !found || value == "" {
			return fmt.Errorf("peer option %q must use key=value", option)
		}
		switch key {
		case "hostname", "direction", "auth_user", "wildmat":
			values[key] = value
		case "port":
			port, err := strconv.Atoi(value)
			if err != nil || port < 1 || port > 65535 {
				return errors.New("peer option port must be between 1 and 65535")
			}
			values[key] = port
		case "tls", "enabled", "clear_password":
			if key == "clear_password" && !allowClearPassword {
				return errors.New("clear_password is only valid when updating a peer")
			}
			boolean, err := config.ParseBool(value, false)
			if err != nil {
				return fmt.Errorf("peer option %s has an invalid boolean value", key)
			}
			values[key] = boolean
		case "password_file":
			password, err := readProtectedPassword(value)
			if err != nil {
				return fmt.Errorf("read peer password file: %w", err)
			}
			if password == "" {
				return errors.New("peer password file is empty")
			}
			values["password"] = password
		default:
			return fmt.Errorf("unknown peer option %q", key)
		}
	}
	return nil
}

func applyGroupCLIOptions(values map[string]any, options []string, allowDescription bool) error {
	for _, option := range options {
		key, value, found := strings.Cut(option, "=")
		if !found && allowDescription && len(options) == 1 {
			key, value, found = "description", option, true
		}
		if !found || value == "" {
			return fmt.Errorf("group option %q must use key=value", option)
		}
		switch key {
		case "name", "description", "visibility", "posting_policy", "default_delivery_mode":
			values[key] = value
		case "peering_enabled":
			enabled, err := config.ParseBool(value, false)
			if err != nil {
				return errors.New("group option peering_enabled has an invalid boolean value")
			}
			values[key] = enabled
		default:
			return fmt.Errorf("unknown group option %q", key)
		}
	}
	return nil
}

func doRequest(client *http.Client, base string, command apiCommand, token string, retries int, apiVersions ...string) ([]byte, int, error) {
	if retries < 0 || retries > 10 {
		retries = 0
	}
	apiVersion := "v1"
	if len(apiVersions) > 0 && strings.TrimSpace(apiVersions[0]) != "" {
		apiVersion = strings.Trim(apiVersions[0], "/")
	}
	u, err := url.Parse(strings.TrimRight(base, "/") + "/api/" + url.PathEscape(apiVersion) + command.path)
	if err != nil {
		return nil, 0, err
	}
	u.RawQuery = command.query.Encode()
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		var body io.Reader
		if command.body != "" {
			body = bytes.NewBufferString(command.body)
		}
		req, err := http.NewRequest(command.method, u.String(), body)
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("User-Agent", projectName+"-cli/"+Version)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Accept-Language", i18n.NormalizeLanguage(command.lang))
		if command.body != "" {
			contentType := command.contentType
			if contentType == "" {
				contentType = "application/json"
			}
			req.Header.Set("Content-Type", contentType)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode >= 500 && attempt < retries {
			continue
		}
		return data, resp.StatusCode, nil
	}
	return nil, 0, lastErr
}

func commandEndpoint(args []string) (string, error) {
	c, err := resolveCommand(args)
	if err != nil {
		return "", err
	}
	return "/api/v1" + c.path, nil
}

func resolveToken(flagToken, tokenFile string) (string, error) {
	if flagToken != "" {
		return flagToken, nil
	}
	if tokenFile != "" {
		return readProtectedToken(tokenFile)
	}
	if value := os.Getenv("USENEXUS_TOKEN"); value != "" {
		return value, nil
	}
	if value := os.Getenv("TOKEN"); value != "" {
		return value, nil
	}
	dir, err := defaultConfigDir()
	if err != nil {
		return "", err
	}
	return readProtectedToken(filepath.Join(dir, "token"))
}

func readProtectedToken(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("inspect token file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return "", fmt.Errorf("refusing insecure token file %s; set permissions to 0600", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read token file: %w", err)
	}
	return strings.TrimSpace(string(data)), nil
}

func readProtectedPassword(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("inspect password file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return "", fmt.Errorf("refusing insecure password file %s; set permissions to 0600", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read password file: %w", err)
	}
	password := string(data)
	if strings.TrimSpace(password) != password {
		return "", errors.New("password file must not contain leading or trailing whitespace")
	}
	return password, nil
}

func printUsage(name string, flags *flag.FlagSet, lang string) {
	message := func(key string) string { return i18n.Translate(lang, "client.cli."+key) }
	fmt.Printf("%s %s - %s\n\n%s\n\n%s\n  %s\n  %s\n  %s\n  %s\n  %s\n  %s\n  %s\n  %s\n  %s\n  %s\n  %s\n  %s\n  %s\n  %s\n\n%s\n", name, Version, message("title"), i18n.TranslateFormat(lang, "client.cli.usage", map[string]string{"name": name}), message("commands"), message("cmd_api"), message("cmd_status"), message("cmd_groups"), message("cmd_group_articles"), message("cmd_article_show"), message("cmd_tokens_list"), message("cmd_tokens_create"), message("cmd_tokens_revoke"), message("cmd_peers"), message("cmd_subscribers"), message("cmd_moderation"), message("cmd_user_admin"), message("cmd_org_admin"), message("cmd_admin_features"), message("flags"))
	descriptions := map[string]string{"server": "flag_server", "token": "flag_token", "token-file": "flag_token_file", "config": "flag_config", "user": "flag_user", "output": "flag_output", "color": "flag_color", "lang": "flag_lang", "debug": "flag_debug", "json": "flag_json", "version": "flag_version", "v": "flag_version", "help": "show_help", "h": "show_help"}
	flags.VisitAll(func(current *flag.Flag) {
		name := "  -" + current.Name
		if len(current.Name) > 1 {
			name = "  --" + current.Name
		}
		if current.Name == "color" {
			name += " {auto|on|off}"
		} else if current.DefValue != "false" && current.DefValue != "" {
			name += " value"
		}
		if current.DefValue != "" {
			name += " (default " + current.DefValue + ")"
		}
		key := descriptions[current.Name]
		description := current.Usage
		if key == "show_help" || key == "show_version" {
			description = i18n.Translate(lang, "cli."+key)
		} else if key != "" {
			description = message(key)
		}
		if current.Name == "server" && OfficialSite != "" {
			description += " (default server candidate: " + OfficialSite + ")"
		}
		fmt.Printf("%-34s %s\n", name, description)
	})
	fmt.Println("\n" + message("additional"))
}

func languageForHelp(flagValue, configProfile string) string {
	configLanguage := ""
	if path, err := resolveConfigPath(configProfile); err == nil {
		if cfg, err := loadCLIConfig(path); err == nil {
			configLanguage = cfg.Lang
		}
	}
	return resolveLanguage(flagValue, configLanguage, os.Getenv("LC_ALL"), os.Getenv("LANG"))
}

func localizeCLIError(lang string, err error) error {
	if err == nil || i18n.NormalizeLanguage(lang) == "en" {
		return err
	}
	message := err.Error()
	for _, diagnostic := range []struct{ prefix, key string }{
		{"find home directory: ", "err_find_home"},
		{"initialize client directories: ", "err_init_dirs"},
		{"create configuration: ", "err_create_config"},
		{"inspect configuration: ", "err_inspect_config"},
		{"inspect config file: ", "err_inspect_config"},
		{"save configuration: ", "err_save_config"},
		{"save server configuration: ", "err_save_server"},
		{"inspect token file: ", "err_token_inspect"},
		{"read config file: ", "err_read_file"},
		{"read token file: ", "err_read_file"},
		{"run terminal client: ", "err_run_tui"},
		{"decode response: ", "err_decode_response"},
		{"format response: ", "err_format_response"},
	} {
		if strings.HasPrefix(message, diagnostic.prefix) {
			detail := strings.TrimPrefix(message, diagnostic.prefix)
			return errors.New(i18n.TranslateFormat(lang, "client.errors."+diagnostic.key, map[string]string{"error": detail}))
		}
	}
	for exact, key := range map[string]string{
		"duration must be a scalar":                                                              "err_duration_scalar",
		"APPDATA is not set":                                                                     "err_appdata",
		"LOCALAPPDATA is not set":                                                                "err_localappdata",
		"interactive mode requires a terminal":                                                   "err_interactive_terminal",
		"tui.theme must be dark, light, or system":                                               "err_invalid_theme",
		"display.mode must be auto, gui, or tui":                                                 "err_invalid_display_mode",
		"interactive mode requires a display or terminal":                                        "err_interactive_display",
		"native GUI is unavailable in this build or display environment":                         "err_gui_unavailable",
		"terminal interface requires an interactive terminal":                                    "err_tui_unavailable",
		"login requires credentials; the API token login endpoint is not exposed by this server": "err_login_unavailable",
	} {
		if message == exact {
			return errors.New(i18n.Translate(lang, "client.errors."+key))
		}
	}
	if strings.HasPrefix(message, "read file: ") {
		return errors.New(i18n.TranslateFormat(lang, "client.errors.err_read_file", map[string]string{"error": strings.TrimPrefix(message, "read file: ")}))
	}
	for prefix, key := range map[string]string{
		"refusing insecure config file ": "err_insecure_file",
		"refusing insecure token file ":  "err_insecure_file",
	} {
		if strings.HasPrefix(message, prefix) {
			path := strings.TrimSuffix(strings.TrimPrefix(message, prefix), "; set permissions to 0600")
			return errors.New(i18n.TranslateFormat(lang, "client.errors."+key, map[string]string{"path": path}))
		}
	}
	if strings.HasPrefix(message, "parse config file ") {
		detail := strings.TrimPrefix(message, "parse config file ")
		file, cause, found := strings.Cut(detail, ": ")
		if found {
			localizedCause := localizeCLIError(lang, errors.New(cause)).Error()
			return errors.New(i18n.TranslateFormat(lang, "client.errors.err_parse_config", map[string]string{"path": file, "error": localizedCause}))
		}
	}
	translations := map[string]string{
		"--server must be a valid http:// or https:// URL":                        "err_invalid_server",
		"no server configured; provide --server or set server.primary in cli.yml": "err_no_server",
		"every server.cluster entry must be a valid http:// or https:// URL":      "err_invalid_cluster",
		"authentication required; provide --token or run 'usenexus-cli login'":    "err_auth_required",
	}
	if key, ok := translations[message]; ok {
		return errors.New(i18n.Translate(lang, "client.errors."+key))
	}
	if strings.HasPrefix(message, "unsupported output format ") {
		return errors.New(i18n.TranslateFormat(lang, "client.errors.err_output_format", map[string]string{"format": strings.TrimPrefix(message, "unsupported output format ")}))
	}
	if strings.HasPrefix(message, "unknown command ") {
		command := strings.Trim(strings.TrimPrefix(message, "unknown command "), "\"")
		return errors.New(i18n.TranslateFormat(lang, "client.errors.err_unknown_command", map[string]string{"command": command}))
	}
	if strings.HasPrefix(message, "command ") && strings.HasSuffix(message, " is not available in the server API") {
		command := strings.TrimSuffix(strings.TrimPrefix(message, "command "), " is not available in the server API")
		command = strings.Trim(command, "\"")
		return errors.New(i18n.TranslateFormat(lang, "client.errors.err_command_unavailable", map[string]string{"command": command}))
	}
	for _, pattern := range []struct{ prefix, key string }{
		{"authentication failed: ", "err_auth_failed"},
		{"permission denied: ", "err_forbidden"},
		{"resource not found: ", "err_not_found"},
	} {
		if strings.HasPrefix(message, pattern.prefix) {
			field := "details"
			if pattern.key == "err_not_found" {
				field = "resource"
			}
			return errors.New(i18n.TranslateFormat(lang, "client.errors."+pattern.key, map[string]string{field: strings.TrimPrefix(message, pattern.prefix)}))
		}
	}
	if strings.HasPrefix(message, "--color must be ") {
		return errors.New(i18n.Translate(lang, "client.errors.err_color"))
	}
	if strings.HasPrefix(message, "HTTP ") {
		statusAndMessage := strings.TrimPrefix(message, "HTTP ")
		status, details, found := strings.Cut(statusAndMessage, ": ")
		if found {
			return errors.New(i18n.TranslateFormat(lang, "client.errors.err_http_status", map[string]string{"status": status, "message": details}))
		}
	}
	if strings.HasPrefix(message, "server returned HTTP ") {
		statusAndMessage := strings.TrimPrefix(message, "server returned HTTP ")
		status, details, found := strings.Cut(statusAndMessage, ": ")
		if found {
			return errors.New(i18n.TranslateFormat(lang, "client.errors.err_http_status", map[string]string{"status": status, "message": details}))
		}
	}
	if strings.HasPrefix(message, "your API token has been revoked or expired; ") {
		return errors.New(i18n.Translate(lang, "client.errors.err_token_expired"))
	}
	if strings.HasPrefix(message, "cannot reach usenexus at any of ") {
		detail := strings.TrimPrefix(message, "cannot reach usenexus at any of ")
		count, remaining, found := strings.Cut(detail, " configured URLs (last error: ")
		if found {
			cause := strings.TrimSuffix(remaining, ")")
			return errors.New(i18n.TranslateFormat(lang, "client.errors.err_connection", map[string]string{"count": count, "error": cause}))
		}
	}
	if strings.HasPrefix(message, "cannot reach server or cluster nodes (last error: ") {
		return errors.New(i18n.TranslateFormat(lang, "client.errors.err_tui_connection", map[string]string{"error": strings.TrimSuffix(strings.TrimPrefix(message, "cannot reach server or cluster nodes (last error: "), ")")}))
	}
	if strings.HasPrefix(message, "usage: --shell ") {
		return errors.New(i18n.Translate(lang, "client.errors.err_shell_usage"))
	}
	if strings.Contains(message, "\nRun '") && strings.HasSuffix(message, "' for usage") {
		prefix, runHelp, found := strings.Cut(message, "\nRun '")
		if found {
			name := strings.TrimSuffix(runHelp, "' for usage")
			return fmt.Errorf("%s\n%s", prefix, i18n.TranslateFormat(lang, "client.errors.err_run_help", map[string]string{"name": name}))
		}
	}
	if message == "cannot detect shell; provide SHELL explicitly" {
		return errors.New(i18n.Translate(lang, "client.errors.err_shell_detect"))
	}
	if strings.HasPrefix(message, "unsupported shell ") {
		return errors.New(i18n.TranslateFormat(lang, "client.errors.err_shell_unsupported", map[string]string{"shell": strings.Trim(strings.TrimPrefix(message, "unsupported shell "), "\"")}))
	}
	if strings.HasPrefix(message, "unknown shell operation ") {
		return errors.New(i18n.TranslateFormat(lang, "client.errors.err_shell_operation", map[string]string{"operation": strings.Trim(strings.TrimPrefix(message, "unknown shell operation "), "\"")}))
	}
	return err
}

func printResponse(body []byte, format string) error {
	if format != "plain" && format != "table" && format != "csv" && format != "yaml" && format != "json" {
		return &cliError{2, fmt.Errorf("unsupported output format %q", format)}
	}
	var value any
	if err := json.Unmarshal(body, &value); err != nil {
		_, err = os.Stdout.Write(body)
		return err
	}
	if envelope, ok := value.(map[string]any); ok {
		if data, exists := envelope["data"]; exists {
			value = data
		}
	}
	switch format {
	case "plain":
		if text, ok := value.(string); ok {
			_, err := fmt.Fprintln(os.Stdout, text)
			return err
		}
		return writeJSON(value)
	case "yaml":
		out, err := yaml.Marshal(value)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(out)
		return err
	case "table", "csv":
		rows, headers := tabularRows(value)
		if format == "csv" {
			writer := csv.NewWriter(os.Stdout)
			if err := writer.Write(headers); err != nil {
				return err
			}
			for _, row := range rows {
				if err := writer.Write(row); err != nil {
					return err
				}
			}
			writer.Flush()
			return writer.Error()
		}
		writer := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		if len(headers) == 0 {
			return writeJSON(value)
		}
		if _, err := fmt.Fprintln(writer, strings.Join(headers, "\t")); err != nil {
			return err
		}
		for _, row := range rows {
			if _, err := fmt.Fprintln(writer, strings.Join(row, "\t")); err != nil {
				return err
			}
		}
		return writer.Flush()
	default:
		return writeJSON(value)
	}
}

func writeJSON(value any) error {
	out, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(os.Stdout, string(out))
	return err
}

func tabularRows(value any) ([][]string, []string) {
	items, ok := value.([]any)
	if !ok {
		items = []any{value}
	}
	keys := make(map[string]struct{})
	for _, item := range items {
		if object, ok := item.(map[string]any); ok {
			for key := range object {
				keys[key] = struct{}{}
			}
		}
	}
	headers := make([]string, 0, len(keys))
	for key := range keys {
		headers = append(headers, key)
	}
	sort.Strings(headers)
	rows := make([][]string, 0, len(items))
	for _, item := range items {
		object, ok := item.(map[string]any)
		if !ok {
			continue
		}
		row := make([]string, len(headers))
		for i, header := range headers {
			row[i] = cellText(object[header])
		}
		rows = append(rows, row)
	}
	return rows, headers
}

func cellText(value any) string {
	if value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return text
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprint(value)
	}
	return string(encoded)
}

func targetType(target string) string {
	if strings.HasPrefix(target, "@") {
		return "user"
	}
	if strings.HasPrefix(target, "+") {
		return "org"
	}
	return "auto"
}
func parseColor(value string) (bool, error) {
	if strings.EqualFold(strings.TrimSpace(value), "auto") {
		return os.Getenv("NO_COLOR") == "" && isTerminal(os.Stdout), nil
	}
	enabled, err := config.ParseBool(value, false)
	if err != nil {
		return false, errors.New("--color must be auto or a boolean value")
	}
	if os.Getenv("NO_COLOR") != "" || !isTerminal(os.Stdout) {
		return false, nil
	}
	return enabled, nil
}
func envTruthy(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true", "yes", "on", "1", "enable", "enabled":
		return true
	default:
		return false
	}
}
func validLanguage(value string) bool {
	return i18n.IsSupported(value)
}

func resolveLanguage(flagValue, configValue string, environment ...string) string {
	candidates := append([]string{flagValue}, environment...)
	candidates = append(candidates[:1], append([]string{configValue}, candidates[1:]...)...)
	for index, candidate := range candidates {
		candidate = strings.TrimSpace(strings.SplitN(strings.SplitN(candidate, ".", 2)[0], "@", 2)[0])
		if candidate != "" {
			if index == 1 && strings.EqualFold(candidate, "auto") {
				continue
			}
			return i18n.NormalizeLanguage(candidate)
		}
	}
	return "en"
}

func isTerminal(file *os.File) bool {
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func shellCommand(args []string, binary string) error {
	if len(args) > 0 && args[0] == "--help" {
		fmt.Println(i18n.TranslateFormat(outputLanguage, "client.errors.err_shell_help", map[string]string{"name": binary}))
		return nil
	}
	if len(args) == 0 || len(args) > 2 {
		return &cliError{2, errors.New("usage: --shell [completions|init] [SHELL]")}
	}
	shell := ""
	if len(args) > 1 {
		shell = args[1]
	} else {
		shell = filepath.Base(os.Getenv("SHELL"))
		if shell == "." || shell == string(filepath.Separator) || shell == "" {
			return &cliError{2, errors.New("cannot detect shell; provide SHELL explicitly")}
		}
	}
	if shell == "pwsh" {
		shell = "powershell"
	}
	if args[0] != "init" && args[0] != "completions" {
		return &cliError{2, fmt.Errorf("unknown shell operation %q", args[0])}
	}
	switch shell {
	case "bash", "zsh", "fish", "sh", "dash", "ksh", "powershell":
	default:
		return &cliError{2, fmt.Errorf("unsupported shell %q", shell)}
	}
	switch args[0] {
	case "init":
		switch shell {
		case "bash", "zsh":
			fmt.Printf("source <(%s --shell completions %s)\n", binary, shell)
		case "fish":
			fmt.Printf("source (%s --shell completions fish | psub)\n", binary)
		case "powershell":
			fmt.Printf("Invoke-Expression (& %s --shell completions powershell)\n", binary)
		case "sh", "dash", "ksh":
			fmt.Println("# usenexus shell completion is unavailable for this shell.")
		default:
			fmt.Printf("eval \"$(%s --shell completions %s)\"\n", binary, shell)
		}
	case "completions":
		switch shell {
		case "bash":
			fmt.Printf("_%s_complete() { local current=\"${COMP_WORDS[COMP_CWORD]}\" previous=\"${COMP_WORDS[COMP_CWORD-1]}\"; if [[ \"$previous\" == '--color' ]]; then COMPREPLY=( $(compgen -W 'auto on off' -- \"$current\") ); else COMPREPLY=( $(compgen -W 'api status groups articles tokens peers subscribers moderation import --color' -- \"$current\") ); fi; }\ncomplete -F _%s_complete %s\n", binary, binary, binary)
		case "zsh":
			fmt.Printf("#compdef %s\n_arguments '1:command:(api status groups articles tokens peers subscribers moderation import)' '--color[Color output]:mode:(auto on off)'\n", binary)
		case "fish":
			fmt.Printf("complete -c %s -f -a 'api status groups articles tokens peers subscribers moderation import'\ncomplete -c %s -l color -r -a 'auto on off'\n", binary, binary)
		case "powershell":
			fmt.Printf("Register-ArgumentCompleter -CommandName %s -ScriptBlock { param($wordToComplete, $commandAst, $cursorPosition) if ($commandAst.ToString() -match '--color(?:\\s+|=)(?<prefix>[^ ]*)$') { $prefix = $Matches['prefix']; 'auto','on','off' | Where-Object { $_ -like \"$prefix*\" } } else { 'api','status','groups','articles','tokens','peers','subscribers','moderation','import' | Where-Object { $_ -like \"$wordToComplete*\" } } }\n", binary)
		case "sh", "dash", "ksh":
			return &cliError{2, fmt.Errorf("unsupported shell %q", shell)}
		}
	}
	return nil
}
