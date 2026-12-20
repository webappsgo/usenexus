//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	adminUsername = "e2e-steward"
	userUsername  = "e2e-reader"
	userEmail     = "e2e-reader@usenexus.test"
	fixtureGroup  = "comp.e2e-test"
)

var suite = struct {
	baseURL        string
	browserBaseURL string
	adminPath      string
	root           string
	server         *exec.Cmd
	logFile        *os.File
	adminPassword  string
	userPassword   string
	updateBinary   string
	serverArgs     []string
	setupToken     string
	operatorToken  string
	metricsToken   string
	logDone        chan struct{}
	mu             sync.RWMutex
	smtp           *smtpTestServer
}{}

var csrfPattern = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
var operatorTokenPattern = regexp.MustCompile(`Admin token \(shown once\): (adm_[0-9A-Za-z]{32})`)
var emailAddressPattern = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)

func TestMain(m *testing.M) {
	if err := startE2EServer(); err != nil {
		fmt.Fprintln(os.Stderr, "E2E server setup:", err)
		stopE2EServer()
		os.Exit(1)
	}
	code := m.Run()
	stopE2EServer()
	os.Exit(code)
}

func startE2EServer() error {
	binary := os.Getenv("E2E_SERVER_BIN")
	if binary == "" {
		return fmt.Errorf("E2E_SERVER_BIN is required")
	}
	if _, err := os.Stat(binary); err != nil {
		return fmt.Errorf("find server binary: %w", err)
	}
	suite.updateBinary = os.Getenv("E2E_UPDATE_SERVER_BIN")
	if suite.updateBinary == "" {
		return fmt.Errorf("E2E_UPDATE_SERVER_BIN is required")
	}
	if _, err := os.Stat(suite.updateBinary); err != nil {
		return fmt.Errorf("find update server binary: %w", err)
	}
	artifactDir := os.Getenv("E2E_ARTIFACT_DIR")
	if artifactDir == "" {
		return fmt.Errorf("E2E_ARTIFACT_DIR is required")
	}
	if err := waitForChrome(); err != nil {
		return err
	}
	smtpServer, err := startTestSMTP()
	if err != nil {
		return err
	}
	suite.smtp = smtpServer
	if err := os.MkdirAll(artifactDir, 0o700); err != nil {
		return fmt.Errorf("create artifact directory: %w", err)
	}
	tempBase := filepath.Join(os.TempDir(), "webappsgo")
	if err := os.MkdirAll(tempBase, 0o711); err != nil {
		return fmt.Errorf("create project temp base: %w", err)
	}
	if err := os.Chmod(tempBase, 0o711); err != nil {
		return fmt.Errorf("allow service traversal through project temp base: %w", err)
	}
	root, err := os.MkdirTemp(tempBase, "usenexus-e2e-")
	if err != nil {
		return fmt.Errorf("create E2E server data directory: %w", err)
	}
	if err := os.Chmod(root, 0o711); err != nil {
		return fmt.Errorf("allow service traversal through E2E server directory: %w", err)
	}
	suite.root = root
	port := 64000
	if configuredPort := strings.TrimSpace(os.Getenv("E2E_SERVER_PORT")); configuredPort != "" {
		port, err = strconv.Atoi(configuredPort)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("E2E_SERVER_PORT must be a valid TCP port")
		}
		listener, listenErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if listenErr != nil {
			return fmt.Errorf("listen on configured E2E server port %d: %w", port, listenErr)
		}
		if err := listener.Close(); err != nil {
			return fmt.Errorf("release configured E2E server port %d: %w", port, err)
		}
	} else {
		port, err = unusedTestPort()
		if err != nil {
			return err
		}
	}
	serverHost := strings.TrimSpace(os.Getenv("E2E_SERVER_HOST"))
	if serverHost == "" {
		return fmt.Errorf("E2E_SERVER_HOST is required")
	}
	if serverHost == "auto" {
		serverHost, err = containerIPv4Address()
		if err != nil {
			return fmt.Errorf("resolve E2E server container address: %w", err)
		}
	}
	suite.baseURL = fmt.Sprintf("http://%s:%d", serverHost, port)
	suite.browserBaseURL = fmt.Sprintf("http://localhost:%d", port)
	suite.adminPath = "administration"
	logPath := filepath.Join(artifactDir, "server.log")
	suite.logFile, err = os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create E2E server log: %w", err)
	}
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	blocklistDir := filepath.Join(dataDir, "security", "blocklists")
	if err := os.MkdirAll(blocklistDir, 0o700); err != nil {
		return fmt.Errorf("create hermetic blocklist fixture directory: %w", err)
	}
	if err := os.WriteFile(filepath.Join(blocklistDir, "firehol_level1.txt"), []byte("192.0.2.1\n"), 0o600); err != nil {
		return fmt.Errorf("write hermetic blocklist fixture: %w", err)
	}
	if err := os.WriteFile(filepath.Join(blocklistDir, "firehol_level1.last_updated"), []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600); err != nil {
		return fmt.Errorf("write hermetic blocklist fixture timestamp: %w", err)
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return fmt.Errorf("create E2E config directory: %w", err)
	}
	setupToken := make([]byte, 16)
	if _, err := rand.Read(setupToken); err != nil {
		return fmt.Errorf("generate E2E setup token: %w", err)
	}
	suite.setupToken = hex.EncodeToString(setupToken)
	setupDigest := sha256.Sum256([]byte(suite.setupToken))
	if err := os.WriteFile(filepath.Join(configDir, "setup_token.txt"), []byte(hex.EncodeToString(setupDigest[:])+"\n"), 0o600); err != nil {
		return fmt.Errorf("write E2E setup token digest: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(configDir, "server.d"), 0o700); err != nil {
		return fmt.Errorf("create hermetic E2E configuration directory: %w", err)
	}
	serverConfig := fmt.Sprintf("server:\n  port: %d\n  users:\n    registration:\n      require_email_verification: true\n  geoip:\n    enabled: false\n  security:\n    blocklists:\n      enabled: false\n      auto_update: false\n  rate_limit:\n    read: {requests: 10000, window: 60}\n    write: {requests: 10000, window: 60}\n    health: {requests: 10000, window: 60}\n    global_burst: 20000\n", port)
	serverConfig += "scheduler:\n  blocklist_update: {enabled: false}\n  geoip_update: {enabled: false}\n  cve_update: {enabled: false}\n  update_check: {enabled: false}\n  public_ip_refresh: {enabled: false}\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.d", "e2e.yml"), []byte(serverConfig), 0o600); err != nil {
		return fmt.Errorf("write hermetic E2E server configuration: %w", err)
	}
	notificationsConfig := fmt.Sprintf("server:\n  notifications:\n    email:\n      smtp:\n        host: 127.0.0.1\n        port: %d\n        tls: none\n      from:\n        name: usenexus E2E\n        email: no-reply@usenexus.test\n", suite.smtp.listener.Addr().(*net.TCPAddr).Port)
	if err := os.WriteFile(filepath.Join(configDir, "server.d", "notifications.yml"), []byte(notificationsConfig), 0o600); err != nil {
		return fmt.Errorf("write hermetic E2E notification configuration: %w", err)
	}
	suite.serverArgs = []string{
		"--config", configDir,
		"--data", dataDir,
		"--cache", filepath.Join(root, "cache"),
		"--log", filepath.Join(root, "logs"),
		"--backup", filepath.Join(root, "backup"),
		"--address", "0.0.0.0",
		"--port", fmt.Sprint(port),
		"--debug",
	}
	if err := startE2EServerProcess(binary); err != nil {
		stopE2EServer()
		return err
	}
	if err := loadE2EOperatorToken(configDir); err != nil {
		stopE2EServer()
		return err
	}
	if err := initializeE2EFixture(); err != nil {
		stopE2EServer()
		return err
	}
	return nil
}

func startE2EServerProcess(binary string) error {
	if _, err := os.Stat(binary); err != nil {
		return fmt.Errorf("find E2E server binary: %w", err)
	}
	suite.server = exec.Command(binary, suite.serverArgs...)
	suite.server.Env = append(os.Environ(), "NNTP_PORT=0", "NNTPS_PORT=0", "SMTP_MX_PORT=0", "SMTP_SUBMISSION_PORT=0", "SMTP_SMTPS_PORT=0")
	outputReader, outputWriter, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("create E2E server output pipe: %w", err)
	}
	suite.server.Stdout = outputWriter
	suite.server.Stderr = outputWriter
	if err := suite.server.Start(); err != nil {
		_ = outputReader.Close()
		_ = outputWriter.Close()
		return fmt.Errorf("start E2E server: %w", err)
	}
	_ = outputWriter.Close()
	suite.logDone = make(chan struct{})
	go captureServerOutput(outputReader)
	if err := waitForServer(); err != nil {
		_ = stopE2EServerProcess()
		return fmt.Errorf("wait for E2E server: %w", err)
	}
	return nil
}

func restartE2EServer(binary string) error {
	if err := stopE2EServerProcess(); err != nil {
		return fmt.Errorf("stop current E2E server: %w", err)
	}
	if err := startE2EServerProcess(binary); err != nil {
		return fmt.Errorf("start replacement E2E server: %w", err)
	}
	return nil
}

func captureServerOutput(reader *os.File) {
	defer close(suite.logDone)
	defer reader.Close()
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if match := operatorTokenPattern.FindStringSubmatch(line); len(match) == 2 {
			suite.mu.Lock()
			suite.operatorToken = match[1]
			suite.mu.Unlock()
			line = strings.Replace(line, match[1], "[REDACTED_OPERATOR_TOKEN]", 1)
		}
		line = emailAddressPattern.ReplaceAllString(line, "[REDACTED_EMAIL]")
		_, _ = fmt.Fprintln(suite.logFile, line)
	}
}

func loadE2EOperatorToken(configDir string) error {
	contents, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		return fmt.Errorf("read E2E operator token secret: %w", err)
	}
	var secrets struct {
		Server struct {
			Token   string `yaml:"token"`
			Metrics struct {
				Auth struct {
					Tokens map[string]string `yaml:"tokens"`
				} `yaml:"auth"`
			} `yaml:"metrics"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(contents, &secrets); err != nil {
		return fmt.Errorf("parse E2E operator token secret: %w", err)
	}
	if !strings.HasPrefix(secrets.Server.Token, "adm_") || len(secrets.Server.Token) != 36 {
		return fmt.Errorf("E2E operator token is missing or malformed")
	}
	suite.mu.Lock()
	suite.operatorToken = secrets.Server.Token
	suite.metricsToken = secrets.Server.Metrics.Auth.Tokens["prometheus"]
	suite.mu.Unlock()
	return nil
}

func waitForChrome() error {
	endpoint := strings.TrimSpace(os.Getenv("E2E_CHROME_WS"))
	if endpoint == "" {
		return fmt.Errorf("E2E_CHROME_WS is required")
	}
	endpoint = strings.Replace(endpoint, "ws://", "http://", 1)
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		response, err := client.Get(strings.TrimRight(endpoint, "/") + "/json/version")
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return nil
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("headless Chromium did not become ready within 45 seconds")
}

func unusedTestPort() (int, error) {
	for port := 64000; port <= 64999; port++ {
		listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			continue
		}
		_ = listener.Close()
		return port, nil
	}
	return 0, fmt.Errorf("no free E2E port in 64000-64999")
}

func waitForServer() error {
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		if suite.server.ProcessState != nil {
			return fmt.Errorf("E2E server exited before readiness; see server.log")
		}
		response, err := client.Get(suite.baseURL + "/api/v1/server/healthz")
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode >= 200 && response.StatusCode < 300 {
				return nil
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("E2E server did not become ready within 45 seconds; see server.log")
}

func initializeE2EFixture() error {
	var err error
	suite.adminPassword, err = randomPassword()
	if err != nil {
		return fmt.Errorf("generate E2E administrator password: %w", err)
	}
	suite.userPassword, err = randomPassword()
	if err != nil {
		return fmt.Errorf("generate E2E user password: %w", err)
	}
	token := suite.setupToken
	if token == "" {
		return fmt.Errorf("E2E setup token fixture was not initialized")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return err
	}
	client := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	setupURL := suite.baseURL + "/server/administration/setup"
	page, err := getHTML(client, setupURL)
	if err != nil {
		return fmt.Errorf("load setup form: %w", err)
	}
	setupHTML, err := io.ReadAll(page.Body)
	_ = page.Body.Close()
	if err != nil {
		return fmt.Errorf("read setup form: %w", err)
	}
	if !strings.Contains(string(setupHTML), `name="setup_token"`) {
		return fmt.Errorf("setup page did not render the initial token-entry form")
	}
	// The first setup submission is authenticated by the operator-entered
	// setup token itself; CSRF state is issued only after that credential passes.
	response, err := client.PostForm(setupURL, url.Values{"setup_token": {token}})
	if err != nil {
		return fmt.Errorf("validate E2E setup token: %w", err)
	}
	setupProgressHTML, readErr := io.ReadAll(response.Body)
	if readErr != nil {
		_ = response.Body.Close()
		return fmt.Errorf("read setup progress page: %w", readErr)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Request.URL.Path != "/server/administration/setup" {
		return fmt.Errorf("E2E setup token validation ended at %s with HTTP %d", response.Request.URL.Path, response.StatusCode)
	}
	if csrfFromHTML(setupProgressHTML) == "" {
		return fmt.Errorf("setup progress page has no CSRF token after token validation")
	}
	setupAPI := suite.baseURL + "/api/v1/server/administration/setup"
	setupStep := func(path, body string) error {
		request, requestErr := http.NewRequest(http.MethodPost, setupAPI+path, strings.NewReader(body))
		if requestErr != nil {
			return requestErr
		}
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		stepResponse, requestErr := client.Do(request)
		if requestErr != nil {
			return requestErr
		}
		defer stepResponse.Body.Close()
		if stepResponse.StatusCode < 200 || stepResponse.StatusCode >= 300 {
			return fmt.Errorf("setup step %s returned HTTP %d", path, stepResponse.StatusCode)
		}
		return nil
	}
	accountBody, err := json.Marshal(map[string]string{"username": adminUsername, "email": "e2e@example.test", "password": suite.adminPassword, "password_confirm": suite.adminPassword})
	if err != nil {
		return err
	}
	for _, step := range []struct{ path, body string }{
		{path: "/account", body: string(accountBody)},
		{path: "/token", body: `{}`},
		{path: "/config", body: `{"app_name":"usenexus E2E","fqdn":"localhost","mode":"production","timezone":"UTC"}`},
		{path: "/security", body: `{"enable_totp":false}`},
		{path: "/services", body: `{"ssl_enabled":false,"users_enabled":true}`},
	} {
		if err := setupStep(step.path, step.body); err != nil {
			return fmt.Errorf("complete setup step %s: %w", step.path, err)
		}
	}
	if err := setupStep("/complete", ""); err != nil {
		return fmt.Errorf("complete setup: %w", err)
	}
	loginPage, err := getHTML(client, suite.baseURL+"/server/auth/login?admin=1")
	if err != nil {
		return fmt.Errorf("load administrator login: %w", err)
	}
	loginHTML, err := io.ReadAll(loginPage.Body)
	_ = loginPage.Body.Close()
	if err != nil {
		return fmt.Errorf("read administrator login: %w", err)
	}
	loginCSRF := csrfFromHTML(loginHTML)
	if loginCSRF == "" {
		_ = os.WriteFile(filepath.Join(os.Getenv("E2E_ARTIFACT_DIR"), "login.html"), loginHTML, 0o600)
		return fmt.Errorf("administrator login has no CSRF token: HTTP %d at %s: %s", loginPage.StatusCode, loginPage.Request.URL, truncateE2EText(string(loginHTML), 500))
	}
	loginResponse, err := client.PostForm(suite.baseURL+"/server/auth/login?admin=1", url.Values{"csrf_token": {loginCSRF}, "username": {adminUsername}, "password": {suite.adminPassword}})
	if err != nil {
		return fmt.Errorf("sign in E2E administrator: %w", err)
	}
	loginResponseBody, readErr := io.ReadAll(loginResponse.Body)
	_ = loginResponse.Body.Close()
	if readErr != nil {
		return fmt.Errorf("read administrator sign-in response: %w", readErr)
	}
	if loginResponse.StatusCode != http.StatusOK {
		return fmt.Errorf("administrator sign-in returned HTTP %d: %s", loginResponse.StatusCode, truncateE2EText(string(loginResponseBody), 500))
	}
	dashboard, err := client.Get(suite.baseURL + "/server/administration")
	if err != nil {
		return fmt.Errorf("load administrator dashboard: %w", err)
	}
	dashboardHTML, err := io.ReadAll(dashboard.Body)
	_ = dashboard.Body.Close()
	if err != nil {
		return fmt.Errorf("read administrator dashboard: %w", err)
	}
	if dashboard.StatusCode != http.StatusOK || !strings.Contains(string(dashboardHTML), "Server administration") {
		return fmt.Errorf("administrator session did not reach the dashboard")
	}
	csrf := csrfFromHTML(dashboardHTML)
	if csrf == "" {
		return fmt.Errorf("administrator dashboard has no CSRF token")
	}
	payload, err := json.Marshal(map[string]string{
		"name": fixtureGroup, "description": "E2E fixture group", "visibility": "public", "posting_policy": "open",
	})
	if err != nil {
		return err
	}
	request, err := http.NewRequest(http.MethodPost, suite.baseURL+"/api/v1/groups", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	response, err = client.Do(request)
	if err != nil {
		return fmt.Errorf("create E2E fixture group: %w", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusCreated {
		return fmt.Errorf("create E2E fixture group returned HTTP %d", response.StatusCode)
	}
	return nil
}

func randomPassword() (string, error) {
	passwordBytes := make([]byte, 18)
	if _, err := rand.Read(passwordBytes); err != nil {
		return "", err
	}
	return "E2e!" + hex.EncodeToString(passwordBytes), nil
}

func containerIPv4Address() (string, error) {
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		return "", err
	}
	for _, address := range interfaces {
		ip, _, parseErr := net.ParseCIDR(address.String())
		if parseErr == nil && ip.To4() != nil && !ip.IsLoopback() {
			return ip.String(), nil
		}
	}
	return "", fmt.Errorf("no non-loopback IPv4 address is available")
}

func csrfFromHTML(contents []byte) string {
	csrf := ""
	for _, match := range csrfPattern.FindAllSubmatch(contents, -1) {
		if len(match) == 2 && len(match[1]) > 0 {
			csrf = string(match[1])
		}
	}
	return csrf
}

func truncateE2EText(value string, limit int) string {
	if index := strings.Index(value, `class="alert alert-danger"`); index >= 0 {
		value = value[index:]
	}
	if len(value) <= limit {
		return value
	}
	return value[:limit] + "…"
}

func stopE2EServer() {
	if err := stopE2EServerProcess(); err != nil {
		fmt.Fprintln(os.Stderr, "stop E2E server:", err)
	}
	if suite.logFile != nil {
		_ = suite.logFile.Close()
	}
	if suite.smtp != nil {
		suite.smtp.Close()
	}
	if suite.root != "" {
		_ = os.RemoveAll(suite.root)
	}
}

func stopE2EServerProcess() error {
	if suite.server != nil && suite.server.Process != nil && suite.server.ProcessState == nil {
		if err := suite.server.Process.Signal(os.Interrupt); err != nil {
			return fmt.Errorf("send interrupt to E2E server: %w", err)
		}
		done := make(chan error, 1)
		go func() { done <- suite.server.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				return fmt.Errorf("wait for E2E server shutdown: %w", err)
			}
		case <-time.After(5 * time.Second):
			if err := suite.server.Process.Kill(); err != nil {
				return fmt.Errorf("kill unresponsive E2E server: %w", err)
			}
			if err := <-done; err != nil {
				return fmt.Errorf("wait for killed E2E server: %w", err)
			}
			return fmt.Errorf("E2E server did not stop after interrupt")
		}
	}
	if suite.logDone != nil {
		<-suite.logDone
		suite.logDone = nil
	}
	return nil
}

func getPage(t *testing.T, path string, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, suite.baseURL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	response, err := (&http.Client{Timeout: 10 * time.Second}).Do(request)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	contents, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return response, contents
}

func getHTML(client *http.Client, target string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "text/html")
	return client.Do(request)
}

func adminHTTPClient() (*http.Client, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	loginURL := suite.baseURL + "/server/auth/login?admin=1"
	page, err := getHTML(client, loginURL)
	if err != nil {
		return nil, fmt.Errorf("load administrator sign-in page: %w", err)
	}
	contents, err := io.ReadAll(page.Body)
	_ = page.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("read administrator sign-in page: %w", err)
	}
	csrf := csrfFromHTML(contents)
	if csrf == "" {
		return nil, fmt.Errorf("administrator sign-in page omitted its CSRF token")
	}
	form := url.Values{
		"csrf_token": {csrf},
		"username":   {adminUsername},
		"password":   {suite.adminPassword},
	}
	response, err := client.PostForm(loginURL, form)
	if err != nil {
		return nil, fmt.Errorf("sign in as E2E administrator: %w", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.Contains(response.Request.URL.Path, "/server/"+suite.adminPath) {
		return nil, fmt.Errorf("administrator sign-in did not reach the dashboard")
	}
	return client, nil
}
