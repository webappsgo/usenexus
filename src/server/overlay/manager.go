package overlay

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cretz/bine/control"
	"github.com/pires/go-proxyproto"
	"github.com/webappsgo/usenexus/src/config"
)

type Status struct {
	Enabled        bool
	Running        bool
	State          string
	Hostname       string
	Provider       string
	BinaryPath     string
	BinaryVersion  string
	UptimeSeconds  int64
	CircuitsActive int
	SAMAddress     string
}

type Manager struct {
	mu             sync.RWMutex
	logger         *slog.Logger
	config         config.ServerConfig
	configDir      string
	dataDir        string
	logDir         string
	handler        http.Handler
	tor, i2p       Status
	children       []*exec.Cmd
	childDone      map[*exec.Cmd]chan struct{}
	servers        []*http.Server
	torBackend     net.Listener
	i2pBackend     net.Listener
	cancel         context.CancelFunc
	runCtx         context.Context
	i2pCancel      context.CancelFunc
	torCancel      context.CancelFunc
	closing        bool
	i2pLifecycleMu sync.Mutex
	torLifecycleMu sync.Mutex
	i2pWG          sync.WaitGroup
	torWG          sync.WaitGroup
	vanityMu       sync.Mutex
	vanityCancel   context.CancelFunc
	vanityProgress VanityProgress
	vanityStarted  time.Time
	i2pStarted     time.Time
	torStarted     time.Time
	vanityWG       sync.WaitGroup
	workers        sync.WaitGroup
	wg             sync.WaitGroup
}

func New(logger *slog.Logger, cfg config.ServerConfig) *Manager {
	return &Manager{logger: logger, config: cfg, tor: Status{State: "disabled"}, i2p: Status{State: "disabled", Provider: "none"}, childDone: make(map[*exec.Cmd]chan struct{})}
}

func (m *Manager) Snapshot() (Status, Status) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	tor := m.tor
	if !m.torStarted.IsZero() && tor.Running {
		tor.UptimeSeconds = int64(time.Since(m.torStarted).Seconds())
	}
	i2p := m.i2p
	if !m.i2pStarted.IsZero() && i2p.Running {
		i2p.UptimeSeconds = int64(time.Since(m.i2pStarted).Seconds())
	}
	return tor, i2p
}

func (m *Manager) Start(ctx context.Context, configDir, dataDir, logDir string, handler http.Handler) error {
	m.torLifecycleMu.Lock()
	defer m.torLifecycleMu.Unlock()
	m.i2pLifecycleMu.Lock()
	defer m.i2pLifecycleMu.Unlock()
	if configDir == "" || dataDir == "" || handler == nil {
		return errors.New("overlay manager requires config and data directories and an HTTP handler")
	}
	m.mu.Lock()
	if m.cancel != nil {
		m.mu.Unlock()
		return errors.New("overlay manager already started")
	}
	m.configDir, m.dataDir, m.logDir, m.handler = configDir, dataDir, logDir, handler
	runCtx, cancel := context.WithCancel(ctx)
	torCtx, torCancel := context.WithCancel(runCtx)
	i2pCtx, i2pCancel := context.WithCancel(runCtx)
	m.cancel = cancel
	m.runCtx = runCtx
	m.torCancel = torCancel
	m.i2pCancel = i2pCancel
	m.mu.Unlock()
	m.workers.Add(2)
	m.torWG.Add(1)
	m.i2pWG.Add(1)
	go func() { defer m.workers.Done(); defer m.torWG.Done(); m.startTor(torCtx) }()
	go func() { defer m.workers.Done(); defer m.i2pWG.Done(); m.startI2P(i2pCtx) }()
	return nil
}

// ReconfigureTor restarts the managed Tor process with validated settings.
func (m *Manager) ReconfigureTor(cfg config.TorConfig) error {
	m.torLifecycleMu.Lock()
	defer m.torLifecycleMu.Unlock()
	runCtx, _, _, err := m.stopTorLocked()
	if err != nil {
		return err
	}
	return m.startTorLocked(runCtx, cfg)
}

func (m *Manager) stopTorLocked() (context.Context, string, bool, error) {
	m.mu.Lock()
	if m.closing {
		m.mu.Unlock()
		return nil, "", false, errors.New("overlay manager is shutting down")
	}
	runCtx, dataDir, cancel, backend := m.runCtx, m.dataDir, m.torCancel, m.torBackend
	m.torCancel = nil
	m.torBackend = nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if backend != nil {
		_ = backend.Close()
	}
	if runCtx != nil {
		m.torWG.Wait()
	}
	return runCtx, dataDir, runCtx != nil, nil
}

func (m *Manager) startTorLocked(runCtx context.Context, cfg config.TorConfig) error {
	m.mu.Lock()
	if m.closing || runCtx != nil && runCtx.Err() != nil {
		m.mu.Unlock()
		return errors.New("overlay manager is shutting down")
	}
	m.config.Tor = cfg
	if runCtx == nil {
		m.mu.Unlock()
		m.setTor(Status{State: "starting"})
		return nil
	}
	torCtx, cancel := context.WithCancel(runCtx)
	m.torCancel = cancel
	m.workers.Add(1)
	m.torWG.Add(1)
	m.mu.Unlock()
	m.setTor(Status{State: "restarting"})
	go func() {
		defer m.workers.Done()
		defer m.torWG.Done()
		m.startTor(torCtx)
	}()
	return nil
}

// RegenerateTorAddress removes the current hidden-service keys and restarts Tor.
func (m *Manager) RegenerateTorAddress() error {
	m.torLifecycleMu.Lock()
	defer m.torLifecycleMu.Unlock()
	runCtx, dataDir, _, err := m.stopTorLocked()
	if err != nil {
		return err
	}
	if dataDir == "" {
		return errors.New("the Tor data directory is unavailable")
	}
	if err := os.RemoveAll(filepath.Join(dataDir, "tor", "site")); err != nil {
		return fmt.Errorf("remove Tor hidden-service keys: %w", err)
	}
	m.mu.RLock()
	cfg := m.config.Tor
	m.mu.RUnlock()
	return m.startTorLocked(runCtx, cfg)
}

// ApplyTorCandidate activates one validated saved vanity or imported onion key set.
func (m *Manager) ApplyTorCandidate(address string) error {
	if !validOnion(address) || strings.ContainsAny(address, `/\\`) {
		return errors.New("the Tor candidate address is invalid")
	}
	m.torLifecycleMu.Lock()
	defer m.torLifecycleMu.Unlock()
	m.mu.RLock()
	dataDir := m.dataDir
	cfg := m.config.Tor
	m.mu.RUnlock()
	if dataDir == "" {
		return errors.New("the Tor data directory is unavailable")
	}
	parent := filepath.Join(dataDir, "tor")
	candidate := filepath.Join(parent, "vanity", address)
	material, err := readTorKeyMaterial(candidate)
	if err != nil || material.Address != address {
		return errors.New("the Tor candidate keys are invalid")
	}
	runCtx, _, started, err := m.stopTorLocked()
	if err != nil {
		return err
	}
	site := filepath.Join(parent, "site")
	backup := filepath.Join(parent, fmt.Sprintf(".site-previous-%d", time.Now().UnixNano()))
	hadPrevious := true
	if err := os.Rename(site, backup); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			hadPrevious = false
		} else {
			return fmt.Errorf("move current Tor keys aside: %w", err)
		}
	}
	if err := os.Rename(candidate, site); err != nil {
		if hadPrevious {
			_ = os.Rename(backup, site)
		}
		return fmt.Errorf("activate Tor candidate keys: %w", err)
	}
	if err := m.startTorLocked(runCtx, cfg); err != nil {
		_ = os.RemoveAll(site)
		if hadPrevious {
			_ = os.Rename(backup, site)
			_ = m.startTorLocked(runCtx, cfg)
		}
		return err
	}
	if !started {
		if hadPrevious {
			_ = os.RemoveAll(backup)
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(runCtx, time.Duration(cfg.BootstrapTimeout+30)*time.Second)
	defer cancel()
	for {
		status, _ := m.Snapshot()
		if status.Running {
			if status.Hostname != address {
				return m.restoreTorSite(runCtx, cfg, site, backup, candidate, hadPrevious, errors.New("the Tor hostname does not match the candidate"))
			}
			if hadPrevious {
				_ = os.RemoveAll(backup)
			}
			return nil
		}
		if status.State == "unavailable" || status.State == "disabled" {
			return m.restoreTorSite(runCtx, cfg, site, backup, candidate, hadPrevious, errors.New("the Tor service could not activate the candidate address"))
		}
		select {
		case <-ctx.Done():
			return m.restoreTorSite(runCtx, cfg, site, backup, candidate, hadPrevious, errors.New("the Tor service did not confirm the candidate address before the bootstrap timeout"))
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func (m *Manager) restoreTorSite(runCtx context.Context, cfg config.TorConfig, site, backup, candidate string, hadPrevious bool, cause error) error {
	_, _, _, stopErr := m.stopTorLocked()
	if err := os.Rename(site, candidate); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w; preserve rejected candidate keys: %v", cause, err)
	}
	if hadPrevious {
		if err := os.Rename(backup, site); err != nil {
			return fmt.Errorf("%w; restore previous Tor keys: %v", cause, err)
		}
		if startErr := m.startTorLocked(runCtx, cfg); startErr != nil {
			return fmt.Errorf("%w; restart Tor with previous keys: %v", cause, startErr)
		}
	}
	if stopErr != nil {
		return fmt.Errorf("%w; stop failed Tor process: %v", cause, stopErr)
	}
	return cause
}

// ReconfigureI2P replaces the active I2P session and applies the requested enabled state.
func (m *Manager) ReconfigureI2P(cfg config.I2PConfig) error {
	m.i2pLifecycleMu.Lock()
	defer m.i2pLifecycleMu.Unlock()

	m.mu.Lock()
	if m.closing {
		m.mu.Unlock()
		return errors.New("overlay manager is shutting down")
	}
	runCtx := m.runCtx
	previousCancel := m.i2pCancel
	backend := m.i2pBackend
	m.i2pCancel = nil
	m.i2pBackend = nil
	started := runCtx != nil
	m.mu.Unlock()

	if previousCancel != nil {
		previousCancel()
	}
	if backend != nil {
		_ = backend.Close()
	}
	if started {
		m.i2pWG.Wait()
	}
	m.mu.Lock()
	m.config.I2P = cfg
	m.mu.Unlock()
	if !cfg.Enabled {
		m.setI2P(Status{State: "disabled", Provider: "none"})
		return nil
	}
	if !started {
		m.setI2P(Status{Enabled: true, State: "starting", Provider: "none"})
		return nil
	}

	i2pCtx, cancel := context.WithCancel(runCtx)
	m.mu.Lock()
	if m.closing || runCtx.Err() != nil {
		m.mu.Unlock()
		cancel()
		return errors.New("overlay manager is shutting down")
	}
	m.i2pCancel = cancel
	m.workers.Add(1)
	m.i2pWG.Add(1)
	m.mu.Unlock()
	go func() {
		defer m.workers.Done()
		defer m.i2pWG.Done()
		m.startI2P(i2pCtx)
	}()
	return nil
}

func (m *Manager) Close() error {
	m.torLifecycleMu.Lock()
	defer m.torLifecycleMu.Unlock()
	m.i2pLifecycleMu.Lock()
	defer m.i2pLifecycleMu.Unlock()
	m.mu.Lock()
	m.closing = true
	cancel := m.cancel
	m.mu.Unlock()
	m.CancelTorVanity()
	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() {
		m.workers.Wait()
		m.mu.RLock()
		servers := append([]*http.Server(nil), m.servers...)
		children := append([]*exec.Cmd(nil), m.children...)
		m.mu.RUnlock()
		for _, server := range servers {
			_ = server.Close()
		}
		for _, child := range children {
			m.terminateChild(child)
		}
		m.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		return errors.New("overlay shutdown timed out")
	}
	return nil
}

func (m *Manager) setTor(status Status) {
	m.mu.Lock()
	if status.Running {
		if m.torStarted.IsZero() || !m.tor.Running {
			m.torStarted = time.Now()
		}
	} else {
		m.torStarted = time.Time{}
	}
	m.tor = status
	m.mu.Unlock()
}
func (m *Manager) setI2P(status Status) {
	m.mu.Lock()
	if status.Running {
		if m.i2pStarted.IsZero() || !m.i2p.Running {
			m.i2pStarted = time.Now()
		}
	} else {
		m.i2pStarted = time.Time{}
	}
	m.i2p = status
	m.mu.Unlock()
}

// RegenerateI2PAddress replaces the persisted destination key and restarts the provider.
func (m *Manager) RegenerateI2PAddress(cfg config.I2PConfig) error {
	m.i2pLifecycleMu.Lock()
	defer m.i2pLifecycleMu.Unlock()
	m.mu.Lock()
	if m.closing {
		m.mu.Unlock()
		return errors.New("overlay manager is shutting down")
	}
	runCtx, dataDir, cancel, backend := m.runCtx, m.dataDir, m.i2pCancel, m.i2pBackend
	m.i2pCancel, m.i2pBackend = nil, nil
	started := runCtx != nil
	m.mu.Unlock()
	if dataDir == "" {
		return errors.New("I2P data directory is unavailable")
	}
	if cancel != nil {
		cancel()
	}
	if backend != nil {
		_ = backend.Close()
	}
	if started {
		m.i2pWG.Wait()
	}
	if err := os.RemoveAll(filepath.Join(dataDir, "i2p", "site")); err != nil {
		return fmt.Errorf("remove I2P destination keys: %w", err)
	}
	m.mu.Lock()
	m.config.I2P = cfg
	m.mu.Unlock()
	if !cfg.Enabled {
		m.setI2P(Status{State: "disabled", Provider: "none"})
		return nil
	}
	if !started {
		m.setI2P(Status{Enabled: true, State: "starting", Provider: "none"})
		return nil
	}
	i2pCtx, nextCancel := context.WithCancel(runCtx)
	m.mu.Lock()
	if m.closing || runCtx.Err() != nil {
		m.mu.Unlock()
		nextCancel()
		return errors.New("overlay manager is shutting down")
	}
	m.i2pCancel = nextCancel
	m.workers.Add(1)
	m.i2pWG.Add(1)
	m.mu.Unlock()
	m.setI2P(Status{Enabled: true, State: "restarting", Provider: "none"})
	go func() { defer m.workers.Done(); defer m.i2pWG.Done(); m.startI2P(i2pCtx) }()
	return nil
}

func (m *Manager) startTor(ctx context.Context) {
	delay := 5 * time.Second
	for {
		m.startTorAttempt(ctx)
		if ctx.Err() != nil {
			return
		}
		status, _ := m.Snapshot()
		if !status.Enabled {
			return
		}
		m.logWarn("Tor restart failed; retrying", "delay", delay)
		if !waitOverlayRetry(ctx, delay) {
			return
		}
		delay = nextOverlayRetry(delay)
	}
}

func (m *Manager) startTorAttempt(ctx context.Context) {
	m.mu.RLock()
	cfg := m.config.Tor
	m.mu.RUnlock()
	locations := []string{"/usr/bin/tor", "/usr/sbin/tor", "/usr/local/bin/tor", "/opt/homebrew/bin/tor"}
	if programFiles := os.Getenv("ProgramFiles"); programFiles != "" {
		locations = append(locations, filepath.Join(programFiles, "Tor", "tor.exe"))
	}
	binary, err := resolveBinary(cfg.Binary, "tor", locations...)
	if err != nil {
		m.setTor(Status{State: "disabled"})
		m.logInfo("Tor is not installed; hidden service is disabled", "error", err)
		return
	}
	version := torBinaryVersion(ctx, binary)
	m.setTor(Status{Enabled: true, State: "starting", BinaryPath: binary, BinaryVersion: version})
	confDir, dataDir := filepath.Join(m.configDir, "tor"), filepath.Join(m.dataDir, "tor")
	hsDir := filepath.Join(dataDir, "site")
	for _, path := range []string{confDir, dataDir, hsDir} {
		if err = privateDir(path); err != nil {
			m.setTor(Status{Enabled: true, State: "unavailable"})
			m.logWarn("Tor directories are unavailable", "error", err)
			return
		}
	}
	m.mu.Lock()
	backend := m.torBackend
	serveBackend := backend == nil
	if serveBackend {
		backend, err = listenLoopback()
		if err == nil {
			m.torBackend = backend
		}
	}
	m.mu.Unlock()
	if err != nil {
		m.setTor(Status{Enabled: true, State: "unavailable"})
		m.logWarn("Tor backend listener failed", "error", err)
		return
	}
	if serveBackend {
		m.serveBackend(backend, "tor")
	}
	torrcPath := filepath.Join(confDir, "torrc")
	if err = os.MkdirAll(m.logDir, 0750); err == nil {
		err = ensurePrivateFile(filepath.Join(m.logDir, "tor.log"))
	}
	if err != nil {
		m.setTor(Status{Enabled: true, State: "unavailable"})
		m.logWarn("Tor log file is unavailable", "error", err)
		return
	}
	if err = privateFile(torrcPath, []byte(renderTorConfig(dataDir, hsDir, filepath.Join(m.logDir, "tor.log"), backend.Addr().(*net.TCPAddr).Port, cfg))); err != nil {
		m.setTor(Status{Enabled: true, State: "unavailable"})
		m.logWarn("Tor configuration write failed", "error", err)
		return
	}
	controlFile := filepath.Join(dataDir, "control_port")
	_ = os.Remove(controlFile)
	cmd := exec.Command(binary, "-f", torrcPath)
	cmd.Dir = m.logDir
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err = cmd.Start(); err != nil {
		m.setTor(Status{Enabled: true, State: "unavailable"})
		m.logWarn("Tor process failed to start", "error", err)
		return
	}
	childDone := m.trackChild(cmd)
	controlAddr, err := waitControlPort(ctx, childDone, controlFile, time.Duration(cfg.StartupTimeout)*time.Second)
	if err != nil {
		m.failTor(cmd, childDone, err)
		return
	}
	ctrl, err := dialTorControl(ctx, controlAddr)
	if err != nil {
		m.failTor(cmd, childDone, err)
		return
	}
	events := make(chan control.Event, 64)
	if err = ctrl.AddEventListener(events, control.EventCodeStatusClient); err == nil {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-events:
				}
			}
		}()
		go func() { _ = ctrl.HandleEvents(ctx) }()
		_, err = ctrl.SendRequest("SETCONF DisableNetwork=0")
	}
	if err != nil {
		_ = ctrl.Close()
		m.failTor(cmd, childDone, err)
		return
	}
	deadline := time.NewTimer(time.Duration(cfg.BootstrapTimeout) * time.Second)
	defer deadline.Stop()
	for {
		select {
		case <-childDone:
			_ = ctrl.Close()
			m.failTor(cmd, childDone, errors.New("tor exited during bootstrap"))
			return
		default:
		}
		hostname, readErr := os.ReadFile(filepath.Join(hsDir, "hostname"))
		if readErr == nil && validOnion(strings.TrimSpace(string(hostname))) && torBootstrapped(ctrl) {
			address := strings.TrimSpace(string(hostname))
			current, _ := m.Snapshot()
			current.Enabled, current.Running, current.State, current.Hostname = true, true, "healthy", address
			m.setTor(current)
			m.logInfo("Tor hidden service is serving", "hostname", address)
			m.monitorTor(ctx, cmd, childDone, ctrl)
			return
		}
		select {
		case <-ctx.Done():
			_, _ = ctrl.SendRequest("SIGNAL SHUTDOWN")
			_ = ctrl.Close()
			m.terminateChild(cmd)
			return
		case <-deadline.C:
			_ = ctrl.Close()
			m.failTor(cmd, childDone, errors.New("tor bootstrap timed out"))
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func (m *Manager) monitorTor(ctx context.Context, cmd *exec.Cmd, childDone <-chan struct{}, ctrl *control.Conn) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			_, _ = ctrl.SendRequest("SIGNAL SHUTDOWN")
			_ = ctrl.Close()
			m.terminateChild(cmd)
			return
		case <-childDone:
			m.setTor(Status{Enabled: true, State: "unavailable"})
			m.logWarn("Tor process became unavailable")
			_ = ctrl.Close()
			return
		case <-ticker.C:
			if !torBootstrapped(ctrl) {
				m.setTor(Status{Enabled: true, State: "unavailable"})
				m.logWarn("Tor process became unavailable")
				_ = ctrl.Close()
				m.terminateChild(cmd)
				return
			}
			current, _ := m.Snapshot()
			current.UptimeSeconds += 15
			if circuits, err := ctrl.SendRequest("GETINFO circuit-status"); err == nil {
				current.CircuitsActive = torCircuitCount(circuits)
			}
			m.setTor(current)
		}
	}
}

func torBinaryVersion(parent context.Context, binary string) string {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, binary, "--version").CombinedOutput()
	if err != nil {
		return ""
	}
	match := regexp.MustCompile(`Tor version ([^\s]+)`).FindStringSubmatch(string(output))
	if len(match) != 2 {
		return ""
	}
	return match[1]
}

func torCircuitCount(response *control.Response) int {
	if response == nil {
		return 0
	}
	count := 0
	for _, data := range response.Data {
		for _, line := range strings.Split(data, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if _, err := strconv.ParseUint(fields[0], 10, 64); err == nil {
					count++
				}
			}
		}
	}
	return count
}

func nextOverlayRetry(delay time.Duration) time.Duration {
	const maximum = 5 * time.Minute
	if delay <= 0 {
		return 5 * time.Second
	}
	if delay >= maximum/2 {
		return maximum
	}
	return delay * 2
}

func waitOverlayRetry(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
func torBootstrapped(ctrl *control.Conn) bool {
	response, err := ctrl.SendRequest("GETINFO status/bootstrap-phase")
	if err != nil || response == nil {
		return false
	}
	return strings.Contains(strings.Join(response.DataWithReply(), " "), "PROGRESS=100")
}
func (m *Manager) failTor(cmd *exec.Cmd, childDone <-chan struct{}, err error) {
	m.setTor(Status{Enabled: true, State: "unavailable"})
	m.logWarn("Tor hidden service is unavailable", "error", err)
	m.terminateChild(cmd)
}

func renderTorConfig(dataDir, hsDir, logPath string, backendPort int, cfg config.TorConfig) string {
	socks := "SocksPort 0"
	if cfg.UseNetwork || cfg.AllowUserPreference {
		socks = "SocksPort 127.0.0.1:auto\nSocksPolicy accept 127.0.0.1"
	}
	safe := "SafeLogging 1"
	if !cfg.SafeLogging {
		safe = "SafeLogging 0"
	}
	var accounting string
	if cfg.MaxMonthlyBandwidth != "" && cfg.MaxMonthlyBandwidth != "unlimited" {
		accounting = fmt.Sprintf("AccountingStart month 1 00:00\nAccountingMax %s\n", cfg.MaxMonthlyBandwidth)
	}
	closeOnLimit := 0
	if cfg.CloseCircuitOnStreamLimit {
		closeOnLimit = 1
	}
	return fmt.Sprintf("DataDirectory %s\nControlPort 127.0.0.1:auto\nControlPortWriteToFile %s\nCookieAuthentication 1\nDisableNetwork 1\n__OwningControllerProcess %d\nLog notice file %s\n%s\n%s\nORPort 0\nExitRelay 0\nExitPolicy reject *:*\nPublishServerDescriptor 0\nDirPort 0\nLearnCircuitBuildTimeout 0\nCircuitBuildTimeout %d\nMaxCircuitDirtiness 600\nBandwidthRate %s\nBandwidthBurst %s\n%sHiddenServiceSingleHopMode 0\nFetchDirInfoEarly 1\nFetchDirInfoExtraEarly 1\nDisableDebuggerAttachment 1\nHiddenServiceDir %s\nHiddenServiceVersion 3\nHiddenServicePort %d 127.0.0.1:%d\nHiddenServiceExportCircuitID haproxy\nHiddenServiceNumIntroductionPoints %d\nHiddenServiceMaxStreams %d\nHiddenServiceMaxStreamsCloseCircuit %d\nMaxClientCircuitsPending %d\nVanguardsLiteEnabled 1\n", torPath(dataDir), torPath(filepath.Join(dataDir, "control_port")), os.Getpid(), filepath.Base(logPath), safe, socks, cfg.CircuitTimeout, cfg.BandwidthRate, cfg.BandwidthBurst, accounting, torPath(hsDir), cfg.VirtualPort, backendPort, cfg.NumIntroPoints, cfg.MaxStreamsPerCircuit, closeOnLimit, cfg.MaxCircuits)
}

func torPath(value string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value) + `"`
}

var torControlPortRE = regexp.MustCompile(`^PORT=(127\.0\.0\.1:[1-9][0-9]{0,4})\n$`)

func waitControlPort(ctx context.Context, childDone <-chan struct{}, path string, timeout time.Duration) (string, error) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-childDone:
			return "", errors.New("tor exited before opening the control port")
		default:
		}
		if content, err := os.ReadFile(path); err == nil {
			if match := torControlPortRE.FindSubmatch(content); match != nil {
				address := string(match[1])
				_, portText, _ := net.SplitHostPort(address)
				port, parseErr := strconv.Atoi(portText)
				if parseErr == nil && port > 0 && port <= 65535 {
					return address, nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-childDone:
			return "", errors.New("tor exited before opening the control port")
		case <-deadline.C:
			return "", errors.New("tor control port did not become ready")
		case <-tick.C:
		}
	}
}
func dialTorControl(ctx context.Context, address string) (*control.Conn, error) {
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	ctrl := control.NewConn(textproto.NewConn(conn))
	if err = ctrl.Authenticate(""); err != nil {
		_ = ctrl.Close()
		return nil, err
	}
	return ctrl, nil
}
func validOnion(value string) bool {
	return strings.HasSuffix(value, ".onion") && len(strings.TrimSuffix(value, ".onion")) == 56
}

func (m *Manager) startI2P(ctx context.Context) {
	delay := 5 * time.Second
	for {
		m.startI2PAttempt(ctx)
		if ctx.Err() != nil {
			return
		}
		_, status := m.Snapshot()
		if !status.Enabled {
			return
		}
		m.logWarn("I2P restart failed; retrying", "delay", delay)
		if !waitOverlayRetry(ctx, delay) {
			return
		}
		delay = nextOverlayRetry(delay)
	}
}

func (m *Manager) startI2PAttempt(ctx context.Context) {
	m.mu.RLock()
	cfg := m.config.I2P
	m.mu.RUnlock()
	if !cfg.Enabled {
		return
	}
	binary, err := resolveBinary(cfg.Binary, "i2pd", "/usr/bin/i2pd", "/usr/local/bin/i2pd")
	provider := "i2pd"
	if err != nil {
		provider = "sam"
		if !probeSAM(cfg.SAMAddress) {
			m.setI2P(Status{State: "no_provider", Provider: "none"})
			m.logWarn("I2P enabled but no provider is available")
			return
		}
	}
	m.setI2P(Status{Enabled: true, State: "starting", Provider: provider})
	dataDir, confDir := filepath.Join(m.dataDir, "i2p"), filepath.Join(m.configDir, "i2p")
	siteDir := filepath.Join(dataDir, "site")
	for _, path := range []string{dataDir, confDir, siteDir} {
		if err = privateDir(path); err != nil {
			m.setI2P(Status{Enabled: true, State: "error", Provider: provider})
			m.logWarn("I2P directories are unavailable", "error", err)
			return
		}
	}
	m.mu.Lock()
	backend := m.i2pBackend
	serveBackend := backend == nil
	if serveBackend {
		backend, err = listenLoopback()
		if err == nil {
			m.i2pBackend = backend
		}
	}
	m.mu.Unlock()
	if err != nil {
		m.setI2P(Status{Enabled: true, State: "error", Provider: provider})
		return
	}
	if serveBackend {
		m.serveBackend(backend, "i2p")
	}
	samAddress := cfg.SAMAddress
	var managedChildDone <-chan struct{}
	if provider == "i2pd" {
		samAddress, err = m.startI2PD(ctx, binary, confDir, dataDir)
		if err != nil {
			m.setI2P(Status{Enabled: true, State: "error", Provider: provider})
			m.logWarn("managed i2pd failed to start", "error", err)
			return
		}
		managedChildDone = m.managedChildDone(binary)
		if managedChildDone == nil {
			m.setI2P(Status{Enabled: true, State: "error", Provider: provider})
			m.logWarn("managed i2pd exited before the SAM session started")
			return
		}
	}
	m.setI2P(Status{Enabled: true, State: "building", Provider: provider})
	var sessionControl, sessionForward net.Conn
	hostname, err := startSAMEepsite(ctx, samAddress, filepath.Join(siteDir, "site-keys.dat"), backend.Addr().(*net.TCPAddr).Port, cfg, func(controlConn, forwardConn net.Conn) {
		sessionControl, sessionForward = controlConn, forwardConn
	})
	if err != nil {
		if provider == "i2pd" {
			m.stopManagedI2PD(binary)
		}
		m.setI2P(Status{Enabled: true, State: "error", Provider: provider})
		m.logWarn("I2P eepsite is unavailable", "error", err)
		return
	}
	m.setI2P(Status{Enabled: true, Running: true, State: "running", Provider: provider, Hostname: hostname, BinaryPath: binary, SAMAddress: samAddress})
	controlLost := watchSAMConnection(ctx, sessionControl)
	forwardLost := watchSAMConnection(ctx, sessionForward)
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	probeFailures := 0
	for {
		select {
		case <-ctx.Done():
			_ = sessionForward.Close()
			_ = sessionControl.Close()
			return
		case <-managedChildDone:
			m.setI2P(Status{Enabled: true, State: "error", Provider: provider})
			m.logWarn("managed i2pd process exited")
		case <-controlLost:
			m.setI2P(Status{Enabled: true, State: "error", Provider: provider})
			m.logWarn("I2P session control connection closed")
		case <-forwardLost:
			m.setI2P(Status{Enabled: true, State: "error", Provider: provider})
			m.logWarn("I2P stream forward connection closed")
		case <-ticker.C:
			if probeSAM(samAddress) {
				probeFailures = 0
				continue
			}
			probeFailures++
			if probeFailures < 3 {
				continue
			}
			m.setI2P(Status{Enabled: true, State: "error", Provider: provider})
			m.logWarn("I2P provider did not answer three consecutive SAM probes")
		}
		break
	}
	_ = sessionForward.Close()
	_ = sessionControl.Close()
	if provider == "i2pd" {
		m.stopManagedI2PD(binary)
	}
}

func (m *Manager) stopManagedI2PD(binary string) {
	m.mu.RLock()
	var activeChild *exec.Cmd
	for index := len(m.children) - 1; index >= 0; index-- {
		child := m.children[index]
		if child == nil || len(child.Args) == 0 || child.Args[0] != binary {
			continue
		}
		select {
		case <-m.childDone[child]:
			continue
		default:
			activeChild = child
		}
		break
	}
	m.mu.RUnlock()
	m.terminateChild(activeChild)
}

func (m *Manager) managedChildDone(binary string) <-chan struct{} {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for index := len(m.children) - 1; index >= 0; index-- {
		child := m.children[index]
		if child == nil || len(child.Args) == 0 || child.Args[0] != binary {
			continue
		}
		done := m.childDone[child]
		select {
		case <-done:
			continue
		default:
			return done
		}
	}
	return nil
}

func (m *Manager) startI2PD(ctx context.Context, binary, confDir, dataDir string) (string, error) {
	probe, err := listenLoopback()
	if err != nil {
		return "", err
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	confPath := filepath.Join(confDir, "i2pd.conf")
	logPath := filepath.Join(m.logDir, "i2pd.log")
	if err = os.MkdirAll(m.logDir, 0750); err == nil {
		err = ensurePrivateFile(logPath)
	}
	if err != nil {
		return "", err
	}
	conf := fmt.Sprintf("daemon = false\nipv4 = true\nipv6 = false\nnotransit = true\nfloodfill = false\nlog = file\nlogfile = %s\nloglevel = warn\n[http]\nenabled = false\n[httpproxy]\nenabled = false\n[socksproxy]\nenabled = false\n[sam]\nenabled = true\naddress = 127.0.0.1\nport = %d\n[bob]\nenabled = false\n[i2cp]\nenabled = false\n[i2pcontrol]\nenabled = false\n[upnp]\nenabled = false\n", logPath, port)
	if err = privateFile(confPath, []byte(conf)); err != nil {
		return "", err
	}
	tunconf := filepath.Join(confDir, "tunnels.conf")
	if err = privateFile(tunconf, nil); err != nil {
		return "", err
	}
	tunDir := filepath.Join(confDir, "tunnels.d")
	if err = privateDir(tunDir); err != nil {
		return "", err
	}
	cmd := exec.Command(binary, "--conf", confPath, "--tunconf", tunconf, "--tunnelsdir", tunDir, "--datadir", dataDir, "--pidfile", filepath.Join(dataDir, "i2pd.pid"))
	applyParentDeathSignal(cmd)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err = cmd.Start(); err != nil {
		return "", err
	}
	childDone := m.trackChild(cmd)
	address := net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
	deadline := time.NewTimer(60 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		if probeSAM(address) {
			return address, nil
		}
		select {
		case <-childDone:
			return "", errors.New("i2pd exited before SAM was ready")
		case <-ctx.Done():
			m.terminateChild(cmd)
			return "", ctx.Err()
		case <-deadline.C:
			m.terminateChild(cmd)
			return "", errors.New("i2pd SAM port did not become ready")
		case <-ticker.C:
		}
	}
}

func listenLoopback() (net.Listener, error) {
	for attempt := 0; attempt < 1000; attempt++ {
		offset, err := rand.Int(rand.Reader, big.NewInt(1000))
		if err != nil {
			return nil, err
		}
		port := 64000 + int(offset.Int64())
		listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err == nil {
			return listener, nil
		}
	}
	return nil, errors.New("no unused loopback port in 64000-64999")
}

func startSAMEepsite(ctx context.Context, address, keyPath string, backendPort int, cfg config.I2PConfig, onSession func(net.Conn, net.Conn)) (string, error) {
	controlConn, reader, err := samDial(ctx, address)
	if err != nil {
		return "", err
	}
	key, err := os.ReadFile(keyPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = controlConn.Close()
		return "", fmt.Errorf("read I2P key file %s: %w", keyPath, err)
	}
	if len(key) == 0 {
		reply, cmdErr := samCommand(controlConn, reader, 10*time.Second, "DEST GENERATE SIGNATURE_TYPE=%d", cfg.SignatureType)
		if cmdErr != nil || reply["RESULT"] != "OK" {
			_ = controlConn.Close()
			if cmdErr != nil {
				return "", cmdErr
			}
			return "", errors.New("SAM DEST GENERATE failed")
		}
		bare := reply["PRIV"]
		if bare == "" {
			_ = controlConn.Close()
			return "", errors.New("SAM DEST GENERATE returned no destination")
		}
		if err = privateFile(keyPath, []byte(bare)); err != nil {
			_ = controlConn.Close()
			return "", err
		}
		key = []byte(bare)
	}
	hostname, err := i2pAddress(string(key))
	if err != nil {
		_ = controlConn.Close()
		return "", fmt.Errorf("invalid I2P key file %s: %w", keyPath, err)
	}
	id := fmt.Sprintf("site-%d", os.Getpid())
	session := fmt.Sprintf("SESSION CREATE STYLE=STREAM ID=%s DESTINATION=%s i2cp.leaseSetEncType=4 inbound.length=%d outbound.length=%d inbound.quantity=%d outbound.quantity=%d", id, string(key), cfg.InboundLength, cfg.OutboundLength, cfg.InboundQuantity, cfg.OutboundQuantity)
	reply, err := samCommand(controlConn, reader, time.Duration(cfg.BootstrapTimeout)*time.Second, session)
	if err != nil || reply["RESULT"] != "OK" {
		_ = controlConn.Close()
		return "", errors.New("SAM SESSION CREATE failed")
	}
	forward, forwardReader, err := samDial(ctx, address)
	if err != nil {
		_ = controlConn.Close()
		return "", err
	}
	reply, err = samCommand(forward, forwardReader, 10*time.Second, "STREAM FORWARD ID=%s PORT=%d HOST=127.0.0.1 SILENT=true", id, backendPort)
	if err != nil || reply["RESULT"] != "OK" {
		_ = forward.Close()
		_ = controlConn.Close()
		return "", errors.New("SAM STREAM FORWARD failed")
	}
	if onSession != nil {
		onSession(controlConn, forward)
	}
	return hostname, nil
}

func samDial(ctx context.Context, address string) (net.Conn, *bufio.Reader, error) {
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, nil, err
	}
	reader := bufio.NewReader(conn)
	reply, err := samCommand(conn, reader, 10*time.Second, "HELLO VERSION MIN=3.1 MAX=3.3")
	if err != nil || reply["RESULT"] != "OK" {
		_ = conn.Close()
		if err == nil {
			err = errors.New("SAM HELLO rejected")
		}
		return nil, nil, err
	}
	return conn, reader, nil
}
func samCommand(conn net.Conn, reader *bufio.Reader, timeout time.Duration, format string, args ...any) (map[string]string, error) {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()
	if _, err := fmt.Fprintf(conn, format+"\n", args...); err != nil {
		return nil, err
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(strings.TrimSpace(line))
	reply := map[string]string{}
	for _, field := range fields {
		if key, value, ok := strings.Cut(field, "="); ok {
			reply[key] = strings.Trim(value, "\"")
		}
	}
	return reply, nil
}
func i2pAddress(priv string) (string, error) {
	raw, err := i2pBase64.DecodeString(priv)
	if err != nil {
		return "", err
	}
	if len(raw) < 387 {
		return "", errors.New("destination key is too short")
	}
	certLen := int(binary.BigEndian.Uint16(raw[385:387]))
	destLen := 387 + certLen
	if destLen > len(raw) {
		return "", errors.New("destination key certificate exceeds key length")
	}
	digest := sha256.Sum256(raw[:destLen])
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest[:])) + ".b32.i2p", nil
}

var i2pBase64 = base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~")

func probeSAM(address string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, reader, err := samDial(ctx, address)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	reply, err := samCommand(conn, reader, 5*time.Second, "QUIT")
	return err == nil && reply["RESULT"] == "OK"
}

func watchSAMConnection(ctx context.Context, conn net.Conn) <-chan struct{} {
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		buffer := make([]byte, 512)
		for {
			if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				return
			}
			_, err := conn.Read(buffer)
			if err == nil {
				continue
			}
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				select {
				case <-ctx.Done():
					return
				default:
					continue
				}
			}
			return
		}
	}()
	return closed
}
func resolveBinary(explicit, name string, locations ...string) (string, error) {
	if explicit != "" {
		info, err := os.Stat(explicit)
		if err != nil {
			return "", fmt.Errorf("configured %s binary unavailable", name)
		}
		if !isExecutableFile(info, explicit, runtime.GOOS) {
			return "", fmt.Errorf("configured %s binary is not executable", name)
		}
		return explicit, nil
	}
	for _, path := range locations {
		if info, err := os.Stat(path); err == nil && isExecutableFile(info, path, runtime.GOOS) {
			return path, nil
		}
	}
	return exec.LookPath(name)
}

func isExecutableFile(info os.FileInfo, path, operatingSystem string) bool {
	if info == nil || info.IsDir() {
		return false
	}
	if operatingSystem == "windows" {
		return strings.EqualFold(filepath.Ext(path), ".exe")
	}
	return info.Mode()&0111 != 0
}
func privateDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("private path is not a directory: %s", path)
	}
	if err = os.Chmod(path, 0700); err != nil {
		return err
	}
	return filepath.WalkDir(path, func(current string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if current == path {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		if info.IsDir() {
			return os.Chmod(current, 0700)
		}
		return os.Chmod(current, 0600)
	})
}
func privateFile(path string, data []byte) (resultErr error) {
	if err := privateDir(filepath.Dir(path)); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	tmp := file.Name()
	defer func() {
		if file != nil {
			if err := file.Close(); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("close private overlay file: %w", err))
			}
		}
		if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove private overlay temporary file: %w", err))
		}
	}()
	if err = file.Chmod(0600); err != nil {
		return err
	}
	if _, err = file.Write(data); err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	file = nil
	return os.Rename(tmp, path)
}
func ensurePrivateFile(path string) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err = file.Chmod(0600); err != nil {
		return errors.Join(err, file.Close())
	}
	return file.Close()
}
func (m *Manager) serveBackend(listener net.Listener, network string) {
	switch network {
	case "tor":
		listener = &proxyproto.Listener{Listener: listener}
	}
	server := &http.Server{Handler: m.handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 1 << 20}
	switch network {
	case "tor":
		server.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
			return WithTorConnection(ctx, conn)
		}
	case "i2p":
		server.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
			return WithI2PConnection(ctx)
		}
	}
	m.mu.Lock()
	m.servers = append(m.servers, server)
	m.mu.Unlock()
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			m.logWarn("overlay backend stopped", "error", err)
		}
	}()
}
func (m *Manager) trackChild(cmd *exec.Cmd) <-chan struct{} {
	done := make(chan struct{})
	m.mu.Lock()
	m.children = append(m.children, cmd)
	m.childDone[cmd] = done
	m.mu.Unlock()
	go func() { _ = cmd.Wait(); close(done) }()
	return done
}
func (m *Manager) terminateChild(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	m.mu.RLock()
	done := m.childDone[cmd]
	m.mu.RUnlock()
	if done == nil {
		return
	}
	select {
	case <-done:
		return
	default:
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
		return
	case <-timer.C:
	}
	_ = cmd.Process.Kill()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
}
func (m *Manager) logInfo(message string, args ...any) {
	if m.logger != nil {
		m.logger.Info(message, args...)
	}
}
func (m *Manager) logWarn(message string, args ...any) {
	if m.logger != nil {
		m.logger.Warn(message, args...)
	}
}
