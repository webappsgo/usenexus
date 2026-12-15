package overlay

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	tored25519 "github.com/cretz/bine/torutil/ed25519"
	"github.com/pires/go-proxyproto"
	"github.com/webappsgo/usenexus/src/config"
)

func TestTorCircuitIDUsesOnlyLow32BitsOfProxySource(t *testing.T) {
	if IsI2PConnection(WithI2PConnection(context.Background())) != true || IsI2PConnection(context.Background()) {
		t.Fatal("I2P connection identity was not isolated in request context")
	}
	client, server := net.Pipe()
	defer func() {
		if err := client.Close(); err != nil {
			t.Errorf("close proxy client pipe: %v", err)
		}
	}()
	defer func() {
		if err := server.Close(); err != nil {
			t.Errorf("close proxy server pipe: %v", err)
		}
	}()
	conn := proxyproto.NewConn(server)
	go func() {
		_, _ = client.Write([]byte("PROXY TCP6 fd00:1234:5678:9abc:def0:1111:2222:abcd 2001:db8::1 1234 80\r\n"))
	}()
	got, ok := TorCircuitIDFromContext(WithTorConnection(context.Background(), conn))
	if !ok || got != "2222abcd" {
		t.Fatalf("Tor circuit identity = %q, %t; want low 32 bits 2222abcd", got, ok)
	}
}

func TestTorKeyMaterialRoundTripAndRejectsMismatches(t *testing.T) {
	keyPair, err := tored25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	material := torKeyMaterial{Secret: []byte(keyPair.PrivateKey()), Public: []byte(keyPair.PublicKey())}
	material.Address = torV3Address(material.Public)
	secret := append(torKeyHeader(torSecretHeader), material.Secret...)
	public := append(torKeyHeader(torPublicHeader), material.Public...)
	address, err := ParseTorKeyMaterial(secret, public, []byte(material.Address+"\n"))
	if err != nil || address != material.Address {
		t.Fatalf("parse Tor keys = %q, %v; want %q", address, err, material.Address)
	}
	badPublic := append([]byte(nil), public...)
	badPublic[len(badPublic)-1] ^= 1
	if _, err := ParseTorKeyMaterial(secret, badPublic, nil); err == nil {
		t.Fatal("mismatched public key was accepted")
	}
	if _, err := ParseTorKeyMaterial(secret, public, []byte(strings.Repeat("a", 56)+".onion")); err == nil {
		t.Fatal("mismatched hostname was accepted")
	}
}

func TestImportAndApplyTorCandidateWithoutRunningManager(t *testing.T) {
	root := t.TempDir()
	manager := New(nil, config.Default().Server)
	manager.dataDir = root
	keyPair, err := tored25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret := append(torKeyHeader(torSecretHeader), []byte(keyPair.PrivateKey())...)
	public := append(torKeyHeader(torPublicHeader), []byte(keyPair.PublicKey())...)
	wantAddress := torV3Address(public[32:])
	address, err := manager.ImportTorKeyCandidate(secret, public, []byte(wantAddress+"\n"))
	if err != nil || address != wantAddress {
		t.Fatalf("import Tor key candidate = %q, %v; want %q", address, err, wantAddress)
	}
	currentPair, err := tored25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	currentMaterial := torKeyMaterial{Address: torV3Address([]byte(currentPair.PublicKey())), Secret: []byte(currentPair.PrivateKey()), Public: []byte(currentPair.PublicKey())}
	site := filepath.Join(root, "tor", "site")
	if err := privateDir(site); err != nil {
		t.Fatal(err)
	}
	if err := writeTorKeyMaterial(site, currentMaterial); err != nil {
		t.Fatal(err)
	}
	if err := manager.ApplyTorCandidate(address); err != nil {
		t.Fatal(err)
	}
	active, err := readTorKeyMaterial(site)
	if err != nil || active.Address != wantAddress {
		t.Fatalf("active Tor key address = %q, %v; want %q", active.Address, err, wantAddress)
	}
	if status := manager.VanityStatus(); status.State != "idle" || len(status.Candidates) != 0 {
		t.Fatalf("vanity status after applying candidate = %+v", status)
	}
	if err := manager.RegenerateTorAddress(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(site); !os.IsNotExist(err) {
		t.Fatalf("regenerated Tor site keys remain: %v", err)
	}
}

func TestOverlayReconfigurationAndRegenerationWithoutProviders(t *testing.T) {
	root := t.TempDir()
	cfg := config.Default().Server
	manager := New(nil, cfg)
	manager.dataDir = root
	if err := manager.ReconfigureTor(cfg.Tor); err != nil {
		t.Fatal(err)
	}
	if tor, _ := manager.Snapshot(); tor.State != "starting" {
		t.Fatalf("Tor state after pre-start reconfiguration = %+v", tor)
	}
	if err := manager.ReconfigureI2P(config.I2PConfig{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if _, i2p := manager.Snapshot(); i2p.State != "disabled" {
		t.Fatalf("I2P state after disable = %+v", i2p)
	}
	if err := manager.ReconfigureI2P(config.I2PConfig{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, i2p := manager.Snapshot(); !i2p.Enabled || i2p.State != "starting" {
		t.Fatalf("I2P state after enable = %+v", i2p)
	}
	site := filepath.Join(root, "i2p", "site")
	if err := os.MkdirAll(site, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(site, "destination"), []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := manager.RegenerateI2PAddress(config.I2PConfig{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(site); !os.IsNotExist(err) {
		t.Fatalf("I2P destination survived regeneration: %v", err)
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	if err := manager.ReconfigureTor(cfg.Tor); err == nil {
		t.Fatal("Tor reconfiguration succeeded after manager shutdown")
	}
	if err := manager.ReconfigureI2P(cfg.I2P); err == nil {
		t.Fatal("I2P reconfiguration succeeded after manager shutdown")
	}
	if err := manager.RegenerateI2PAddress(cfg.I2P); err == nil {
		t.Fatal("I2P regeneration succeeded after manager shutdown")
	}
}

func TestI2PAddressDerivation(t *testing.T) {
	destination := make([]byte, 391)
	binary.BigEndian.PutUint16(destination[385:387], 4)
	key := append(append([]byte(nil), destination...), make([]byte, 64)...)
	address, err := i2pAddress(i2pBase64.EncodeToString(key))
	if err != nil {
		t.Fatalf("derive destination address: %v", err)
	}
	if !strings.HasSuffix(address, ".b32.i2p") || len(strings.TrimSuffix(address, ".b32.i2p")) != 52 {
		t.Fatalf("unexpected I2P address shape: %q", address)
	}
}

func TestRenderTorConfigUsesLoopbackBackendAndDisablesRelay(t *testing.T) {
	settings := config.TorConfig{SafeLogging: true, VirtualPort: 80, NumIntroPoints: 3, MaxStreamsPerCircuit: 100, CloseCircuitOnStreamLimit: true, MaxCircuits: 32, CircuitTimeout: 60, BandwidthRate: "1 MB", BandwidthBurst: "2 MB", MaxMonthlyBandwidth: "100 GB"}
	content := renderTorConfig("/private/data/tor", "/private/data/tor/site", "/private/log/tor.log", 64231, settings)
	for _, required := range []string{"ControlPort 127.0.0.1:auto", "CookieAuthentication 1", "DisableNetwork 1", "ORPort 0", "ExitRelay 0", "ExitPolicy reject *:*", "PublishServerDescriptor 0", "DirPort 0", "LearnCircuitBuildTimeout 0", "CircuitBuildTimeout 60", "MaxCircuitDirtiness 600", "BandwidthRate 1 MB", "BandwidthBurst 2 MB", "AccountingStart month 1 00:00", "AccountingMax 100 GB", "HiddenServiceSingleHopMode 0", "FetchDirInfoEarly 1", "FetchDirInfoExtraEarly 1", "DisableDebuggerAttachment 1", "HiddenServicePort 80 127.0.0.1:64231", "HiddenServiceExportCircuitID haproxy", "HiddenServiceVersion 3", "HiddenServiceMaxStreamsCloseCircuit 1", "Log notice file tor.log"} {
		if !strings.Contains(content, required) {
			t.Errorf("Tor config missing %q", required)
		}
	}
	unlimited := renderTorConfig("/private/data/tor", "/private/data/tor/site", "/private/log/tor.log", 64231, config.TorConfig{MaxMonthlyBandwidth: "unlimited"})
	if strings.Contains(unlimited, "AccountingStart") || strings.Contains(unlimited, "AccountingMax") {
		t.Fatal("unlimited monthly bandwidth generated Tor accounting limits")
	}
	dontClose := renderTorConfig("/private/data/tor", "/private/data/tor/site", "/private/log/tor.log", 64231, config.TorConfig{CloseCircuitOnStreamLimit: false})
	if !strings.Contains(dontClose, "HiddenServiceMaxStreamsCloseCircuit 0") {
		t.Fatal("disabled circuit closing did not use Tor's numeric false value")
	}
}

func TestPrivatePathsAndBinaryResolution(t *testing.T) {
	root := t.TempDir()
	directory := filepath.Join(root, "private")
	if err := os.MkdirAll(filepath.Join(directory, "nested"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "nested", "key"), []byte("secret"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := privateDir(directory); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{directory, filepath.Join(directory, "nested")} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0700 {
			t.Fatalf("private directory mode for %s = %v, %v", path, info, err)
		}
	}
	keyPath := filepath.Join(directory, "nested", "key")
	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("private file mode = %v, %v", info, err)
	}
	if err := privateFile(keyPath, []byte("replacement")); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateFile(filepath.Join(directory, "log")); err != nil {
		t.Fatal(err)
	}
	if err := privateDir(keyPath); err == nil {
		t.Fatal("regular file was accepted as a private directory")
	}
	if err := os.Symlink(directory, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := privateDir(filepath.Join(root, "link")); err == nil {
		t.Fatal("symlink was accepted as a private directory")
	}
	binaryPath := filepath.Join(root, "tor")
	if err := os.WriteFile(binaryPath, []byte("binary"), 0755); err != nil {
		t.Fatal(err)
	}
	binaryInfo, err := os.Stat(binaryPath)
	if err != nil {
		t.Fatal(err)
	}
	if !isExecutableFile(binaryInfo, `C:\Program Files\Tor\tor.exe`, "windows") || isExecutableFile(binaryInfo, `C:\Program Files\Tor\tor.txt`, "windows") {
		t.Fatal("Windows executable detection did not require an .exe file")
	}
	if resolved, err := resolveBinary(binaryPath, "tor"); err != nil || resolved != binaryPath {
		t.Fatalf("explicit binary resolution = %q, %v", resolved, err)
	}
	if _, err := resolveBinary(directory, "tor"); err == nil {
		t.Fatal("directory was accepted as an executable")
	}
	if _, err := resolveBinary(filepath.Join(root, "missing"), "tor"); err == nil {
		t.Fatal("missing configured binary was accepted")
	}
}

func TestTorControlPortWaitAndOnionValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control_port")
	if err := os.WriteFile(path, []byte("PORT=127.0.0.1:9151\n"), 0600); err != nil {
		t.Fatal(err)
	}
	address, err := waitControlPort(context.Background(), make(chan struct{}), path, time.Second)
	if err != nil || address != "127.0.0.1:9151" {
		t.Fatalf("control port = %q, %v", address, err)
	}
	closed := make(chan struct{})
	close(closed)
	if _, err := waitControlPort(context.Background(), closed, filepath.Join(t.TempDir(), "missing"), time.Second); err == nil {
		t.Fatal("closed Tor child did not fail control port wait")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := waitControlPort(ctx, make(chan struct{}), filepath.Join(t.TempDir(), "missing"), time.Second); err == nil {
		t.Fatal("canceled context did not stop control port wait")
	}
	valid := strings.Repeat("a", 56) + ".onion"
	for _, test := range []struct {
		value string
		want  bool
	}{{valid, true}, {strings.Repeat("a", 55) + ".onion", false}, {valid + ".invalid", false}} {
		if got := validOnion(test.value); got != test.want {
			t.Errorf("validOnion(%q) = %t, want %t", test.value, got, test.want)
		}
	}
	if got := torPath(`C:\private\tor"file`); !strings.Contains(got, `\\`) || !strings.Contains(got, `\"`) {
		t.Fatalf("Tor path was not escaped: %q", got)
	}
}

func TestSAMSiteCreationPersistsAndReusesDestination(t *testing.T) {
	root := t.TempDir()
	keyPath := filepath.Join(root, "site", "site-keys.dat")
	key := make([]byte, 455)
	if got := strconv.Itoa(int(binary.BigEndian.Uint16(key[385:387]))); got != "0" {
		t.Fatal("unexpected test certificate length", got)
	}
	encoded := i2pBase64.EncodeToString(key)
	cfg := config.I2PConfig{SignatureType: 7, InboundLength: 3, OutboundLength: 3, InboundQuantity: 5, OutboundQuantity: 5, BootstrapTimeout: 2}
	var previous string
	for attempt := 0; attempt < 2; attempt++ {
		listener, commands, stop := startSAMFixture(t, encoded)
		ctx, cancel := context.WithCancel(context.Background())
		address, err := startSAMEepsite(ctx, listener.Addr().String(), keyPath, 64230, cfg, nil)
		if err != nil {
			cancel()
			stop()
			t.Fatalf("start SAM eepsite: %v", err)
		}
		if attempt == 0 {
			previous = address
		} else if address != previous {
			t.Fatalf("I2P address changed across restart: %q vs %q", address, previous)
		}
		collected := []string{}
		for len(collected) < 5-attempt {
			select {
			case command := <-commands:
				collected = append(collected, command)
			case <-time.After(time.Second):
				cancel()
				stop()
				t.Fatal("SAM fixture did not receive all expected commands")
			}
		}
		joined := strings.Join(collected, "\n")
		if !strings.Contains(joined, "SESSION CREATE STYLE=STREAM") || !strings.Contains(joined, "STREAM FORWARD") || !strings.Contains(joined, "PORT=64230 HOST=127.0.0.1 SILENT=true") {
			t.Fatalf("SAM commands omitted the site session or silent forwarding: %s", joined)
		}
		if strings.Contains(joined, "DEST GENERATE") != (attempt == 0) {
			t.Fatalf("destination generation on attempt %d did not match persisted-key state: %s", attempt, joined)
		}
		if attempt == 0 {
			info, err := os.Stat(keyPath)
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatalf("persisted destination key mode = %v, %v", info, err)
			}
		}
		cancel()
		stop()
	}
}

func TestStartI2PNoProviderDoesNotCreateDirectories(t *testing.T) {
	root := t.TempDir()
	cfg := config.Default().Server
	cfg.I2P.Enabled = true
	cfg.I2P.Binary = filepath.Join(root, "missing-i2pd")
	cfg.I2P.SAMAddress = "127.0.0.1:1"
	manager := New(nil, cfg)
	manager.configDir = filepath.Join(root, "config")
	manager.dataDir = filepath.Join(root, "data")
	manager.logDir = filepath.Join(root, "logs")
	manager.startI2P(context.Background())
	tor, i2p := manager.Snapshot()
	if i2p.State != "no_provider" || i2p.Provider != "none" || tor.State != "disabled" {
		t.Fatalf("no-provider status = %+v, Tor status = %+v", i2p, tor)
	}
	if _, err := os.Stat(filepath.Join(root, "config")); !os.IsNotExist(err) {
		t.Fatalf("no-provider startup created configuration: %v", err)
	}
}

func TestReconfigureI2PChangesLiveActivation(t *testing.T) {
	root := t.TempDir()
	cfg := config.Default().Server
	cfg.Tor.Binary = filepath.Join(root, "missing-tor")
	cfg.I2P.Enabled = false
	cfg.I2P.Binary = filepath.Join(root, "missing-i2pd")
	cfg.I2P.SAMAddress = "127.0.0.1:1"
	manager := New(nil, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := manager.Start(ctx, filepath.Join(root, "config"), filepath.Join(root, "data"), filepath.Join(root, "logs"), http.NotFoundHandler()); err != nil {
		t.Fatal(err)
	}
	if err := manager.ReconfigureI2P(func() config.I2PConfig {
		updated := cfg.I2P
		updated.Enabled = true
		return updated
	}()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, status := manager.Snapshot()
		if status.State == "no_provider" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, enabled := manager.Snapshot()
	if enabled.State != "no_provider" || enabled.Provider != "none" {
		t.Fatalf("enabled I2P without a provider = %+v", enabled)
	}
	updated := cfg.I2P
	updated.Enabled = false
	if err := manager.ReconfigureI2P(updated); err != nil {
		t.Fatal(err)
	}
	_, disabled := manager.Snapshot()
	if disabled.State != "disabled" || disabled.Enabled {
		t.Fatalf("disabled I2P state = %+v", disabled)
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestTorStartupRetriesChildCrashAndReusesBackend(t *testing.T) {
	root := t.TempDir()
	attemptPath := filepath.Join(root, "tor-attempts")
	t.Setenv("USENEXUS_TOR_ATTEMPTS_PATH", attemptPath)
	binaryPath := filepath.Join(root, "tor")
	script := "#!/bin/sh\nprintf x >> \"$USENEXUS_TOR_ATTEMPTS_PATH\"\nexit 1\n"
	if err := os.WriteFile(binaryPath, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default().Server
	cfg.Tor.Binary = binaryPath
	manager := New(nil, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	if err := manager.Start(ctx, filepath.Join(root, "config"), filepath.Join(root, "data"), filepath.Join(root, "logs"), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})); err != nil {
		cancel()
		t.Fatal(err)
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		attempts, err := os.ReadFile(attemptPath)
		if err == nil && len(attempts) >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	attempts, err := os.ReadFile(attemptPath)
	if err != nil || len(attempts) < 2 {
		cancel()
		_ = manager.Close()
		t.Fatalf("Tor child restart attempts = %d, %v; want at least 2", len(attempts), err)
	}
	manager.mu.RLock()
	backend := manager.torBackend
	serverCount := len(manager.servers)
	manager.mu.RUnlock()
	if backend == nil || serverCount != 1 {
		cancel()
		_ = manager.Close()
		t.Fatalf("Tor backend listener = %v, servers = %d; want one persistent backend", backend, serverCount)
	}
	cancel()
	if err := manager.Close(); err != nil {
		t.Fatalf("close overlay manager: %v", err)
	}
}

func TestOverlayRetryBackoffAndCancellation(t *testing.T) {
	for _, test := range []struct {
		current time.Duration
		want    time.Duration
	}{{0, 5 * time.Second}, {5 * time.Second, 10 * time.Second}, {3 * time.Minute, 5 * time.Minute}, {5 * time.Minute, 5 * time.Minute}} {
		if got := nextOverlayRetry(test.current); got != test.want {
			t.Errorf("nextOverlayRetry(%s) = %s, want %s", test.current, got, test.want)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if waitOverlayRetry(ctx, time.Hour) {
		t.Fatal("retry wait continued after cancellation")
	}
}

func startSAMFixture(t *testing.T, privateKey string) (net.Listener, <-chan string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	commands := make(chan string, 10)
	var workers sync.WaitGroup
	var connectionMu sync.Mutex
	connections := make([]net.Conn, 0, 2)
	stop := func() {
		_ = listener.Close()
		connectionMu.Lock()
		for _, connection := range connections {
			_ = connection.Close()
		}
		connectionMu.Unlock()
		workers.Wait()
	}
	workers.Add(1)
	go func() {
		defer workers.Done()
		for {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			connectionMu.Lock()
			connections = append(connections, connection)
			connectionMu.Unlock()
			workers.Add(1)
			go func(conn net.Conn) {
				defer workers.Done()
				defer func() {
					if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
						t.Errorf("close test overlay connection: %v", err)
					}
				}()
				reader := bufio.NewReader(conn)
				for {
					line, readErr := reader.ReadString('\n')
					if readErr != nil {
						return
					}
					line = strings.TrimSpace(line)
					commands <- line
					switch {
					case strings.HasPrefix(line, "HELLO VERSION"):
						_, _ = fmt.Fprintln(conn, "HELLO REPLY RESULT=OK VERSION=3.3")
					case strings.HasPrefix(line, "DEST GENERATE"):
						_, _ = fmt.Fprintf(conn, "DEST REPLY RESULT=OK PUB=destination PRIV=%s\n", privateKey)
					case strings.HasPrefix(line, "SESSION CREATE"):
						_, _ = fmt.Fprintln(conn, "SESSION STATUS RESULT=OK DESTINATION=destination")
					case strings.HasPrefix(line, "STREAM FORWARD"):
						_, _ = fmt.Fprintln(conn, "STREAM STATUS RESULT=OK")
					case line == "QUIT":
						_, _ = fmt.Fprintln(conn, "QUIT REPLY RESULT=OK")
					}
				}
			}(connection)
		}
	}()
	return listener, commands, stop
}
