package overlay

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	tored25519 "github.com/cretz/bine/torutil/ed25519"
	"golang.org/x/crypto/sha3"
)

const (
	torSecretHeader = "== ed25519v1-secret: type0 =="
	torPublicHeader = "== ed25519v1-public: type0 =="
)

// VanityProgress is the sanitized status of an in-process onion prefix search.
type VanityProgress struct {
	State          string   `json:"state"`
	Prefix         string   `json:"prefix,omitempty"`
	Workers        int      `json:"workers,omitempty"`
	Attempts       uint64   `json:"attempts,omitempty"`
	Rate           uint64   `json:"rate,omitempty"`
	ElapsedSeconds int64    `json:"elapsed_seconds,omitempty"`
	Candidates     []string `json:"candidates"`
}

type torKeyMaterial struct {
	Address string
	Secret  []byte
	Public  []byte
}

// StartVanitySearch begins a single CSPRNG-backed v3 onion prefix search.
func (m *Manager) StartVanitySearch(prefix string, workers int) error {
	prefix = strings.TrimSpace(prefix)
	if len(prefix) < 1 || len(prefix) > 6 {
		return errors.New("prefix must be between 1 and 6 characters")
	}
	for _, char := range prefix {
		if (char < 'a' || char > 'z') && (char < '2' || char > '7') {
			return errors.New("prefix may contain only lowercase base32 characters a-z and 2-7")
		}
	}
	maximum := runtime.NumCPU()
	if workers == 0 {
		workers = maximum - 1
		if workers < 1 {
			workers = 1
		}
	}
	if workers < 1 || workers > maximum {
		return fmt.Errorf("workers must be between 1 and %d", maximum)
	}
	m.vanityMu.Lock()
	if m.vanityCancel != nil {
		runningPrefix := m.vanityProgress.Prefix
		m.vanityMu.Unlock()
		return fmt.Errorf("vanity search for %q is already running", runningPrefix)
	}
	m.mu.RLock()
	dataDir := m.dataDir
	closing := m.closing
	m.mu.RUnlock()
	if dataDir == "" || closing {
		m.vanityMu.Unlock()
		return errors.New("the Tor manager is not available")
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.vanityCancel = cancel
	m.vanityStarted = time.Now()
	m.vanityProgress = VanityProgress{State: "running", Prefix: prefix, Workers: workers, Candidates: m.vanityCandidates(dataDir)}
	m.vanityWG.Add(1)
	m.vanityMu.Unlock()
	go m.searchVanity(ctx, cancel, prefix, workers, dataDir)
	return nil
}

// CancelTorVanity stops the active search without deleting candidates already saved.
func (m *Manager) CancelTorVanity() {
	m.vanityMu.Lock()
	cancel := m.vanityCancel
	m.vanityMu.Unlock()
	if cancel != nil {
		cancel()
		m.vanityWG.Wait()
	}
}

// VanityStatus returns live search progress and saved candidate addresses.
func (m *Manager) VanityStatus() VanityProgress {
	m.vanityMu.Lock()
	defer m.vanityMu.Unlock()
	progress := m.vanityProgress
	if m.vanityStarted.IsZero() {
		progress.State = "idle"
	} else if progress.State == "running" {
		progress.ElapsedSeconds = int64(time.Since(m.vanityStarted).Seconds())
	}
	m.mu.RLock()
	dataDir := m.dataDir
	m.mu.RUnlock()
	if dataDir != "" {
		progress.Candidates = m.vanityCandidates(dataDir)
	}
	return progress
}

func (m *Manager) searchVanity(ctx context.Context, cancel context.CancelFunc, prefix string, workers int, dataDir string) {
	defer m.vanityWG.Done()
	var attempts atomic.Uint64
	finished := make(chan torKeyMaterial, 1)
	failures := make(chan error, 1)
	var workerGroup sync.WaitGroup
	for index := 0; index < workers; index++ {
		workerGroup.Add(1)
		go func() {
			defer workerGroup.Done()
			for {
				select {
				case <-ctx.Done():
					return
				default:
				}
				keyPair, err := tored25519.GenerateKey(rand.Reader)
				if err != nil {
					select {
					case failures <- err:
					default:
					}
					continue
				}
				public := []byte(keyPair.PublicKey())
				private := []byte(keyPair.PrivateKey())
				attempts.Add(1)
				address := torV3Address(public)
				if strings.HasPrefix(address, prefix) {
					material := torKeyMaterial{Address: address, Secret: private, Public: public}
					select {
					case finished <- material:
						return
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}
	started := time.Now()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			workerGroup.Wait()
			m.finishVanitySearch("idle", prefix, workers, attempts.Load(), started)
			return
		case material := <-finished:
			if err := m.saveVanityCandidate(dataDir, material); err != nil {
				m.logWarn("Tor vanity candidate could not be saved", "error", err)
				continue
			}
			cancel()
			workerGroup.Wait()
			m.finishVanitySearch("found", prefix, workers, attempts.Load(), started)
			m.logInfo("Tor vanity address is ready", "address", material.Address)
			return
		case err := <-failures:
			cancel()
			workerGroup.Wait()
			m.finishVanitySearch("idle", prefix, workers, attempts.Load(), started)
			m.logWarn("Tor vanity key generation failed", "error", err)
			return
		case <-tick.C:
			elapsed := time.Since(started).Seconds()
			count := attempts.Load()
			m.vanityMu.Lock()
			m.vanityProgress.Attempts = count
			if elapsed > 0 {
				m.vanityProgress.Rate = uint64(float64(count) / elapsed)
			}
			m.vanityProgress.ElapsedSeconds = int64(elapsed)
			m.vanityMu.Unlock()
		}
	}
}

func (m *Manager) finishVanitySearch(state, prefix string, workers int, attempts uint64, started time.Time) {
	m.vanityMu.Lock()
	defer m.vanityMu.Unlock()
	m.vanityProgress.State = state
	m.vanityProgress.Prefix = prefix
	m.vanityProgress.Workers = workers
	m.vanityProgress.Attempts = attempts
	m.vanityProgress.ElapsedSeconds = int64(time.Since(started).Seconds())
	if m.vanityProgress.ElapsedSeconds > 0 {
		m.vanityProgress.Rate = attempts / uint64(m.vanityProgress.ElapsedSeconds)
	}
	m.vanityCancel = nil
}

func (m *Manager) saveVanityCandidate(dataDir string, material torKeyMaterial) (resultErr error) {
	parent := filepath.Join(dataDir, "tor", "vanity")
	if err := privateDir(parent); err != nil {
		return fmt.Errorf("create Tor vanity directory: %w", err)
	}
	temporary, err := os.MkdirTemp(parent, ".candidate-")
	if err != nil {
		return fmt.Errorf("create temporary Tor vanity candidate: %w", err)
	}
	if err := os.Chmod(temporary, 0700); err != nil {
		removeErr := os.RemoveAll(temporary)
		return errors.Join(fmt.Errorf("secure temporary Tor vanity candidate: %w", err), removeErr)
	}
	defer func() {
		if err := os.RemoveAll(temporary); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove temporary Tor vanity candidate: %w", err))
		}
	}()
	if err := writeTorKeyMaterial(temporary, material); err != nil {
		return err
	}
	destination := filepath.Join(parent, material.Address)
	if err := os.Rename(temporary, destination); err != nil {
		return fmt.Errorf("save Tor vanity candidate: %w", err)
	}
	return nil
}

func writeTorKeyMaterial(directory string, material torKeyMaterial) error {
	secret := append(torKeyHeader(torSecretHeader), material.Secret...)
	public := append(torKeyHeader(torPublicHeader), material.Public...)
	for name, content := range map[string][]byte{"hs_ed25519_secret_key": secret, "hs_ed25519_public_key": public, "hostname": []byte(material.Address + "\n")} {
		if err := privateFile(filepath.Join(directory, name), content); err != nil {
			return fmt.Errorf("write Tor key candidate %s: %w", name, err)
		}
	}
	return nil
}

func torKeyHeader(header string) []byte {
	value := make([]byte, 32)
	copy(value, header)
	return value
}

func torV3Address(public []byte) string {
	version := byte(3)
	checksumInput := append([]byte(".onion checksum"), public...)
	checksumInput = append(checksumInput, version)
	//nolint:govet // Keep the Tor v3 checksum call explicit at this boundary.
	checksum := sha3.Sum256(checksumInput)
	addressBytes := append([]byte(nil), public...)
	addressBytes = append(addressBytes, checksum[:2]...)
	addressBytes = append(addressBytes, version)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(addressBytes)) + ".onion"
}

func (m *Manager) vanityCandidates(dataDir string) []string {
	entries, err := os.ReadDir(filepath.Join(dataDir, "tor", "vanity"))
	if err != nil {
		return []string{}
	}
	candidates := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() && validOnion(entry.Name()) {
			candidates = append(candidates, entry.Name())
		}
	}
	sort.Strings(candidates)
	return candidates
}
