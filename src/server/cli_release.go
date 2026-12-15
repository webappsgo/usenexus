package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
)

var cliBinaryNamePattern = regexp.MustCompile(`^usenexus-cli-[a-z0-9]+-[a-z0-9_]+(?:\.exe)?$`)

type cliRelease struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type cliReleaseCatalogSnapshot struct {
	signature string
	version   string
	releases  map[string]cliRelease
}

var (
	cliReleaseCatalogMu sync.Mutex
	cliReleaseCatalogs  = make(map[string]cliReleaseCatalogSnapshot)
)

func (a *App) cliReleaseDirectory() string {
	if strings.TrimSpace(a.DataDir) == "" {
		return ""
	}
	configured := strings.TrimSpace(a.configSnapshot().CLI.BinaryDownload.Dir)
	if configured == "" || configured == "{data_dir}/cli" {
		return filepath.Join(a.DataDir, "cli")
	}
	configured = strings.ReplaceAll(configured, "{data_dir}", a.DataDir)
	if !filepath.IsAbs(configured) {
		configured = filepath.Join(a.DataDir, configured)
	}
	return filepath.Clean(configured)
}

func (a *App) cliReleaseCatalog() (string, map[string]cliRelease) {
	directory := a.cliReleaseDirectory()
	if directory == "" {
		return "", map[string]cliRelease{}
	}
	dirInfo, err := os.Lstat(directory)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return "", map[string]cliRelease{}
	}
	items, err := os.ReadDir(directory)
	if err != nil {
		return "", map[string]cliRelease{}
	}
	var signature strings.Builder
	for _, item := range items {
		info, infoErr := item.Info()
		if infoErr != nil {
			continue
		}
		fmt.Fprintf(&signature, "%s|%d|%d|%d\n", item.Name(), info.Mode(), info.Size(), info.ModTime().UnixNano())
	}
	currentSignature := signature.String()
	cliReleaseCatalogMu.Lock()
	defer cliReleaseCatalogMu.Unlock()
	if cached, ok := cliReleaseCatalogs[directory]; ok && cached.signature == currentSignature {
		return cached.version, cached.releases
	}
	releases := make(map[string]cliRelease)
	versionBytes, err := os.ReadFile(filepath.Join(directory, "version.txt"))
	if err != nil {
		cliReleaseCatalogs[directory] = cliReleaseCatalogSnapshot{signature: currentSignature, releases: releases}
		return "", releases
	}
	version := strings.TrimSpace(string(versionBytes))
	if version == "" || strings.ContainsAny(version, "\r\n\x00") {
		cliReleaseCatalogs[directory] = cliReleaseCatalogSnapshot{signature: currentSignature, releases: releases}
		return "", releases
	}
	checksums, err := os.ReadFile(filepath.Join(directory, "sha256.txt"))
	if err != nil {
		cliReleaseCatalogs[directory] = cliReleaseCatalogSnapshot{signature: currentSignature, version: version, releases: releases}
		return version, map[string]cliRelease{}
	}
	for _, line := range strings.Split(string(checksums), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		hash, filename := strings.ToLower(fields[0]), strings.TrimLeft(fields[1], "*")
		if !validCLIBinaryName(filename) || len(hash) != sha256.Size*2 {
			continue
		}
		if _, err := hex.DecodeString(hash); err != nil {
			continue
		}
		path := filepath.Join(directory, filename)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 256<<20 {
			continue
		}
		contents, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		actual := sha256.Sum256(contents)
		if hex.EncodeToString(actual[:]) == hash {
			platform := strings.TrimSuffix(strings.TrimPrefix(filename, "usenexus-cli-"), ".exe")
			releases[platform] = cliRelease{Version: version, SHA256: hash}
		} else if a.Logger != nil {
			a.Logger.Warn("CLI release checksum mismatch; binary omitted", "filename", filename)
		}
	}
	cliReleaseCatalogs[directory] = cliReleaseCatalogSnapshot{signature: currentSignature, version: version, releases: releases}
	return version, releases
}

func validCLIBinaryName(filename string) bool {
	return filepath.Base(filename) == filename && cliBinaryNamePattern.MatchString(filename)
}

func (a *App) autodiscoverAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}
	_, releases := a.cliReleaseCatalog()
	urls := a.autodiscoverOrigins(r)
	data := map[string]any{
		"name": "usenexus", "version": a.version,
		"api":  map[string]string{"current_version": a.configSnapshot().Server.APIVersion},
		"urls": urls, "cli_versions": releases,
		"cli_min_version":   a.configSnapshot().Server.Update.CLIMinVersion,
		"agent_versions":    map[string]any{},
		"agent_min_version": a.configSnapshot().Server.Update.AgentMinVersion,
	}
	if a.configSnapshot().Server.Tor.Expose {
		if address := a.torOnionAddress(); address != "" {
			data["onion"] = address
		}
	}
	if a.configSnapshot().Server.I2P.Expose {
		if address := a.i2pAddress(); address != "" {
			data["i2p"] = address
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func (a *App) autodiscoverOrigins(r *http.Request) []string {
	if a.isTorRequest(r) || a.isI2PRequest(r) {
		return []string{}
	}
	scheme := "http"
	if a.isTrustedPeer(r) {
		scheme = forwardedScheme(r)
	} else if r.TLS != nil {
		scheme = "https"
	}
	seen := make(map[string]struct{})
	origins := make([]string, 0)
	add := func(value string) {
		parsed, err := url.Parse(value)
		if err != nil || parsed.Hostname() == "" || parsed.Scheme != "http" && parsed.Scheme != "https" || !validPublicHost(parsed.Hostname()) {
			return
		}
		parsed.Path, parsed.RawPath, parsed.RawQuery, parsed.Fragment = "", "", "", ""
		origin := parsed.Scheme + "://" + parsed.Host
		if _, exists := seen[origin]; exists {
			return
		}
		seen[origin] = struct{}{}
		origins = append(origins, origin)
	}
	add(a.publicURL(r, "/"))
	for _, domain := range domainListForMode(os.Getenv("DOMAIN"), a.configSnapshot().Server.Mode) {
		add(scheme + "://" + domain)
	}
	for _, host := range a.learnedOriginHosts(r.Context()) {
		add(scheme + "://" + host)
	}
	return origins
}

func (a *App) cliBinaryAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}
	if a.configSnapshot().CLI.BinaryDownload.RequireAuth {
		authorization := strings.Fields(r.Header.Get("Authorization"))
		if len(authorization) != 2 || !strings.EqualFold(authorization[0], "Bearer") || authorization[1] == "" {
			writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A bearer token is required.")
			return
		}
		request := r.Clone(r.Context())
		request.Header = r.Header.Clone()
		request.Header.Set("Authorization", "Bearer "+authorization[1])
		request.Header.Del("Cookie")
		if _, ok := a.clientAdminAuth(w, request, false); !ok {
			return
		}
	}
	filename := chi.URLParam(r, "filename")
	if a.cliReleaseDirectory() == "" || !validCLIBinaryName(filename) {
		http.NotFound(w, r)
		return
	}
	path := filepath.Join(a.cliReleaseDirectory(), filename)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 256<<20 {
		http.NotFound(w, r)
		return
	}
	hash, err := fileSHA256(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	_, releases := a.cliReleaseCatalog()
	platform := strings.TrimSuffix(strings.TrimPrefix(filename, "usenexus-cli-"), ".exe")
	release, ok := releases[platform]
	if !ok || release.SHA256 != hash {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Cache-Control", "public, max-age=300")
	a.recordAudit(r, audit.Entry{
		Event: "cli.update_started", Category: "update", Severity: "info",
		Actor: audit.Actor{Type: "cli"}, Target: map[string]any{"type": "cli_binary", "platform": platform},
		Details: map[string]any{"version": release.Version}, Result: "success",
	})
	http.ServeFile(w, r, path)
}

func fileSHA256(path string) (string, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(contents)
	return hex.EncodeToString(digest[:]), nil
}
