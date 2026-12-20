package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/updater"
)

const maxCLIUpdateBytes int64 = 1 << 30

var (
	stableCLIVersion   = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	betaTimestamp      = regexp.MustCompile(`^([0-9]{14})-beta$`)
	betaSemver         = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-beta$`)
	checksumCLIVersion = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

type cliUpdateRelease struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type cliUpdateDiscovery struct {
	OK   bool `json:"ok"`
	Data struct {
		CLIVersions   map[string]cliUpdateRelease `json:"cli_versions"`
		CLIMinVersion string                      `json:"cli_min_version"`
	} `json:"data"`
	Release cliUpdateRelease `json:"-"`
	Minimum string           `json:"-"`
}

func maybeUpdateCLI(base, apiVersion, token string, cfg clientConfig, mode string, interactive bool, language string) (bool, error) {
	manual := mode != ""
	if manual && mode != "check" && mode != "yes" {
		return true, &cliError{2, errors.New("--update accepts check or yes")}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	discovery, err := discoverCLIUpdate(ctx, base, token, runtime.GOOS, runtime.GOARCH, language)
	if err != nil {
		if manual {
			return true, &cliError{69, fmt.Errorf("check for CLI updates: %w", err)}
		}
		return false, nil
	}
	current := currentCLIIdentity()
	serverVersion := discovery.Release.Version
	if serverVersion == "" {
		serverVersion = strings.TrimSpace(discovery.Minimum)
	}
	channel := cliVersionChannel(serverVersion)
	if channel == "" {
		channel = cliVersionChannel(current)
	}
	minimum := strings.TrimSpace(discovery.Minimum)
	forced, channelMismatch, minimumErr := evaluateCLIMinimum(channel, serverVersion, current, minimum)
	if minimumErr != nil {
		return true, &cliError{78, minimumErr}
	}
	channelMismatch = channelMismatch || serverVersion != "" && !sameCLIVersionFormat(channel, serverVersion, current)
	if channelMismatch {
		fmt.Fprintln(os.Stderr, "this CLI is on another channel than the server; the minimum version cannot be checked")
	}
	available := false
	if discovery.Release.Version != "" {
		if channel == "" || !validCLIVersion(channel, discovery.Release.Version) {
			return true, &cliError{78, errors.New("server published an invalid CLI version")}
		}
		if !sameCLIVersionFormat(channel, discovery.Release.Version, current) {
			available = true
		} else if channel == "devel" {
			available = current != discovery.Release.Version
		} else if !validCLIVersion(channel, current) {
			available = true
		} else {
			comparison, compareErr := compareCLIVersions(channel, discovery.Release.Version, current)
			if compareErr != nil {
				return true, &cliError{78, fmt.Errorf("compare published CLI version: %w", compareErr)}
			}
			available = comparison > 0
		}
	}
	if forced && available {
		if channel == "devel" {
			available = discovery.Release.Version == minimum
		} else {
			comparison, compareErr := compareCLIVersions(channel, discovery.Release.Version, minimum)
			if compareErr != nil {
				return true, &cliError{78, fmt.Errorf("compare published CLI version with minimum: %w", compareErr)}
			}
			available = comparison >= 0
		}
	}
	if forced && !available {
		logCLIUpdateEvent("cli.update_forced", map[string]string{"current_version": current, "minimum_version": minimum})
		return true, &cliError{69, fmt.Errorf("this CLI version (%s) is below the server minimum (%s); install the required CLI release before making requests", current, minimum)}
	}
	if manual && mode == "check" {
		if available {
			if _, err := fmt.Fprintf(os.Stdout, "CLI update available: %s → %s\n", current, discovery.Release.Version); err != nil {
				return true, fmt.Errorf("write CLI update status: %w", err)
			}
		} else {
			if _, err := fmt.Fprintln(os.Stdout, "No CLI update is available."); err != nil {
				return true, fmt.Errorf("write CLI update status: %w", err)
			}
		}
		if forced {
			logCLIUpdateEvent("cli.update_forced", map[string]string{"current_version": current, "minimum_version": minimum})
			return true, &cliError{69, fmt.Errorf("this CLI version (%s) is below the server minimum (%s); run with --update yes", current, minimum)}
		}
		return true, nil
	}
	if !available {
		if forced {
			logCLIUpdateEvent("cli.update_forced", map[string]string{"current_version": current, "minimum_version": minimum})
			return true, &cliError{69, fmt.Errorf("this CLI version (%s) is below the server minimum (%s), and the server has no compatible CLI release", current, minimum)}
		}
		if manual {
			if _, err := fmt.Fprintln(os.Stdout, "No CLI update is available."); err != nil {
				return true, fmt.Errorf("write CLI update status: %w", err)
			}
			return true, nil
		}
		return false, nil
	}
	if !checksumCLIVersion.MatchString(discovery.Release.SHA256) {
		if forced {
			return true, &cliError{69, errors.New("the required CLI update has no valid published SHA-256 checksum")}
		}
		return false, nil
	}
	install := mode == "yes" || cfg.Update.Auto && !interactive
	if interactive && mode != "yes" {
		install = promptCLIUpdate(discovery.Release.Version)
	}
	if !install {
		if forced {
			logCLIUpdateEvent("cli.update_forced", map[string]string{"current_version": current, "minimum_version": minimum})
			return true, &cliError{69, fmt.Errorf("this CLI version (%s) is below the server minimum (%s); run with --update yes to install the required version", current, minimum)}
		}
		if manual {
			if _, err := fmt.Fprintf(os.Stdout, "CLI update %s is available; run with --update yes to install it.\n", discovery.Release.Version); err != nil {
				return true, fmt.Errorf("write CLI update status: %w", err)
			}
			return true, nil
		}
		return false, nil
	}
	logCLIUpdateEvent("cli.update_started", map[string]string{"old_version": current, "new_version": discovery.Release.Version, "platform": runtime.GOOS + "-" + runtime.GOARCH})
	if err := installCLIUpdate(ctx, base, apiVersion, token, discovery.Release); err != nil {
		if errors.Is(err, os.ErrPermission) || strings.Contains(strings.ToLower(err.Error()), "permission") || strings.Contains(strings.ToLower(err.Error()), "access is denied") {
			path, _ := os.Executable()
			return true, &cliError{77, fmt.Errorf("you do not have permission to update %s; ask your admin or move the binary to a writable path", path)}
		}
		if strings.Contains(err.Error(), "checksum mismatch") {
			logCLIUpdateEvent("cli.update_checksum_invalid", map[string]string{"old_version": current, "new_version": discovery.Release.Version, "platform": runtime.GOOS + "-" + runtime.GOARCH})
		}
		return true, fmt.Errorf("install CLI update: %w", err)
	}
	restartArgs := append([]string(nil), os.Args[1:]...)
	restartArgs = append(restartArgs, "--internal-cli-update-from="+current)
	if err := (updater.Client{}).RestartSelfWithArgs(restartArgs); err != nil {
		return true, fmt.Errorf("restart updated CLI: %w", err)
	}
	return true, nil
}

func discoverCLIUpdate(ctx context.Context, base, token, goos, goarch, language string) (result cliUpdateDiscovery, resultErr error) {
	parsed, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return result, errors.New("server URL must be HTTP or HTTPS")
	}
	if parsed.Scheme != "https" && !isLoopbackHost(parsed.Hostname()) {
		return result, errors.New("CLI updates require HTTPS outside localhost")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/api/autodiscover", nil)
	if err != nil {
		return result, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Language", i18n.NormalizeLanguage(language))
	request.Header.Set("User-Agent", projectName+"-cli/"+Version)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if len(via) > 0 && !sameOrigin(via[0].URL, request.URL) {
			return errors.New("autodiscover redirect changed origin")
		}
		return nil
	}}
	response, err := client.Do(request)
	if err != nil {
		return result, err
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close autodiscover response: %w", err))
		}
	}()
	if response.StatusCode != http.StatusOK {
		return result, fmt.Errorf("autodiscover returned HTTP %d", response.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result); err != nil {
		return result, fmt.Errorf("decode autodiscover response: %w", err)
	}
	if !result.OK {
		return result, errors.New("autodiscover response did not report success")
	}
	result.Release = result.Data.CLIVersions[goos+"-"+goarch]
	result.Minimum = result.Data.CLIMinVersion
	return result, nil
}

func installCLIUpdate(ctx context.Context, base, apiVersion, token string, release cliUpdateRelease) (resultErr error) {
	if apiVersion == "" {
		apiVersion = "v1"
	}
	filename := "usenexus-cli-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		filename += ".exe"
	}
	endpoint := strings.TrimRight(base, "/") + "/api/" + url.PathEscape(strings.Trim(apiVersion, "/")) + "/cli/binaries/" + url.PathEscape(filename)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/octet-stream")
	request.Header.Set("User-Agent", projectName+"-cli/"+Version)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if len(via) > 0 && !sameOrigin(via[0].URL, request.URL) {
			return errors.New("CLI update redirect changed origin")
		}
		return nil
	}}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close CLI update response: %w", err))
		}
	}()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("CLI binary download returned HTTP %d", response.StatusCode)
	}
	currentPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate current executable: %w", err)
	}
	currentPath, err = filepath.EvalSymlinks(currentPath)
	if err != nil {
		return fmt.Errorf("resolve current executable: %w", err)
	}
	currentInfo, err := os.Stat(currentPath)
	if err != nil {
		return fmt.Errorf("inspect current executable: %w", err)
	}
	tmpDir, err := cliUpdateTempDir()
	if err != nil {
		return err
	}
	defer func() {
		if err := os.Remove(tmpDir); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove CLI update temporary directory: %w", err))
		}
	}()
	tmpPath := filepath.Join(tmpDir, "cli.update.tmp")
	defer func() {
		if err := os.Remove(tmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove CLI update temporary file: %w", err))
		}
	}()
	tmp, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		return fmt.Errorf("create CLI update temporary file: %w", err)
	}
	written, copyErr := io.Copy(tmp, io.LimitReader(response.Body, maxCLIUpdateBytes+1))
	closeErr := tmp.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("download CLI update: %w", copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close CLI update: %w", closeErr)
	}
	if written <= 0 || written > maxCLIUpdateBytes {
		_ = os.Remove(tmpPath)
		return errors.New("CLI update has an invalid file size")
	}
	if err := verifyCLIUpdateChecksum(tmpPath, release.SHA256); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tmpPath, currentInfo.Mode().Perm()); err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("set CLI update permissions: %w", err)
		}
	}
	return replaceCLIUpdate(currentPath, tmpPath, currentInfo.Mode().Perm())
}

func verifyCLIUpdateChecksum(path, expected string) (resultErr error) {
	if !checksumCLIVersion.MatchString(expected) {
		return errors.New("published CLI checksum must be a SHA-256 hex digest")
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() {
		if err := file.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close CLI update checksum file: %w", err))
		}
	}()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return err
	}
	if hex.EncodeToString(hash.Sum(nil)) != strings.ToLower(expected) {
		return errors.New("CLI update checksum mismatch")
	}
	return nil
}

func replaceCLIUpdate(currentPath, newPath string, mode os.FileMode) (resultErr error) {
	adjacent, err := os.CreateTemp(filepath.Dir(currentPath), ".usenexus-cli-update-*")
	if err != nil {
		return fmt.Errorf("create update beside installed CLI: %w", err)
	}
	adjacentPath := adjacent.Name()
	defer func() {
		if err := os.Remove(adjacentPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove adjacent CLI update: %w", err))
		}
	}()
	source, err := os.Open(newPath)
	if err != nil {
		_ = adjacent.Close()
		return fmt.Errorf("open verified update: %w", err)
	}
	_, copyErr := io.Copy(adjacent, source)
	closeSourceErr := source.Close()
	if copyErr != nil {
		_ = adjacent.Close()
		return fmt.Errorf("copy verified update: %w", copyErr)
	}
	if closeSourceErr != nil {
		_ = adjacent.Close()
		return closeSourceErr
	}
	if err := adjacent.Chmod(mode); err != nil {
		_ = adjacent.Close()
		return fmt.Errorf("set replacement permissions: %w", err)
	}
	if err := adjacent.Sync(); err != nil {
		_ = adjacent.Close()
		return fmt.Errorf("sync replacement: %w", err)
	}
	if err := adjacent.Close(); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := os.Rename(adjacentPath, currentPath); err != nil {
			return fmt.Errorf("replace installed CLI: %w", err)
		}
		return nil
	}
	backup, err := os.CreateTemp(filepath.Dir(currentPath), ".usenexus-cli-backup-*")
	if err != nil {
		return fmt.Errorf("reserve backup path beside installed CLI: %w", err)
	}
	backupPath := backup.Name()
	if err := backup.Close(); err != nil {
		_ = os.Remove(backupPath)
		return fmt.Errorf("close backup placeholder: %w", err)
	}
	if err := os.Remove(backupPath); err != nil {
		return fmt.Errorf("remove backup placeholder: %w", err)
	}
	if err := os.Rename(currentPath, backupPath); err != nil {
		return fmt.Errorf("rename installed CLI: %w", err)
	}
	if err := os.Rename(adjacentPath, currentPath); err != nil {
		if restoreErr := os.Rename(backupPath, currentPath); restoreErr != nil {
			return fmt.Errorf("install update failed: %v; restore failed: %w", err, restoreErr)
		}
		return fmt.Errorf("install updated CLI: %w", err)
	}
	if err := os.Remove(backupPath); err != nil {
		logCLIUpdateEvent("cli.update_backup_cleanup_failed", map[string]string{"reason": "verified backup cleanup failed"})
	}
	return nil
}

func cliUpdateTempDir() (string, error) {
	root := os.Getenv("TMPDIR")
	if root == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("find home directory for CLI update temp: %w", err)
		}
		root = filepath.Join(home, ".local", "tmp")
	}
	parent := filepath.Join(root, "webappsgo", "usenexus", "runs")
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", fmt.Errorf("create CLI update temp root: %w", err)
	}
	path, err := os.MkdirTemp(parent, "update-")
	if err != nil {
		return "", fmt.Errorf("create CLI update run directory: %w", err)
	}
	if err := os.Chmod(path, 0700); err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("secure CLI update run directory: %w", err)
	}
	return path, nil
}

func currentCLIIdentity() string {
	if Version == "devel" && CommitID != "" && CommitID != "N/A" {
		return CommitID
	}
	return Version
}

func cliVersionChannel(value string) string {
	switch {
	case stableCLIVersion.MatchString(value):
		return "stable"
	case betaTimestamp.MatchString(value), betaSemver.MatchString(value):
		return "beta"
	case regexp.MustCompile(`^[0-9a-fA-F]{7,40}$`).MatchString(value):
		return "devel"
	default:
		return ""
	}
}

func validCLIVersion(channel, value string) bool {
	switch channel {
	case "stable":
		return stableCLIVersion.MatchString(value)
	case "beta":
		return betaTimestamp.MatchString(value) || betaSemver.MatchString(value)
	case "devel":
		return regexp.MustCompile(`^[0-9a-fA-F]{7,40}$`).MatchString(value)
	default:
		return false
	}
}

func sameCLIVersionFormat(channel, left, right string) bool {
	if !validCLIVersion(channel, left) || !validCLIVersion(channel, right) {
		return false
	}
	if channel == "beta" {
		return betaTimestamp.MatchString(left) == betaTimestamp.MatchString(right)
	}
	return true
}

func evaluateCLIMinimum(channel, serverVersion, current, minimum string) (forced, channelMismatch bool, resultErr error) {
	if minimum == "" {
		return false, false, nil
	}
	if channel == "" || !validCLIVersion(channel, minimum) || !sameCLIVersionFormat(channel, serverVersion, minimum) {
		return false, false, errors.New("server cli_min_version does not match the CLI version channel")
	}
	if !sameCLIVersionFormat(channel, serverVersion, current) {
		return false, true, nil
	}
	if channel == "devel" {
		return current != minimum, false, nil
	}
	comparison, err := compareCLIVersions(channel, current, minimum)
	if err != nil {
		return false, false, fmt.Errorf("compare current CLI with cli_min_version: %w", err)
	}
	return comparison < 0, false, nil
}

func compareCLIVersions(channel, left, right string) (int, error) {
	if !validCLIVersion(channel, left) || !validCLIVersion(channel, right) {
		return 0, fmt.Errorf("versions do not match the %s channel format", channel)
	}
	if channel == "devel" {
		if left == right {
			return 0, nil
		}
		return 1, nil
	}
	var leftParts, rightParts []string
	if channel == "stable" || betaSemver.MatchString(left) && betaSemver.MatchString(right) {
		leftParts, rightParts = strings.Split(left, "."), strings.Split(right, ".")
	} else {
		if !sameCLIVersionFormat(channel, left, right) {
			return 0, errors.New("beta versions use incomparable formats")
		}
		leftParts, rightParts = []string{betaTimestamp.FindStringSubmatch(left)[1]}, []string{betaTimestamp.FindStringSubmatch(right)[1]}
	}
	if channel == "beta" && len(leftParts) == 3 {
		leftParts[2] = strings.TrimSuffix(leftParts[2], "-beta")
		rightParts[2] = strings.TrimSuffix(rightParts[2], "-beta")
	}
	for index := range leftParts {
		leftNumber, leftErr := strconv.ParseUint(leftParts[index], 10, 64)
		rightNumber, rightErr := strconv.ParseUint(rightParts[index], 10, 64)
		if leftErr != nil || rightErr != nil {
			return 0, errors.New("version component is outside the supported numeric range")
		}
		if leftNumber < rightNumber {
			return -1, nil
		}
		if leftNumber > rightNumber {
			return 1, nil
		}
	}
	return 0, nil
}

func promptCLIUpdate(version string) bool {
	fmt.Fprintf(os.Stderr, "CLI update %s is available. Install it now? [y/N] ", version)
	answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return err == nil && (strings.EqualFold(strings.TrimSpace(answer), "y") || strings.EqualFold(strings.TrimSpace(answer), "yes"))
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func sameOrigin(left, right *url.URL) bool {
	return left.Scheme == right.Scheme && strings.EqualFold(left.Host, right.Host)
}

func logCLIUpdateEvent(event string, fields map[string]string) {
	entry := map[string]any{"timestamp": time.Now().UTC().Format(time.RFC3339), "event": event}
	for key, value := range fields {
		entry[key] = value
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		fmt.Fprintf(os.Stderr, "CLI update audit event could not be encoded: %v\n", err)
		return
	}
	_, _ = fmt.Fprintln(os.Stderr, string(encoded))
	logDir, err := defaultLogDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "CLI update audit log unavailable: %v\n", err)
		return
	}
	path := filepath.Join(logDir, "cli.log")
	if err := os.MkdirAll(logDir, 0700); err != nil {
		fmt.Fprintf(os.Stderr, "CLI update audit log unavailable: %v\n", err)
		return
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "CLI update audit log unavailable: %v\n", err)
		return
	}
	if _, err := file.Write(append(encoded, '\n')); err != nil {
		fmt.Fprintf(os.Stderr, "CLI update audit log write failed: %v\n", err)
	}
	if err := file.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "CLI update audit log close failed: %v\n", err)
	}
}

func extractCLIUpdateRestart(args []string) ([]string, string, error) {
	const marker = "--internal-cli-update-from="
	filtered := make([]string, 0, len(args))
	previous := ""
	for _, arg := range args {
		if !strings.HasPrefix(arg, marker) {
			filtered = append(filtered, arg)
			continue
		}
		if previous != "" {
			return nil, "", errors.New("duplicate internal CLI update marker")
		}
		previous = strings.TrimPrefix(arg, marker)
		if previous == "" || len(previous) > 128 {
			return nil, "", errors.New("invalid internal CLI update marker")
		}
	}
	return filtered, previous, nil
}

func recordCLIUpdateRestart(previous string) {
	if previous == "" || previous == Version {
		return
	}
	logCLIUpdateEvent("cli.update_completed", map[string]string{"old_version": previous, "new_version": Version, "platform": runtime.GOOS + "-" + runtime.GOARCH})
}
