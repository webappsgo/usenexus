package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const defaultRepository = "webappsgo/usenexus"

var stableTag = regexp.MustCompile(`^v?\d+\.\d+\.\d+(\+[0-9A-Za-z.-]+)?$`)

type Release struct {
	TagName     string    `json:"tag_name"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []Asset   `json:"assets"`
}

type Asset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type Client struct {
	Repository  string
	ProjectName string
	TempOrg     string
	Internal    string
	APIBase     string
	HTTPClient  *http.Client
}

func NewClient() Client {
	return Client{Repository: defaultRepository, ProjectName: "usenexus", TempOrg: "webappsgo", Internal: "usenexus", APIBase: "https://api.github.com", HTTPClient: &http.Client{Timeout: 30 * time.Second, CheckRedirect: validateRedirect}}
}

func (c Client) CheckForUpdate(ctx context.Context, currentVersion, branch, buildEpoch string) (*Release, error) {
	branch, err := NormalizeBranch(branch)
	if err != nil {
		return nil, err
	}
	if c.Repository == "" || c.ProjectName == "" {
		return nil, errors.New("updater repository and project name are required")
	}
	base := strings.TrimRight(c.APIBase, "/")
	if base == "" {
		base = "https://api.github.com"
	}
	if branch == "stable" {
		release, status, err := c.fetchRelease(ctx, base+"/repos/"+c.Repository+"/releases/latest")
		if err != nil {
			return nil, err
		}
		if status == http.StatusNotFound || release == nil || !stableTag.MatchString(release.TagName) {
			return nil, nil
		}
		if sameVersion(release.TagName, currentVersion) || !isNewerRelease(release, currentVersion, buildEpoch) {
			return nil, nil
		}
		return release, nil
	}
	releases, err := c.fetchReleases(ctx, base+"/repos/"+c.Repository+"/releases?per_page=100&page=1")
	if err != nil {
		return nil, err
	}
	var currentPublished time.Time
	var selected *Release
	for index := range releases {
		release := &releases[index]
		if sameVersion(release.TagName, currentVersion) {
			currentPublished = release.PublishedAt
		}
		if !releaseMatchesBranch(*release, branch) || release.PublishedAt.IsZero() {
			continue
		}
		if selected == nil || release.PublishedAt.After(selected.PublishedAt) {
			selected = release
		}
	}
	if selected == nil || (selected.TagName != "devel" && sameVersion(selected.TagName, currentVersion)) {
		return nil, nil
	}
	if selected.TagName == "devel" {
		epoch, _ := strconv.ParseInt(buildEpoch, 10, 64)
		if selected.PublishedAt.Unix() <= epoch {
			return nil, nil
		}
		return selected, nil
	}
	if !currentPublished.IsZero() && !selected.PublishedAt.After(currentPublished) {
		return nil, nil
	}
	if currentPublished.IsZero() && !isNewerRelease(selected, currentVersion, buildEpoch) {
		return nil, nil
	}
	return selected, nil
}

// CheckScheduledUpdate applies the configured release deferral to scheduled checks.
func (c Client) CheckScheduledUpdate(ctx context.Context, currentVersion, branch, buildEpoch string, deferDays int, now time.Time) (*Release, error) {
	branch, err := NormalizeBranch(branch)
	if err != nil {
		return nil, err
	}
	if branch == "devel" {
		return c.CheckForUpdate(ctx, currentVersion, branch, buildEpoch)
	}
	if deferDays < 0 || deferDays > 365 {
		return nil, errors.New("update defer days must be between 0 and 365")
	}
	base := strings.TrimRight(c.APIBase, "/")
	if base == "" {
		base = "https://api.github.com"
	}
	releases, err := c.fetchReleases(ctx, base+"/repos/"+c.Repository+"/releases")
	if err != nil {
		return nil, err
	}
	cutoff := now.UTC().Add(-time.Duration(deferDays) * 24 * time.Hour)
	var currentPublished time.Time
	var selected *Release
	for i := range releases {
		release := &releases[i]
		if sameVersion(release.TagName, currentVersion) {
			currentPublished = release.PublishedAt
		}
		if !releaseMatchesBranch(*release, branch) || release.PublishedAt.IsZero() || release.PublishedAt.After(cutoff) {
			continue
		}
		if selected == nil || release.PublishedAt.After(selected.PublishedAt) {
			selected = release
		}
	}
	if selected == nil || sameVersion(selected.TagName, currentVersion) {
		return nil, nil
	}
	if !currentPublished.IsZero() {
		if !selected.PublishedAt.After(currentPublished) {
			return nil, nil
		}
	} else if !isNewerRelease(selected, currentVersion, buildEpoch) {
		return nil, nil
	}
	return selected, nil
}

func NormalizeBranch(branch string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(branch)) {
	case "", "stable":
		return "stable", nil
	case "beta":
		return "beta", nil
	case "devel", "daily", "rolling", "dev", "development":
		return "devel", nil
	default:
		return "", fmt.Errorf("invalid update branch %q; choose stable, beta, or devel", branch)
	}
}

func (c Client) SetBranch(configDir, branch string) error {
	branch, err := NormalizeBranch(branch)
	if err != nil {
		return err
	}
	if configDir == "" {
		return errors.New("configuration directory is required")
	}
	path := filepath.Join(configDir, "server.yml")
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return errors.New("server configuration does not exist; start the server once before setting an update branch")
	} else if err != nil {
		return fmt.Errorf("inspect server configuration: %w", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read server configuration: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(content, &document); err != nil {
		return fmt.Errorf("parse server configuration: %w", err)
	}
	if len(document.Content) == 0 {
		return errors.New("server configuration is empty")
	}
	root := document.Content[0]
	server := mappingValue(root, "server")
	if server == nil {
		server = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setMappingValue(root, "server", server)
	}
	update := mappingValue(server, "update")
	if update == nil {
		update = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setMappingValue(server, "update", update)
	}
	setMappingValue(update, "branch", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: branch})
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode server configuration: %w", err)
	}
	return writePrivateAtomic(path, encoded)
}

func (c Client) ReadBranch(configDir string) (string, error) {
	path := filepath.Join(configDir, "server.yml")
	content, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "stable", nil
	}
	if err != nil {
		return "", fmt.Errorf("read server configuration: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(content, &document); err != nil {
		return "", fmt.Errorf("parse server configuration: %w", err)
	}
	if len(document.Content) == 0 {
		return "stable", nil
	}
	server := mappingValue(document.Content[0], "server")
	update := mappingValue(server, "update")
	branch := "stable"
	if value := mappingValue(update, "branch"); value != nil {
		branch = value.Value
	}
	return NormalizeBranch(branch)
}

func (c Client) Install(ctx context.Context, release *Release, executable, currentVersion string) (resultErr error) {
	if release == nil {
		return errors.New("update release is required")
	}
	if !updateAttemptVersion.MatchString(currentVersion) || !updateAttemptVersion.MatchString(release.TagName) {
		return errors.New("current and attempted update versions must be valid")
	}
	asset, checksum, err := c.releaseAssets(release)
	if err != nil {
		return err
	}
	if executable == "" {
		return errors.New("current executable path is required")
	}
	currentPath, info, err := validateInstallTarget(executable)
	if err != nil {
		return err
	}
	tmpDir, err := c.tempDirectory()
	if err != nil {
		return err
	}
	defer func() {
		if err := os.RemoveAll(tmpDir); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove update temporary directory: %w", err))
		}
	}()
	newPath := filepath.Join(tmpDir, c.ProjectName+".new")
	if err := c.download(ctx, asset.BrowserDownloadURL, newPath); err != nil {
		return err
	}
	expected, err := c.fetchChecksum(ctx, checksum.BrowserDownloadURL, asset.Name)
	if err != nil {
		return err
	}
	if err := verifyChecksum(newPath, expected); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(newPath, info.Mode().Perm()); err != nil {
			return fmt.Errorf("set update permissions: %w", err)
		}
	}
	if err := replaceBinaryWithPending(currentPath, newPath, currentVersion, release.TagName); err != nil {
		return err
	}
	if err := setUpdateAttemptEnvironment(c.ProjectName, release.TagName); err != nil {
		return fmt.Errorf("set update attempt marker: %w", err)
	}
	return nil
}

func (c Client) Stage(ctx context.Context, release *Release, dataDir string) error {
	if release == nil || dataDir == "" {
		return errors.New("update release and data directory are required")
	}
	asset, checksum, err := c.releaseAssets(release)
	if err != nil {
		return err
	}
	stageDir := filepath.Join(dataDir, "update")
	if err := os.MkdirAll(stageDir, 0700); err != nil {
		return fmt.Errorf("create update staging directory: %w", err)
	}
	if err := os.Chmod(stageDir, 0700); err != nil {
		return fmt.Errorf("secure update staging directory: %w", err)
	}
	stagePath := filepath.Join(stageDir, c.ProjectName+".new")
	tmpPath := stagePath + ".download"
	if err := c.download(ctx, asset.BrowserDownloadURL, tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	expected, err := c.fetchChecksum(ctx, checksum.BrowserDownloadURL, asset.Name)
	if err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := verifyChecksum(tmpPath, expected); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tmpPath, 0755); err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("set staged update permissions: %w", err)
		}
	}
	if err := os.Rename(tmpPath, stagePath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("stage verified update: %w", err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "version"), []byte(release.TagName+"\n"), 0600); err != nil {
		_ = os.Remove(stagePath)
		return fmt.Errorf("write staged version: %w", err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "sha256"), []byte(expected+"\n"), 0600); err != nil {
		_ = os.Remove(stagePath)
		_ = os.Remove(filepath.Join(stageDir, "version"))
		return fmt.Errorf("write staged checksum: %w", err)
	}
	return nil
}

func (c Client) StageForRestart(ctx context.Context, release *Release, dataDir string) error {
	if err := c.Stage(ctx, release, dataDir); err != nil {
		return err
	}
	return &ExitError{Code: 75, Err: errors.New("verified update staged; restart the service to apply it")}
}

func (c Client) ApplyStaged(ctx context.Context, currentVersion, buildEpoch, dataDir, executable string) (changed bool, resultErr error) {
	stageDir := filepath.Join(dataDir, "update")
	stagePath := filepath.Join(stageDir, c.ProjectName+".new")
	versionPath := filepath.Join(stageDir, "version")
	if executable != "" {
		currentPath, err := filepath.EvalSymlinks(executable)
		if err != nil {
			return false, fmt.Errorf("resolve current executable: %w", err)
		}
		if err := rejectPendingReplacement(currentPath); err != nil {
			return false, err
		}
	}
	info, err := os.Lstat(stagePath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		_ = removeStagedUpdate(stageDir, c.ProjectName)
		return false, errors.New("staged update file is unavailable")
	}
	versionBytes, err := os.ReadFile(versionPath)
	if err != nil {
		_ = removeStagedUpdate(stageDir, c.ProjectName)
		return false, errors.New("staged update version is unavailable")
	}
	version := strings.TrimSpace(string(versionBytes))
	if version == "" {
		_ = removeStagedUpdate(stageDir, c.ProjectName)
		return false, errors.New("staged update version is invalid")
	}
	release, err := c.releaseByTag(ctx, version)
	if err != nil || release == nil {
		_ = removeStagedUpdate(stageDir, c.ProjectName)
		if err != nil {
			return false, fmt.Errorf("verify staged release: %w", err)
		}
		return false, errors.New("staged release no longer exists")
	}
	if !releaseIsNewer(release, currentVersion, buildEpoch) {
		_ = removeStagedUpdate(stageDir, c.ProjectName)
		return false, errors.New("staged update is not newer than the running version")
	}
	_, checksum, err := c.releaseAssets(release)
	if err != nil {
		_ = removeStagedUpdate(stageDir, c.ProjectName)
		return false, err
	}
	asset, _, err := c.releaseAssets(release)
	if err != nil {
		_ = removeStagedUpdate(stageDir, c.ProjectName)
		return false, err
	}
	expected, err := c.fetchChecksum(ctx, checksum.BrowserDownloadURL, asset.Name)
	if err != nil {
		_ = removeStagedUpdate(stageDir, c.ProjectName)
		return false, err
	}
	if executable == "" {
		_ = removeStagedUpdate(stageDir, c.ProjectName)
		return false, errors.New("current executable path is required")
	}
	currentPath, err := filepath.EvalSymlinks(executable)
	if err != nil {
		_ = removeStagedUpdate(stageDir, c.ProjectName)
		return false, fmt.Errorf("resolve current executable: %w", err)
	}
	protectedPath, err := copyStagedBinary(dataDir, c.ProjectName, currentPath)
	if err != nil {
		_ = removeStagedUpdate(stageDir, c.ProjectName)
		return false, err
	}
	defer func() {
		if removeErr := os.Remove(protectedPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove protected staged update: %w", removeErr))
		}
	}()
	if err := verifyChecksum(protectedPath, expected); err != nil {
		_ = removeStagedUpdate(stageDir, c.ProjectName)
		return false, fmt.Errorf("protected staged update failed official checksum verification: %w", err)
	}
	if err := clearReadyMarker(dataDir, version); err != nil {
		_ = removeStagedUpdate(stageDir, c.ProjectName)
		return false, fmt.Errorf("clear stale update readiness marker: %w", err)
	}
	if err := replaceBinaryWithPending(currentPath, protectedPath, currentVersion, version); err != nil {
		_ = removeStagedUpdate(stageDir, c.ProjectName)
		return false, err
	}
	if err := setUpdateAttemptEnvironment(c.ProjectName, version); err != nil {
		return true, fmt.Errorf("set update attempt marker: %w", err)
	}
	if err := removeStagedUpdate(stageDir, c.ProjectName); err != nil {
		return true, fmt.Errorf("remove applied update files: %w", err)
	}
	return true, nil
}

// WriteReadyMarker records that the candidate passed its local startup check.
func (c Client) WriteReadyMarker(dataDir, version string) error {
	if dataDir == "" || !updateAttemptVersion.MatchString(version) {
		return errors.New("update data directory and valid version are required")
	}
	return writeReadyMarker(dataDir, version)
}

// UpdateAttemptEnvironmentName returns the internal environment marker name.
func UpdateAttemptEnvironmentName(projectName string) string {
	if projectName == "" || filepath.Base(projectName) != projectName {
		return ""
	}
	return strings.ToUpper(strings.ReplaceAll(projectName, "-", "_")) + "_UPDATE_ATTEMPT"
}

func replaceBinaryWithPending(currentPath, newBinaryPath, previousVersion, attemptedVersion string) error {
	if !updateAttemptVersion.MatchString(previousVersion) || !updateAttemptVersion.MatchString(attemptedVersion) {
		return errors.New("previous and attempted update versions are required")
	}
	currentPath, err := filepath.Abs(currentPath)
	if err != nil {
		return fmt.Errorf("resolve current executable path: %w", err)
	}
	currentInfo, err := os.Lstat(currentPath)
	if err != nil {
		return fmt.Errorf("inspect current executable: %w", err)
	}
	if !currentInfo.Mode().IsRegular() || currentInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("current executable must be a regular non-symlink file")
	}
	if err := rejectPendingReplacement(currentPath); err != nil {
		return err
	}
	previousPath := currentPath + ".previous"
	if err := preservePreviousBinary(currentPath, previousPath); err != nil {
		return err
	}
	pending := pendingUpdateRecord{
		PreviousVersion:  previousVersion,
		AttemptedVersion: attemptedVersion,
		InstallPath:      currentPath,
	}
	if runtime.GOOS == "windows" {
		pending.Attempt = attemptedVersion
	}
	pendingPath := currentPath + ".update-pending.json"
	if err := writePendingUpdateRecord(pendingPath, pending); err != nil {
		if removeErr := os.Remove(previousPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return fmt.Errorf("write pending update record: %v; remove preserved binary: %w", err, removeErr)
		}
		return err
	}
	if err := replaceBinary(currentPath, newBinaryPath); err != nil {
		if restoreErr := replaceBinary(currentPath, previousPath); restoreErr != nil {
			return fmt.Errorf("install update failed: %v; restore previous binary failed: %w; pending record and backup retained", err, restoreErr)
		}
		if removeErr := os.Remove(pendingPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return fmt.Errorf("install update failed: %v; remove pending record after rollback: %w", err, removeErr)
		}
		if removeErr := os.Remove(previousPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return fmt.Errorf("install update failed: %v; remove preserved binary after rollback: %w", err, removeErr)
		}
		return err
	}
	return nil
}

func rejectPendingReplacement(currentPath string) error {
	for _, path := range []string{currentPath + ".update-pending.json", currentPath + ".previous"} {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect pending update state: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("pending update state is not a regular file")
		}
		return errors.New("a prior update is still pending; preserve it for startup recovery")
	}
	return nil
}

func preservePreviousBinary(currentPath, previousPath string) (resultErr error) {
	if _, err := os.Lstat(previousPath); err == nil {
		return errors.New("a prior update backup already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect previous binary path: %w", err)
	}
	copyPath, err := copyBesideExecutable(currentPath, currentPath)
	if err != nil {
		return fmt.Errorf("preserve previous binary: %w", err)
	}
	defer func() {
		if err := os.Remove(copyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove temporary previous binary: %w", err))
		}
	}()
	if err := renameFileNoReplace(copyPath, previousPath); err != nil {
		return fmt.Errorf("install previous binary backup: %w", err)
	}
	return nil
}

func writePendingUpdateRecord(path string, pending pendingUpdateRecord) (resultErr error) {
	if path == "" || pending.PreviousVersion == "" || pending.AttemptedVersion == "" || pending.InstallPath == "" || !updateAttemptVersion.MatchString(pending.AttemptedVersion) || (pending.Attempt != "" && pending.Attempt != pending.AttemptedVersion) {
		return errors.New("pending update record fields are invalid")
	}
	encoded, err := json.Marshal(pending)
	if err != nil {
		return fmt.Errorf("encode pending update record: %w", err)
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".update-pending-*.tmp")
	if err != nil {
		return fmt.Errorf("create pending update record: %w", err)
	}
	temporaryPath := file.Name()
	defer func() {
		if err := os.Remove(temporaryPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove pending update temporary file: %w", err))
		}
	}()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return fmt.Errorf("protect pending update record: %w", err)
	}
	if _, err := file.Write(append(encoded, '\n')); err != nil {
		_ = file.Close()
		return fmt.Errorf("write pending update record: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync pending update record: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close pending update record: %w", err)
	}
	if err := renameFileNoReplace(temporaryPath, path); err != nil {
		return fmt.Errorf("install pending update record: %w", err)
	}
	return nil
}

func (c Client) RestartSelf() error {
	return restartSelf(os.Args[1:])
}

func (c Client) RestartSelfWithArgs(args []string) error {
	return restartSelf(args)
}

type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("operation requested exit status %d", e.Code)
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error { return e.Err }

func (e *ExitError) ExitCode() int { return e.Code }

func (c Client) releaseByTag(ctx context.Context, tag string) (*Release, error) {
	base := strings.TrimRight(c.APIBase, "/")
	if base == "" {
		base = "https://api.github.com"
	}
	endpoint := base + "/repos/" + c.Repository + "/releases/tags/" + url.PathEscape(tag)
	release, status, err := c.fetchRelease(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, nil
	}
	return release, nil
}

func (c Client) releaseAssets(release *Release) (Asset, Asset, error) {
	name := c.ProjectName + "-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	var binary, checksum Asset
	for _, asset := range release.Assets {
		switch asset.Name {
		case name:
			binary = asset
		case "sha256.txt":
			checksum = asset
		}
	}
	if binary.Name == "" || checksum.Name == "" {
		return Asset{}, Asset{}, fmt.Errorf("release %q lacks the required %s binary or sha256.txt", release.TagName, name)
	}
	if !trustedReleaseURL(binary.BrowserDownloadURL) || !trustedReleaseURL(checksum.BrowserDownloadURL) {
		return Asset{}, Asset{}, errors.New("release contains an untrusted download URL")
	}
	return binary, checksum, nil
}

func (c Client) fetchRelease(ctx context.Context, endpoint string) (release *Release, status int, resultErr error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("User-Agent", "usenexus-updater")
	response, err := c.client().Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close release response: %w", err))
		}
	}()
	if response.StatusCode == http.StatusNotFound {
		return nil, response.StatusCode, nil
	}
	if response.StatusCode != http.StatusOK {
		return nil, response.StatusCode, fmt.Errorf("release API returned HTTP %d", response.StatusCode)
	}
	var releaseData Release
	if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&releaseData); err != nil {
		return nil, response.StatusCode, fmt.Errorf("decode release response: %w", err)
	}
	return &releaseData, response.StatusCode, nil
}

func (c Client) fetchReleases(ctx context.Context, endpoint string) ([]Release, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	all := make([]Release, 0)
	for page := 1; page <= 100; page++ {
		query := parsed.Query()
		query.Set("per_page", "100")
		query.Set("page", strconv.Itoa(page))
		parsed.RawQuery = query.Encode()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
		if err != nil {
			return nil, err
		}
		request.Header.Set("Accept", "application/vnd.github+json")
		request.Header.Set("User-Agent", "usenexus-updater")
		response, err := c.client().Do(request)
		if err != nil {
			return nil, err
		}
		if response.StatusCode == http.StatusNotFound {
			if err := response.Body.Close(); err != nil {
				return nil, fmt.Errorf("close release response: %w", err)
			}
			if page == 1 {
				return nil, nil
			}
			return all, nil
		}
		if response.StatusCode != http.StatusOK {
			status := response.StatusCode
			if err := response.Body.Close(); err != nil {
				return nil, fmt.Errorf("release API returned HTTP %d; close response: %w", status, err)
			}
			return nil, fmt.Errorf("release API returned HTTP %d", status)
		}
		var releases []Release
		decodeErr := json.NewDecoder(io.LimitReader(response.Body, 8<<20)).Decode(&releases)
		closeErr := response.Body.Close()
		if decodeErr != nil {
			return nil, fmt.Errorf("decode releases response: %w", decodeErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close releases response: %w", closeErr)
		}
		all = append(all, releases...)
		if len(releases) < 100 {
			return all, nil
		}
	}
	return nil, errors.New("release API returned more than 10,000 releases")
}

func (c Client) download(ctx context.Context, assetURL, path string) (resultErr error) {
	if !trustedReleaseURL(assetURL) {
		return errors.New("update download URL is not trusted")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, assetURL, nil)
	if err != nil {
		return err
	}
	response, err := c.client().Do(request)
	if err != nil {
		return fmt.Errorf("download update: %w", err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close update response: %w", err))
		}
	}()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("update download returned HTTP %d", response.StatusCode)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("create update download: %w", err)
	}
	_, copyErr := io.Copy(file, io.LimitReader(response.Body, 256<<20))
	syncErr := file.Sync()
	closeErr := file.Close()
	if copyErr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("write update download: %w", copyErr)
	}
	if syncErr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("sync update download: %w", syncErr)
	}
	if closeErr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("close update download: %w", closeErr)
	}
	return nil
}

func (c Client) fetchChecksum(ctx context.Context, checksumURL, assetName string) (checksum string, resultErr error) {
	if !trustedReleaseURL(checksumURL) {
		return "", errors.New("checksum URL is not trusted")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumURL, nil)
	if err != nil {
		return "", err
	}
	response, err := c.client().Do(request)
	if err != nil {
		return "", fmt.Errorf("download checksum: %w", err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close checksum response: %w", err))
		}
	}()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("checksum download returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == assetName && len(fields[0]) == sha256.Size*2 {
			if _, err := hex.DecodeString(fields[0]); err == nil {
				return strings.ToLower(fields[0]), nil
			}
		}
	}
	return "", fmt.Errorf("checksum asset has no valid entry for %s", assetName)
}

func (c Client) client() *http.Client {
	client := http.Client{Timeout: 30 * time.Second}
	if c.HTTPClient != nil {
		client = *c.HTTPClient
		if client.Timeout == 0 {
			client.Timeout = 30 * time.Second
		}
	}
	redirectPolicy := client.CheckRedirect
	client.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if err := validateRedirect(request, via); err != nil {
			return err
		}
		if redirectPolicy != nil {
			return redirectPolicy(request, via)
		}
		return nil
	}
	return &client
}

func (c Client) tempDirectory() (string, error) {
	org, internal := c.TempOrg, c.Internal
	if org == "" {
		org = "webappsgo"
	}
	if internal == "" {
		internal = "usenexus"
	}
	directory, err := os.MkdirTemp(filepath.Join(os.TempDir(), org), internal+"-")
	if err != nil && errors.Is(err, os.ErrNotExist) {
		if mkdirErr := os.MkdirAll(filepath.Join(os.TempDir(), org), 0755); mkdirErr != nil {
			return "", fmt.Errorf("create updater temp namespace: %w", mkdirErr)
		}
		directory, err = os.MkdirTemp(filepath.Join(os.TempDir(), org), internal+"-")
	}
	if err != nil {
		return "", fmt.Errorf("create updater temp directory: %w", err)
	}
	return directory, nil
}

func trustedReleaseURL(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	return host == "github.com" || host == "objects.githubusercontent.com" || host == "release-assets.githubusercontent.com" || strings.HasSuffix(host, ".githubusercontent.com")
}

func validateRedirect(request *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("too many update download redirects")
	}
	if !trustedReleaseURL(request.URL.String()) {
		return errors.New("update download redirected to an untrusted host")
	}
	return nil
}

func verifyChecksum(path, expected string) (resultErr error) {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() {
		if err := file.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close update checksum file: %w", err))
		}
	}()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return err
	}
	actual := hex.EncodeToString(hash.Sum(nil))
	if actual != strings.ToLower(expected) {
		return fmt.Errorf("update checksum mismatch: expected %s, got %s", expected, actual)
	}
	return nil
}

func copyBesideExecutable(currentPath, sourcePath string) (path string, resultErr error) {
	source, err := os.Open(sourcePath)
	if err != nil {
		return "", fmt.Errorf("open verified update: %w", err)
	}
	defer func() {
		if err := source.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close verified update: %w", err))
		}
	}()
	info, err := source.Stat()
	if err != nil {
		return "", fmt.Errorf("inspect verified update: %w", err)
	}
	target, err := os.CreateTemp(filepath.Dir(currentPath), "."+filepath.Base(currentPath)+"-update-*")
	if err != nil {
		return "", fmt.Errorf("create update beside installed binary: %w", err)
	}
	path = target.Name()
	if err := target.Chmod(info.Mode().Perm()); err != nil {
		_ = target.Close()
		_ = os.Remove(path)
		return "", err
	}
	if _, err := io.Copy(target, source); err != nil {
		_ = target.Close()
		_ = os.Remove(path)
		return "", fmt.Errorf("copy verified update: %w", err)
	}
	if err := target.Sync(); err != nil {
		_ = target.Close()
		_ = os.Remove(path)
		return "", fmt.Errorf("sync verified update: %w", err)
	}
	if err := target.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func releaseMatchesBranch(release Release, branch string) bool {
	stable := !release.Prerelease && stableTag.MatchString(release.TagName)
	beta := release.Prerelease && strings.HasSuffix(release.TagName, "-beta")
	devel := release.TagName == "devel"
	switch branch {
	case "stable":
		return stable
	case "beta":
		return stable || beta
	case "devel":
		return stable || beta || devel
	default:
		return false
	}
}

func sameVersion(left, right string) bool {
	return strings.TrimPrefix(strings.TrimSpace(left), "v") == strings.TrimPrefix(strings.TrimSpace(right), "v")
}

func isNewerRelease(release *Release, currentVersion, buildEpoch string) bool {
	if release == nil {
		return false
	}
	if release.TagName == "devel" {
		epoch, _ := strconv.ParseInt(buildEpoch, 10, 64)
		return release.PublishedAt.Unix() > epoch
	}
	return isNewerTag(release.TagName, currentVersion, buildEpoch)
}

func releaseIsNewer(release *Release, currentVersion, buildEpoch string) bool {
	if release == nil || sameVersion(release.TagName, currentVersion) {
		if release == nil || release.TagName != "devel" {
			return false
		}
	}
	epoch, _ := strconv.ParseInt(buildEpoch, 10, 64)
	if release.TagName == "devel" || currentVersion == "devel" || currentVersion == "" || currentVersion == "N/A" {
		return release.PublishedAt.Unix() > epoch
	}
	return isNewerTag(release.TagName, currentVersion, buildEpoch)
}

func isNewerTag(candidate, current, buildEpoch string) bool {
	if sameVersion(candidate, current) {
		return false
	}
	candidateParts, candidateSuffix, candidateOK := versionParts(candidate)
	currentParts, currentSuffix, currentOK := versionParts(current)
	if candidateOK && currentOK {
		for index := range candidateParts {
			if candidateParts[index] != currentParts[index] {
				return candidateParts[index] > currentParts[index]
			}
		}
		if candidateSuffix == "" {
			return currentSuffix != ""
		}
		if currentSuffix == "" {
			return false
		}
		return candidateSuffix > currentSuffix
	}
	if current == "" || current == "devel" || current == "N/A" {
		if candidate == "devel" {
			epoch, _ := strconv.ParseInt(buildEpoch, 10, 64)
			return epoch > 0
		}
		return true
	}
	return false
}

func versionParts(value string) ([3]int, string, bool) {
	var parts [3]int
	value = strings.TrimPrefix(strings.TrimSpace(value), "v")
	suffix := ""
	if index := strings.Index(value, "+"); index >= 0 {
		value = value[:index]
	}
	if index := strings.Index(value, "-"); index >= 0 {
		suffix = value[index+1:]
		value = value[:index]
	}
	segments := strings.Split(value, ".")
	if len(segments) != len(parts) {
		return parts, "", false
	}
	for index, segment := range segments {
		part, err := strconv.Atoi(segment)
		if err != nil || part < 0 {
			return parts, "", false
		}
		parts[index] = part
	}
	return parts, suffix, true
}

func mappingValue(mapping *yaml.Node, key string) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			return mapping.Content[index+1]
		}
	}
	return nil
}

func setMappingValue(mapping *yaml.Node, key string, value *yaml.Node) {
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			mapping.Content[index+1] = value
			return
		}
	}
	mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

func writePrivateAtomic(path string, content []byte) (resultErr error) {
	file, err := os.CreateTemp(filepath.Dir(path), ".server.yml-*.tmp")
	if err != nil {
		return fmt.Errorf("create configuration temp file: %w", err)
	}
	tmpPath := file.Name()
	defer func() {
		if err := os.Remove(tmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove configuration temporary file: %w", err))
		}
	}()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(content); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}
