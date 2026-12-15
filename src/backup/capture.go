package backup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
	"gopkg.in/yaml.v3"
)

// CaptureDatabaseFiles snapshots both local databases and exports app secrets.
// Remote database rows are not included; app_secrets are exported for every driver.
func CaptureDatabaseFiles(ctx context.Context, database *store.Store, snapshotDir string) ([]InputFile, error) {
	if database == nil {
		return nil, errors.New("database store is required")
	}
	if snapshotDir == "" {
		return nil, errors.New("database snapshot directory is required")
	}
	if err := os.MkdirAll(snapshotDir, 0700); err != nil {
		return nil, fmt.Errorf("create private database snapshot directory: %w", err)
	}
	if err := os.Chmod(snapshotDir, 0700); err != nil {
		return nil, fmt.Errorf("protect database snapshot directory: %w", err)
	}
	files := make([]InputFile, 0, 3)
	if database.IsSQLite() {
		for _, item := range []struct {
			owner store.DatabaseOwner
			name  string
		}{{store.ServerOwner, "server.db"}, {store.UsersOwner, "users.db"}} {
			temporaryPath := filepath.Join(snapshotDir, item.name)
			if err := database.SnapshotSQLite(ctx, item.owner, temporaryPath); err != nil {
				return nil, fmt.Errorf("snapshot %s: %w", item.name, err)
			}
			data, err := os.ReadFile(temporaryPath)
			if err != nil {
				return nil, fmt.Errorf("read %s snapshot: %w", item.name, err)
			}
			modifiedAt, err := database.SQLiteModifiedAt(item.owner)
			if err != nil {
				return nil, fmt.Errorf("read %s snapshot time: %w", item.name, err)
			}
			files = append(files, InputFile{Path: item.name, Data: data, MTime: modifiedAt})
		}
	}
	appSecrets, err := database.ExportAppSecrets(ctx)
	if err != nil {
		return nil, fmt.Errorf("export application secrets: %w", err)
	}
	files = append(files, InputFile{Path: "app_secrets.json", Data: appSecrets, MTime: time.Unix(0, 0).UTC()})
	return files, nil
}

// CaptureConfig reads the stable configuration payload for a full backup.
// Secrets are copied only after the two backup-sensitive values are blanked.
func CaptureConfig(configDir string, includeSSL bool) ([]InputFile, error) {
	return CaptureConfigWithSettings(configDir, includeSSL, config.Config{})
}

// CaptureConfigWithSettings also captures connection TLS files referenced by
// the active configuration, even when the full SSL directory is omitted.
func CaptureConfigWithSettings(configDir string, includeSSL bool, settings config.Config) ([]InputFile, error) {
	if configDir == "" {
		return nil, errors.New("configuration directory is required")
	}
	configDir, err := filepath.Abs(configDir)
	if err != nil {
		return nil, fmt.Errorf("resolve configuration directory: %w", err)
	}
	files := make([]InputFile, 0)
	serverPath := filepath.Join(configDir, "server.yml")
	serverFile, err := captureFile(configDir, serverPath)
	if err != nil {
		return nil, fmt.Errorf("capture server.yml: %w", err)
	}
	files = append(files, serverFile)
	for _, name := range []string{"server.d", "assets", "template"} {
		captured, err := captureTree(configDir, name)
		if err != nil {
			return nil, err
		}
		files = append(files, captured...)
	}
	if includeSSL {
		captured, err := captureTree(configDir, "ssl")
		if err != nil {
			return nil, err
		}
		files = append(files, captured...)
	}
	for _, item := range []struct{ setting, name string }{
		{"server.database.ssl_ca", settings.Database.SSLCA},
		{"server.database.ssl_cert", settings.Database.SSLCert},
		{"server.database.ssl_key", settings.Database.SSLKey},
		{"server.cache.tls_ca", settings.Server.Cache.TLSCA},
		{"server.cache.tls_cert", settings.Server.Cache.TLSCert},
		{"server.cache.tls_key", settings.Server.Cache.TLSKey},
		{"server.logs.remote.syslog.tls.ca_file", settings.Server.Logs.Remote.Syslog.TLS.CAFile},
		{"server.logs.remote.syslog.tls.client_cert_file", settings.Server.Logs.Remote.Syslog.TLS.ClientCertFile},
		{"server.logs.remote.syslog.tls.client_key_file", settings.Server.Logs.Remote.Syslog.TLS.ClientKeyFile},
	} {
		if item.name == "" {
			continue
		}
		name := filepath.FromSlash(item.name)
		if !filepath.IsLocal(name) || filepath.Clean(name) != name {
			return nil, fmt.Errorf("%s must name a file inside config_dir/ssl", item.setting)
		}
		path := filepath.Join(configDir, "ssl", name)
		captured, err := captureFile(configDir, path)
		if err != nil {
			return nil, fmt.Errorf("capture referenced TLS file %s: %w", item.setting, err)
		}
		files = append(files, captured)
	}
	certPath, certName, certExternal, err := externalTLSFile(configDir, settings.Server.SSL.Cert, "server-cert.pem")
	if err != nil {
		return nil, err
	}
	keyPath, keyName, keyExternal, err := externalTLSFile(configDir, settings.Server.SSL.Key, "server-key.pem")
	if err != nil {
		return nil, err
	}
	if certExternal || keyExternal {
		for _, pair := range []struct {
			path     string
			name     string
			external bool
		}{{certPath, certName, certExternal}, {keyPath, keyName, keyExternal}} {
			if !pair.external {
				continue
			}
			file, err := captureExternalFile(pair.path, pair.name)
			if err != nil {
				return nil, fmt.Errorf("capture external server TLS file: %w", err)
			}
			files = append(files, file)
		}
		certRewritten, keyRewritten := false, false
		for index := range files {
			if files[index].Path != "server.yml" && !strings.HasPrefix(files[index].Path, "server.d/") {
				continue
			}
			if !strings.HasSuffix(files[index].Path, ".yml") && !strings.HasSuffix(files[index].Path, ".yaml") {
				continue
			}
			var certChanged, keyChanged bool
			files[index].Data, certChanged, keyChanged, err = rewriteExternalTLSPaths(files[index].Data, settings.Server.SSL.Cert, settings.Server.SSL.Key, certExternal, keyExternal)
			if err != nil {
				return nil, fmt.Errorf("rewrite external TLS paths in %s: %w", files[index].Path, err)
			}
			certRewritten = certRewritten || certChanged
			keyRewritten = keyRewritten || keyChanged
		}
		if certExternal && !certRewritten || keyExternal && !keyRewritten {
			return nil, errors.New("external server.ssl certificate or key setting was not found in backed up configuration")
		}
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	if _, err := os.Lstat(secretsPath); err == nil {
		secretFile, err := captureFile(configDir, secretsPath)
		if err != nil {
			return nil, fmt.Errorf("capture secrets.yml: %w", err)
		}
		secretFile.Data, err = redactBackupSecrets(secretFile.Data)
		if err != nil {
			return nil, fmt.Errorf("redact backup secrets: %w", err)
		}
		files = append(files, secretFile)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect secrets.yml: %w", err)
	}
	deduplicated := make([]InputFile, 0, len(files))
	byPath := make(map[string]InputFile, len(files))
	for _, file := range files {
		if previous, exists := byPath[file.Path]; exists {
			if string(previous.Data) != string(file.Data) {
				return nil, fmt.Errorf("backup path %s has conflicting contents", file.Path)
			}
			continue
		}
		byPath[file.Path] = file
		deduplicated = append(deduplicated, file)
	}
	sort.Slice(deduplicated, func(i, j int) bool { return deduplicated[i].Path < deduplicated[j].Path })
	return deduplicated, nil
}

func externalTLSFile(configDir, name, archiveName string) (string, string, bool, error) {
	if name == "" {
		return "", "", false, nil
	}
	path := name
	if !filepath.IsAbs(path) {
		clean := filepath.Clean(path)
		if clean == "ssl" || strings.HasPrefix(clean, "ssl"+string(filepath.Separator)) {
			path = filepath.Join(configDir, clean)
		} else {
			path = filepath.Join(configDir, "ssl", clean)
		}
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return "", "", false, err
	}
	sslRoot, err := filepath.Abs(filepath.Join(configDir, "ssl"))
	if err != nil {
		return "", "", false, err
	}
	relative, err := filepath.Rel(sslRoot, path)
	if err != nil {
		return "", "", false, err
	}
	external := relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative)
	if external {
		return path, "ssl-external/" + archiveName, true, nil
	}
	return "", "", false, nil
}

func captureExternalFile(path, archiveName string) (InputFile, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return InputFile{}, err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return InputFile{}, err
	}
	if !info.Mode().IsRegular() {
		return InputFile{}, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := os.ReadFile(resolved)
	if err != nil {
		return InputFile{}, err
	}
	return InputFile{Path: filepath.ToSlash(archiveName), Data: data, MTime: info.ModTime().UTC().Truncate(time.Second)}, nil
}

func rewriteExternalTLSPaths(data []byte, configuredCert, configuredKey string, certExternal, keyExternal bool) ([]byte, bool, bool, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, false, false, err
	}
	if len(document.Content) == 0 {
		return data, false, false, nil
	}
	server := mappingValue(document.Content[0], "server")
	ssl := mappingValue(server, "ssl")
	if ssl == nil {
		return data, false, false, nil
	}
	cert, key := mappingValue(ssl, "cert"), mappingValue(ssl, "key")
	certChanged := certExternal && cert != nil && cert.Value == configuredCert
	keyChanged := keyExternal && key != nil && key.Value == configuredKey
	if certChanged {
		cert.Kind, cert.Tag, cert.Value, cert.Content = yaml.ScalarNode, "!!str", "ssl/server-cert.pem", nil
	}
	if keyChanged {
		key.Kind, key.Tag, key.Value, key.Content = yaml.ScalarNode, "!!str", "ssl/server-key.pem", nil
	}
	if !certChanged && !keyChanged {
		return data, false, false, nil
	}
	encoded, err := yaml.Marshal(&document)
	return encoded, certChanged, keyChanged, err
}

func captureTree(root, relative string) ([]InputFile, error) {
	base := filepath.Join(root, filepath.FromSlash(relative))
	info, err := os.Lstat(base)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect backup directory %s: %w", relative, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("backup path %s is not a regular directory", relative)
	}
	files := make([]InputFile, 0)
	err = filepath.WalkDir(base, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("walk backup path %s: %w", relative, walkErr)
		}
		if entry.IsDir() {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			return nil
		}
		captured, err := captureFile(root, path)
		if err != nil {
			return err
		}
		files = append(files, captured)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

func captureFile(root, path string) (InputFile, error) {
	relative, err := filepath.Rel(root, path)
	if err != nil {
		return InputFile{}, err
	}
	if relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return InputFile{}, fmt.Errorf("file %s is outside the configuration directory", path)
	}
	current := root
	for _, component := range strings.Split(relative, string(filepath.Separator)) {
		current = filepath.Join(current, component)
		componentInfo, err := os.Lstat(current)
		if err != nil {
			return InputFile{}, err
		}
		if componentInfo.Mode()&os.ModeSymlink != 0 {
			return InputFile{}, fmt.Errorf("%s contains a symbolic link", path)
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return InputFile{}, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return InputFile{}, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return InputFile{}, err
	}
	return InputFile{Path: filepath.ToSlash(relative), Data: data, MTime: info.ModTime().UTC().Truncate(time.Second)}, nil
}

func redactBackupSecrets(data []byte) ([]byte, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if len(document.Content) == 0 {
		return data, nil
	}
	root := mappingValue(document.Content[0], "server")
	if root == nil {
		return data, nil
	}
	for _, target := range [][]string{{"token"}, {"backup", "encryption_password"}} {
		value := root
		for _, key := range target {
			value = mappingValue(value, key)
			if value == nil {
				break
			}
		}
		if value != nil {
			value.Kind = yaml.ScalarNode
			value.Tag = "!!str"
			value.Value = ""
			value.Content = nil
		}
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}

func mappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			return node.Content[index+1]
		}
	}
	return nil
}
