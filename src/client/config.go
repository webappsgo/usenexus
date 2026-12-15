package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type clientConfig struct {
	Lang   string `yaml:"lang"`
	Server struct {
		Primary    string        `yaml:"primary"`
		Cluster    []string      `yaml:"cluster"`
		APIVersion string        `yaml:"api_version"`
		AdminPath  string        `yaml:"admin_path"`
		Timeout    durationValue `yaml:"timeout"`
		Retry      int           `yaml:"retry"`
		RetryDelay durationValue `yaml:"retry_delay"`
	} `yaml:"server"`
	Auth struct {
		Token     string `yaml:"token"`
		TokenFile string `yaml:"token_file"`
	} `yaml:"auth"`
	Output struct {
		Format string `yaml:"format"`
		Color  string `yaml:"color"`
		Emoji  *bool  `yaml:"emoji"`
	} `yaml:"output"`
	Display struct {
		Mode string `yaml:"mode"`
	} `yaml:"display"`
	TUI struct {
		Enabled bool   `yaml:"enabled"`
		Theme   string `yaml:"theme"`
		Mouse   bool   `yaml:"mouse"`
		Unicode bool   `yaml:"unicode"`
	} `yaml:"tui"`
	Update struct {
		Auto          bool   `yaml:"auto"`
		CheckInterval string `yaml:"check_interval"`
	} `yaml:"update"`
	Debug bool `yaml:"debug"`
}

type durationValue time.Duration

func (d *durationValue) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return errors.New("duration must be a scalar")
	}
	parsed, err := time.ParseDuration(node.Value)
	if err != nil {
		return err
	}
	*d = durationValue(parsed)
	return nil
}

func (d durationValue) MarshalYAML() (any, error) { return time.Duration(d).String(), nil }

func defaultConfigDir() (string, error) {
	if runtime.GOOS == "windows" {
		root := os.Getenv("APPDATA")
		if root == "" {
			return "", errors.New("APPDATA is not set")
		}
		return filepath.Join(root, "webappsgo", "usenexus"), nil
	}
	if root := os.Getenv("XDG_CONFIG_HOME"); root != "" {
		return filepath.Join(root, "webappsgo", "usenexus"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find home directory: %w", err)
	}
	return filepath.Join(home, ".config", "webappsgo", "usenexus"), nil
}

func defaultDataDir() (string, error) {
	if runtime.GOOS == "windows" {
		root := os.Getenv("LOCALAPPDATA")
		if root == "" {
			return "", errors.New("LOCALAPPDATA is not set")
		}
		return filepath.Join(root, "webappsgo", "usenexus", "data"), nil
	}
	root := os.Getenv("XDG_DATA_HOME")
	if root == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		root = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(root, "webappsgo", "usenexus"), nil
}

func defaultCacheDir() (string, error) {
	if runtime.GOOS == "windows" {
		root := os.Getenv("LOCALAPPDATA")
		if root == "" {
			return "", errors.New("LOCALAPPDATA is not set")
		}
		return filepath.Join(root, "webappsgo", "usenexus", "cache"), nil
	}
	root := os.Getenv("XDG_CACHE_HOME")
	if root == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		root = filepath.Join(home, ".cache")
	}
	return filepath.Join(root, "webappsgo", "usenexus"), nil
}

func defaultLogDir() (string, error) {
	if runtime.GOOS == "windows" {
		root := os.Getenv("LOCALAPPDATA")
		if root == "" {
			return "", errors.New("LOCALAPPDATA is not set")
		}
		return filepath.Join(root, "webappsgo", "usenexus", "log"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "log", "webappsgo", "usenexus"), nil
}

func resolveConfigPath(value string) (string, error) {
	dir, err := defaultConfigDir()
	if err != nil {
		return "", err
	}
	if value == "" {
		return filepath.Join(dir, "cli.yml"), nil
	}
	if strings.HasPrefix(value, "~") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		value = filepath.Join(home, strings.TrimLeft(strings.TrimPrefix(value, "~"), string(filepath.Separator)))
	}
	if !filepath.IsAbs(value) {
		value = filepath.Join(dir, value)
	}
	ext := filepath.Ext(value)
	if ext == ".yml" || ext == ".yaml" || ext != "" {
		return filepath.Clean(value), nil
	}
	if _, err := os.Stat(value + ".yml"); err == nil {
		return value + ".yml", nil
	}
	if _, err := os.Stat(value + ".yaml"); err == nil {
		return value + ".yaml", nil
	}
	return value + ".yml", nil
}

func loadCLIConfig(path string) (clientConfig, error) {
	cfg := clientConfig{}
	cfg.Server.APIVersion = "v1"
	cfg.Server.AdminPath = "administration"
	cfg.Server.Timeout = durationValue(30 * time.Second)
	cfg.Server.Retry = 3
	cfg.Server.RetryDelay = durationValue(time.Second)
	cfg.Output.Format = "table"
	cfg.Output.Color = "auto"
	cfg.Display.Mode = "auto"
	cfg.TUI.Enabled = true
	cfg.TUI.Theme = "dark"
	cfg.TUI.Mouse = true
	cfg.TUI.Unicode = true
	cfg.Update.CheckInterval = "per_invocation"
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return cfg, fmt.Errorf("inspect config file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return cfg, fmt.Errorf("refusing insecure config file %s; set permissions to 0600", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config file: %w", err)
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config file %s: %w", path, err)
	}
	return cfg, nil
}

func saveCLIConfig(path string, cfg clientConfig) error {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		return err
	}
	return os.Chmod(path, 0600)
}

func ensureClientDirs() error {
	configDir, err := defaultConfigDir()
	if err != nil {
		return err
	}
	dataDir, err := defaultDataDir()
	if err != nil {
		return err
	}
	cacheDir, err := defaultCacheDir()
	if err != nil {
		return err
	}
	logDir, err := defaultLogDir()
	if err != nil {
		return err
	}
	for _, dir := range []string{configDir, dataDir, cacheDir, logDir} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(dir, 0700); err != nil {
				return err
			}
		}
	}
	logPath := filepath.Join(logDir, "cli.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := logFile.Chmod(0600); err != nil {
			_ = logFile.Close()
			return err
		}
	}
	if err := logFile.Close(); err != nil {
		return err
	}
	return nil
}

func clearCachedToken(configPath string) error {
	cfg, err := loadCLIConfig(configPath)
	if err != nil {
		return err
	}
	tokenFile := cfg.Auth.TokenFile
	cfg.Auth.Token = ""
	if err := saveCLIConfig(configPath, cfg); err != nil {
		return err
	}
	dir, err := defaultConfigDir()
	if err != nil {
		return err
	}
	paths := []string{filepath.Join(dir, "token")}
	if tokenFile != "" {
		paths = append(paths, tokenFile)
	}
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
