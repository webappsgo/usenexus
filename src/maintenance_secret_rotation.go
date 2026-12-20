package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/paths"
	serverruntime "github.com/webappsgo/usenexus/src/runtime"
	"golang.org/x/term"
)

func runMaintenanceSecretRotation(name string, resolved paths.Paths, arguments []string, elevated bool) error {
	if len(arguments) < 2 || arguments[0] != "rotate" {
		return fmt.Errorf("usage: %s --maintenance secret rotate {installation_secret|encryption_key} --confirm {name} --reason \"…\"", name)
	}
	secretName := arguments[1]
	if secretName != "installation_secret" && secretName != "encryption_key" {
		return fmt.Errorf("secret %q cannot be rotated by this maintenance command", secretName)
	}
	confirm, reason, tokenFile, err := parseSecretRotationArguments(arguments[2:])
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(reason)) < 10 || len(strings.TrimSpace(reason)) > 500 {
		return errors.New("--reason must contain 10–500 characters")
	}
	actor := "cli:root"
	if !elevated {
		cfg, err := config.Load(filepath.Join(resolved.Config, "server.yml"))
		if err != nil {
			return fmt.Errorf("load server configuration for authorization: %w", err)
		}
		token, err := readSecretRotationToken(tokenFile)
		if err != nil {
			return err
		}
		defer clear(token)
		if len(cfg.Server.OperatorToken) == 0 || subtle.ConstantTimeCompare(token, []byte(cfg.Server.OperatorToken)) != 1 {
			return errors.New("operator token could not be verified")
		}
		actor = "cli:server.token"
	}
	interactive := term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
	if confirm == "" && interactive {
		if _, err := fmt.Fprintf(os.Stdout, "Type %s to confirm: ", secretName); err != nil {
			return fmt.Errorf("write rotation confirmation prompt: %w", err)
		}
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("read rotation confirmation: %w", err)
		}
		confirm = strings.TrimSpace(line)
	}
	if confirm != secretName {
		return fmt.Errorf("rotation confirmation must exactly match %q", secretName)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	err = serverruntime.RotateSecret(ctx, serverruntime.Options{
		ConfigDir: resolved.Config, DataDir: resolved.Data, DatabasePath: resolved.DB, LogDir: resolved.Logs,
	}, secretName, actor, strings.TrimSpace(reason))
	if err != nil {
		return err
	}
	fmt.Printf("%s rotated successfully.\n", strings.ReplaceAll(secretName, "_", " "))
	return nil
}

func parseSecretRotationArguments(arguments []string) (confirm, reason, tokenFile string, resultErr error) {
	for index := 0; index < len(arguments); index++ {
		argument := arguments[index]
		name, value, hasValue := strings.Cut(strings.TrimPrefix(argument, "--"), "=")
		if !strings.HasPrefix(argument, "--") {
			return "", "", "", fmt.Errorf("unexpected secret rotation argument %q", argument)
		}
		if !hasValue {
			if index+1 >= len(arguments) {
				return "", "", "", fmt.Errorf("--%s requires a value", name)
			}
			index++
			value = arguments[index]
		}
		switch name {
		case "confirm":
			if confirm != "" {
				return "", "", "", errors.New("--confirm may be specified only once")
			}
			confirm = value
		case "reason":
			if reason != "" {
				return "", "", "", errors.New("--reason may be specified only once")
			}
			reason = value
		case "token-file":
			if tokenFile != "" {
				return "", "", "", errors.New("--token-file may be specified only once")
			}
			tokenFile = value
		default:
			return "", "", "", fmt.Errorf("unknown secret rotation option --%s", name)
		}
	}
	if reason == "" {
		return "", "", "", errors.New("--reason is required")
	}
	return confirm, reason, tokenFile, nil
}

func readSecretRotationToken(tokenFile string) ([]byte, error) {
	if tokenFile == "" && term.IsTerminal(int(os.Stdin.Fd())) {
		if _, err := fmt.Fprint(os.Stdout, "Operator token: "); err != nil {
			return nil, fmt.Errorf("write operator token prompt: %w", err)
		}
		token, err := term.ReadPassword(int(os.Stdin.Fd()))
		if _, writeErr := fmt.Fprintln(os.Stdout); writeErr != nil {
			return nil, errors.Join(err, fmt.Errorf("write prompt newline: %w", writeErr))
		}
		return token, err
	}
	if tokenFile == "-" {
		data, err := io.ReadAll(io.LimitReader(os.Stdin, 4097))
		return []byte(strings.TrimSpace(string(data))), err
	}
	if tokenFile == "" {
		return nil, errors.New("non-root authorization requires --token-file - or a protected token file")
	}
	info, err := os.Stat(tokenFile)
	if err != nil {
		return nil, fmt.Errorf("inspect operator token file: %w", err)
	}
	if info.Mode().Perm() != 0600 || !info.Mode().IsRegular() {
		return nil, errors.New("operator token file must be a regular file with mode 0600")
	}
	data, err := os.ReadFile(tokenFile)
	if err != nil {
		return nil, fmt.Errorf("read operator token file: %w", err)
	}
	return []byte(strings.TrimSpace(string(data))), nil
}
