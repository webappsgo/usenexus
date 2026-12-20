package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/paths"
	"github.com/webappsgo/usenexus/src/server/store"
)

func runMaintenanceSetupToken(resolved paths.Paths, arguments []string, output io.Writer, elevated, interactive bool) (resultErr error) {
	if !elevated {
		return errors.New("setup token rotation requires root or administrator privileges")
	}
	if !interactive || output == nil {
		return errors.New("setup token rotation requires an interactive terminal")
	}
	if len(arguments) != 0 {
		return errors.New("usage: --maintenance setup-token")
	}
	configFile, err := config.EnsureFile(resolved.Config)
	if err != nil {
		return err
	}
	cfg, err := config.Load(configFile)
	if err != nil {
		return err
	}
	databaseDSN := cfg.Database.URL
	if databaseDSN == "" {
		databaseDSN = cfg.Database.DSN
	}
	if strings.EqualFold(cfg.Database.Driver, "libsql") || strings.EqualFold(cfg.Database.Driver, "turso") || strings.HasPrefix(strings.ToLower(databaseDSN), "libsql://") || strings.HasPrefix(strings.ToLower(databaseDSN), "https://") {
		if databaseDSN == "" {
			return errors.New("libSQL requires a remote database URL")
		}
		if cfg.Database.Token != "" && !strings.Contains(databaseDSN, "authToken=") {
			separator := "?"
			if strings.Contains(databaseDSN, "?") {
				separator = "&"
			}
			databaseDSN += separator + "authToken=" + url.QueryEscape(cfg.Database.Token)
		}
	}
	dataPath := resolved.DB
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	database, err := store.Open(ctx, cfg.Database.Driver, databaseDSN, dataPath)
	if err != nil {
		return errors.New("could not open the application database; verify its configured connection and retry")
	}
	defer func() {
		if closeErr := database.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close application database after setup token rotation: %w", closeErr))
		}
	}()
	hasAdmin, err := database.HasAdmin(ctx)
	if err != nil {
		return errors.New("could not verify whether initial setup is complete")
	}
	_, setupPath, scope, err := config.ReadSetupToken(resolved.Config)
	if err != nil {
		return err
	}
	if hasAdmin && (setupPath == "" || scope == "") {
		return errors.New("setup is already complete")
	}
	token := ""
	if setupPath == "" {
		_, _, token, err = config.EnsureSetupToken(resolved.Config)
	} else {
		token, err = config.RotateSetupToken(resolved.Config)
	}
	if err != nil {
		return err
	}
	if token == "" {
		return errors.New("pending setup token could not be generated")
	}
	if _, err := fmt.Fprintf(output, "Initial usenexus setup token: %s\n", token); err != nil {
		return errors.New("the setup token was rotated but could not be displayed; rotate it again from an interactive terminal")
	}
	return nil
}
