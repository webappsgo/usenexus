package server

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/secret"
	"github.com/webappsgo/usenexus/src/server/store"
)

// RecoverInstallationSecretRotation resumes the durable installation-secret
// migration and writes its audit event before removing the recovery intent.
func (a *App) RecoverInstallationSecretRotation(ctx context.Context, appendAudit func(context.Context, audit.Entry) error) error {
	if a.Store == nil {
		return errors.New("installation secret rotation store is unavailable")
	}
	if _, err := a.Store.AppSecret(ctx, "installation_secret_rotation_audit"); errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return fmt.Errorf("check installation secret rotation recovery: %w", err)
	}
	if appendAudit == nil {
		return errors.New("installation secret rotation audit writer is unavailable")
	}
	state, err := a.Store.AppSecretRotationState(ctx, "installation_secret")
	if err != nil {
		return fmt.Errorf("load installation secret rotation state: %w", err)
	}
	if !state.HasIntent {
		return nil
	}
	currentKey, err := base64.RawStdEncoding.DecodeString(state.Current.Value)
	if err != nil || len(currentKey) != 32 || len(a.installationSecret()) != 32 || subtle.ConstantTimeCompare(currentKey, a.installationSecret()) != 1 {
		return errors.New("loaded installation secret does not match the database rotation state")
	}
	defer clear(currentKey)
	previousKey, err := base64.RawStdEncoding.DecodeString(state.Previous.Value)
	if err != nil || len(previousKey) != 32 {
		return errors.New("previous installation secret is malformed")
	}
	defer clear(previousKey)
	if err := a.Store.ReencryptInstallationSecretColumns(ctx, previousKey, currentKey); err != nil {
		return fmt.Errorf("resume installation secret database migration: %w", err)
	}
	if err := a.reencryptInstallationSecretPGPFile(previousKey, currentKey); err != nil {
		return fmt.Errorf("resume installation secret PGP migration: %w", err)
	}
	if err := a.reencryptInstallationSecretExports(ctx, previousKey, currentKey); err != nil {
		return fmt.Errorf("resume installation secret export migration: %w", err)
	}
	actorType, actorID := rotationAuditActor(state.Intent.Actor)
	entry := audit.Entry{
		Event: "security.installation_secret_rotated", Category: "security", Severity: "warn",
		Actor: audit.Actor{Type: actorType, ID: actorID}, Source: state.Intent.Source,
		Details: map[string]any{"key": "installation_secret", "recovered": true, "initiated_by": state.Intent.Actor},
		Reason:  state.Intent.Reason, Result: "success",
	}
	if err := appendAudit(ctx, entry); err != nil {
		return fmt.Errorf("append recovered installation secret rotation audit event: %w", err)
	}
	if err := a.Store.CompleteAppSecretRotation(ctx, "installation_secret", state.Intent); err != nil {
		return fmt.Errorf("complete installation secret rotation recovery: %w", err)
	}
	return nil
}

func rotationAuditActor(actor string) (string, string) {
	actorType, actorID, found := strings.Cut(strings.TrimSpace(actor), ":")
	if !found || actorID == "" || (actorType != "admin" && actorType != "user") {
		return "system", ""
	}
	return actorType, actorID
}

func (a *App) reencryptInstallationSecretPGPFile(previousKey, currentKey []byte) error {
	directory := a.securityPGPDirectory()
	activePath := filepath.Join(directory, "pgp.priv.asc.enc")
	stagedPath := activePath + ".installation-secret.new"
	activeData, activeErr := os.ReadFile(activePath)
	if activeErr != nil && !errors.Is(activeErr, os.ErrNotExist) {
		return fmt.Errorf("read encrypted PGP private key: %w", activeErr)
	}
	stagedData, stagedErr := os.ReadFile(stagedPath)
	if stagedErr != nil && !errors.Is(stagedErr, os.ErrNotExist) {
		return fmt.Errorf("read staged encrypted PGP private key: %w", stagedErr)
	}
	if errors.Is(activeErr, os.ErrNotExist) && errors.Is(stagedErr, os.ErrNotExist) {
		return nil
	}
	oldApp := &App{ConfigPath: a.ConfigPath, installationKey: previousKey}
	newApp := &App{ConfigPath: a.ConfigPath, installationKey: currentKey}
	if stagedErr == nil {
		if _, err := newApp.decryptSecurityPGPPrivate(stagedData); err == nil {
			return installInstallationSecretPGPStage(stagedPath, activePath, directory)
		}
		if _, err := oldApp.decryptSecurityPGPPrivate(stagedData); err != nil {
			return errors.New("staged PGP private key is unreadable with either installation secret")
		}
		activeData = stagedData
	}
	if activeErr == nil && stagedErr != nil {
		if _, err := newApp.decryptSecurityPGPPrivate(activeData); err == nil {
			return nil
		}
	}
	plaintext, err := oldApp.decryptSecurityPGPPrivate(activeData)
	if err != nil {
		return fmt.Errorf("decrypt PGP private key with previous installation secret: %w", err)
	}
	defer clear(plaintext)
	wrapped, err := newApp.encryptSecurityPGPPrivate(plaintext)
	if err != nil {
		return fmt.Errorf("encrypt PGP private key with current installation secret: %w", err)
	}
	defer clear(wrapped)
	if err := writeSecurityPGPAtomic(stagedPath, wrapped, 0600); err != nil {
		return err
	}
	return installInstallationSecretPGPStage(stagedPath, activePath, directory)
}

func installInstallationSecretPGPStage(stagedPath, activePath, directory string) error {
	if err := os.Remove(activePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("replace encrypted PGP private key: %w", err)
	}
	if err := os.Rename(stagedPath, activePath); err != nil {
		return fmt.Errorf("install re-encrypted PGP private key: %w", err)
	}
	return syncSecurityPGPDirectory(directory)
}

func (a *App) reencryptInstallationSecretExports(ctx context.Context, previousKey, currentKey []byte) error {
	if err := a.Store.EnsureUserDataRequestSchema(ctx); err != nil {
		return fmt.Errorf("initialize user data export records: %w", err)
	}
	paths := make([]string, 0)
	if err := a.Store.Read(ctx, store.UsersOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		rows, err := db.QueryContext(ctx, a.Store.Bind(`SELECT file_path FROM user_data_requests WHERE kind = 'export' AND file_path <> '' ORDER BY id`))
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var path string
			if err := rows.Scan(&path); err != nil {
				return err
			}
			paths = append(paths, path)
		}
		return rows.Err()
	}); err != nil {
		return err
	}
	root, err := filepath.Abs(filepath.Join(a.DataDir, "privacy", "exports"))
	if err != nil {
		return fmt.Errorf("resolve user data export directory: %w", err)
	}
	resolvedRoot := root
	if len(paths) > 0 {
		resolvedRoot, err = filepath.EvalSymlinks(root)
		if err != nil {
			return fmt.Errorf("resolve user data export directory: %w", err)
		}
	}
	for _, path := range paths {
		absolute, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, absolute)
		if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
			return errors.New("stored user data export path is outside its export directory")
		}
		resolvedPath, err := filepath.EvalSymlinks(absolute)
		if err != nil {
			return fmt.Errorf("resolve stored user data export: %w", err)
		}
		resolvedRelative, err := filepath.Rel(resolvedRoot, resolvedPath)
		if err != nil || resolvedRelative == "." || resolvedRelative == ".." || strings.HasPrefix(resolvedRelative, ".."+string(os.PathSeparator)) {
			return errors.New("resolved user data export path is outside its export directory")
		}
		info, err := os.Lstat(absolute)
		if err != nil {
			return fmt.Errorf("inspect stored user data export: %w", err)
		}
		if !info.Mode().IsRegular() {
			return errors.New("stored user data export is not a regular file")
		}
		ciphertext, err := os.ReadFile(absolute)
		if err != nil {
			return fmt.Errorf("read stored user data export: %w", err)
		}
		if plaintext, err := secret.Decrypt(currentKey, ciphertext); err == nil {
			clear(plaintext)
			continue
		}
		plaintext, err := secret.Decrypt(previousKey, ciphertext)
		if err != nil {
			return fmt.Errorf("decrypt stored user data export: %w", err)
		}
		wrapped, err := secret.Encrypt(currentKey, plaintext)
		clear(plaintext)
		if err != nil {
			return fmt.Errorf("reencrypt stored user data export: %w", err)
		}
		if err := writeInstallationSecretFile(absolute, wrapped); err != nil {
			clear(wrapped)
			return err
		}
		clear(wrapped)
	}
	return nil
}

func writeInstallationSecretFile(path string, data []byte) (resultErr error) {
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, ".usenexus-secret-*")
	if err != nil {
		return fmt.Errorf("create staged encrypted export: %w", err)
	}
	temporary := file.Name()
	defer func() {
		if err := os.Remove(temporary); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove staged encrypted export: %w", err))
		}
	}()
	if err := file.Chmod(0600); err != nil {
		return errors.Join(fmt.Errorf("protect staged encrypted export: %w", err), file.Close())
	}
	if _, err := file.Write(data); err != nil {
		return errors.Join(fmt.Errorf("write staged encrypted export: %w", err), file.Close())
	}
	if err := file.Sync(); err != nil {
		return errors.Join(fmt.Errorf("sync staged encrypted export: %w", err), file.Close())
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close staged encrypted export: %w", err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("replace encrypted export: %w", err)
	}
	if err := os.Rename(temporary, path); err != nil {
		return fmt.Errorf("install encrypted export: %w", err)
	}
	directoryHandle, err := os.Open(directory)
	if err != nil {
		return fmt.Errorf("open encrypted export directory: %w", err)
	}
	defer func() {
		if err := directoryHandle.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close encrypted export directory: %w", err))
		}
	}()
	if err := directoryHandle.Sync(); err != nil {
		return fmt.Errorf("sync encrypted export directory: %w", err)
	}
	return nil
}
