package server

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	protonarmor "github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/webappsgo/usenexus/src/server/store"
)

func (a *App) rotateSecurityPGPKeypair(ctx context.Context) error {
	securityPGPKeyMu.Lock()
	defer securityPGPKeyMu.Unlock()
	if err := a.recoverSecurityPGPRotationLocked(ctx); err != nil {
		return fmt.Errorf("recover previous security key rotation: %w", err)
	}
	if a.Store == nil {
		return errors.New("security report store is unavailable")
	}
	oldMetadata, err := a.Store.SecurityKeyMetadata(ctx)
	if err != nil {
		return fmt.Errorf("load current security key metadata: %w", err)
	}
	oldPrivate, err := a.loadSecurityPGPPrivateKey()
	if err != nil || len(oldPrivate) != 1 {
		return errors.New("current security private key is unavailable")
	}
	if oldMetadata.Fingerprint == "" {
		return errors.New("current security key metadata is unavailable")
	}
	directory := a.securityPGPDirectory()
	stagedPublicPath := filepath.Join(directory, "pgp.pub.asc.new")
	stagedPrivatePath := filepath.Join(directory, "pgp.priv.asc.enc.new")
	cleanupStaged := func() error { return removeSecurityPGPRotationStages(stagedPublicPath, stagedPrivatePath) }
	failBeforeCommit := func(primary error) error {
		if cleanupErr := cleanupStaged(); cleanupErr != nil {
			return errors.Join(primary, fmt.Errorf("remove staged security keys: %w", cleanupErr))
		}
		return primary
	}
	newKey, err := a.generateSecurityPGPKeypairAt(stagedPublicPath, stagedPrivatePath)
	if err != nil {
		return failBeforeCommit(fmt.Errorf("generate staged security keypair: %w", err))
	}
	newPublicEntities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(newKey.Public))
	if err != nil || len(newPublicEntities) != 1 {
		return failBeforeCommit(errors.New("staged security public key is invalid"))
	}
	newPublic := newPublicEntities[0]
	identity := ""
	for name := range newPublic.Identities {
		identity = name
		break
	}
	if identity == "" {
		return failBeforeCommit(errors.New("staged security public key has no identity"))
	}
	if err := newPublic.SignIdentity(identity, oldPrivate[0], &packet.Config{DefaultHash: crypto.SHA256}); err != nil {
		return failBeforeCommit(fmt.Errorf("sign staged security public key with the previous key: %w", err))
	}
	var signedPublic bytes.Buffer
	publicWriter, err := protonarmor.Encode(&signedPublic, openpgp.PublicKeyType, nil)
	if err != nil {
		return failBeforeCommit(fmt.Errorf("prepare signed security public key: %w", err))
	}
	if err := newPublic.Serialize(publicWriter); err != nil {
		_ = publicWriter.Close()
		return failBeforeCommit(fmt.Errorf("serialize signed security public key: %w", err))
	}
	if err := publicWriter.Close(); err != nil {
		return failBeforeCommit(fmt.Errorf("finish signed security public key: %w", err))
	}
	if err := writeSecurityPGPAtomic(stagedPublicPath, signedPublic.Bytes(), 0644); err != nil {
		return failBeforeCommit(err)
	}
	rotatedAt := time.Now().UTC().Truncate(time.Second)
	metadata := store.SecurityKeyMetadata{
		Fingerprint:         newKey.Fingerprint,
		CreatedAt:           newKey.CreatedAt,
		ExpiresAt:           newKey.ExpiresAt,
		LastRotatedAt:       &rotatedAt,
		KeyserversPublished: []string{},
	}
	err = a.Store.WriteWithTimeout(ctx, store.ServerOwner, 15*time.Minute, func(txCtx context.Context, tx store.WriteTx) error {
		rows, err := tx.QueryContext(txCtx, `SELECT tracking_id FROM security_reports WHERE body_alg = ? ORDER BY tracking_id`, "pgp")
		if err != nil {
			return fmt.Errorf("list encrypted security reports: %w", err)
		}
		trackingIDs := make([]string, 0)
		for rows.Next() {
			var trackingID string
			if err := rows.Scan(&trackingID); err != nil {
				_ = rows.Close()
				return fmt.Errorf("read encrypted security report id: %w", err)
			}
			trackingIDs = append(trackingIDs, trackingID)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("iterate encrypted security reports: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close encrypted security report query: %w", err)
		}
		for _, trackingID := range trackingIDs {
			var body []byte
			if err := tx.QueryRowContext(txCtx, `SELECT body_enc FROM security_reports WHERE tracking_id = ? AND body_alg = ?`, trackingID, "pgp").Scan(&body); err != nil {
				return fmt.Errorf("read encrypted security report: %w", err)
			}
			plaintext, err := decryptSecurityReportWithPrivateKey(body, oldPrivate)
			if err != nil {
				return fmt.Errorf("decrypt retained security report: %w", err)
			}
			newCiphertext, encryptErr := encryptSecurityReportWithPublicKey(plaintext, newPublic)
			clear(plaintext)
			if encryptErr != nil {
				return fmt.Errorf("encrypt retained security report with staged key: %w", encryptErr)
			}
			if _, err := tx.ExecContext(txCtx, `UPDATE security_reports SET body_enc = ?, updated_at = ? WHERE tracking_id = ? AND body_alg = ?`, newCiphertext, rotatedAt, trackingID, "pgp"); err != nil {
				return fmt.Errorf("save re-encrypted security report: %w", err)
			}
		}
		return a.Store.SaveSecurityKeyMetadataTx(txCtx, tx, metadata)
	})
	if err != nil {
		if cleanupErr := cleanupStaged(); cleanupErr != nil {
			return fmt.Errorf("rotate security key: %v; %w", err, cleanupErr)
		}
		return fmt.Errorf("re-encrypt security reports: %w", err)
	}
	if err := a.recoverSecurityPGPRotationLocked(ctx); err != nil {
		return fmt.Errorf("security key rotation committed but file installation is pending recovery: %w", err)
	}
	if len(a.configSnapshot().Web.Security.Keyservers) > 0 {
		if err := a.publishSecurityPGPKey(ctx); err != nil && a.Logger != nil {
			a.Logger.Warn("rotated security PGP key publication failed", "error", err)
		}
	}
	return nil
}

func (a *App) recoverSecurityPGPRotationLocked(ctx context.Context) error {
	directory := a.securityPGPDirectory()
	stagedPublicPath := filepath.Join(directory, "pgp.pub.asc.new")
	stagedPrivatePath := filepath.Join(directory, "pgp.priv.asc.enc.new")
	activePublicPath := filepath.Join(directory, "pgp.pub.asc")
	activePrivatePath := filepath.Join(directory, "pgp.priv.asc.enc")
	stagedPublic, publicErr := os.ReadFile(stagedPublicPath)
	if errors.Is(publicErr, os.ErrNotExist) {
		stagedPublic = nil
	} else if publicErr != nil {
		return fmt.Errorf("read staged security public key: %w", publicErr)
	}
	_, privateErr := os.Stat(stagedPrivatePath)
	stagedPrivateExists := privateErr == nil
	if privateErr != nil && !errors.Is(privateErr, os.ErrNotExist) {
		return fmt.Errorf("inspect staged security private key: %w", privateErr)
	}
	if len(stagedPublic) == 0 && !stagedPrivateExists {
		return nil
	}
	if a.Store == nil {
		return errors.New("security report store is unavailable during key rotation recovery")
	}
	metadata, err := a.Store.SecurityKeyMetadata(ctx)
	if err != nil {
		return fmt.Errorf("load security key rotation marker: %w", err)
	}
	if len(stagedPublic) == 0 {
		activePublic, readErr := os.ReadFile(activePublicPath)
		if readErr != nil {
			return fmt.Errorf("staged public key is missing before rotation recovery: %w", readErr)
		}
		fingerprint, fingerprintErr := securityPGPPublicFingerprint(activePublic)
		if fingerprintErr != nil || !strings.EqualFold(fingerprint, metadata.Fingerprint) {
			return errors.New("staged public key is missing and active key does not match the committed rotation")
		}
		if stagedPrivateExists {
			activeFingerprint, activeErr := a.securityPGPPrivateFingerprintAt(activePrivatePath)
			if activeErr == nil && strings.EqualFold(activeFingerprint, metadata.Fingerprint) {
				return os.Remove(stagedPrivatePath)
			}
			return a.installStagedSecurityPGPPrivate(stagedPrivatePath, activePrivatePath, metadata.Fingerprint)
		}
		return nil
	}
	stagedFingerprint, err := securityPGPPublicFingerprint(stagedPublic)
	if err != nil {
		return fmt.Errorf("validate staged security public key: %w", err)
	}
	if !strings.EqualFold(stagedFingerprint, metadata.Fingerprint) {
		return removeSecurityPGPRotationStages(stagedPublicPath, stagedPrivatePath)
	}
	if err := a.installStagedSecurityPGPPrivate(stagedPrivatePath, activePrivatePath, metadata.Fingerprint); err != nil {
		return err
	}
	if err := os.Remove(activePublicPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("preserve old security public key during rotation recovery: %w", err)
	}
	if err := os.Rename(stagedPublicPath, activePublicPath); err != nil {
		return fmt.Errorf("install committed security public key: %w", err)
	}
	return syncSecurityPGPDirectory(directory)
}

func (a *App) installStagedSecurityPGPPrivate(stagedPath, activePath, fingerprint string) error {
	stagedFingerprint, stagedErr := a.securityPGPPrivateFingerprintAt(stagedPath)
	activeFingerprint, activeErr := a.securityPGPPrivateFingerprintAt(activePath)
	if activeErr == nil && strings.EqualFold(activeFingerprint, fingerprint) {
		if stagedErr == nil {
			return os.Remove(stagedPath)
		}
		if errors.Is(stagedErr, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("inspect duplicate staged security private key: %w", stagedErr)
	}
	if errors.Is(stagedErr, os.ErrNotExist) {
		return errors.New("committed security private key is missing from active and staged paths")
	}
	if stagedErr != nil || !strings.EqualFold(stagedFingerprint, fingerprint) {
		return errors.New("staged security private key does not match the committed fingerprint")
	}
	oldPath := filepath.Join(a.securityPGPDirectory(), "pgp.priv.old.asc.enc")
	if _, err := os.Stat(activePath); err == nil {
		if err := os.Remove(oldPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove previously retired security private key: %w", err)
		}
		if err := os.Rename(activePath, oldPath); err != nil {
			return fmt.Errorf("retain previous security private key: %w", err)
		}
		now := time.Now()
		if err := os.Chtimes(oldPath, now, now); err != nil {
			return fmt.Errorf("set retired security private-key retention time: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect previous security private key: %w", err)
	}
	if err := os.Rename(stagedPath, activePath); err != nil {
		return fmt.Errorf("install committed security private key: %w", err)
	}
	return syncSecurityPGPDirectory(filepath.Dir(activePath))
}

func (a *App) securityPGPPrivateFingerprintAt(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var privateData []byte
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		privateData, err = a.decryptSecurityPGPPrivate(data)
		if err != nil {
			return "", err
		}
		defer clear(privateData)
	} else {
		privateData = data
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(privateData))
	if err != nil || len(entities) != 1 {
		return "", errors.New("private key is not a valid keyring")
	}
	if entities[0].PrivateKey.Encrypted {
		passphrase, err := a.legacySecurityPGPPassphrase()
		if err != nil {
			return "", err
		}
		defer clear(passphrase)
		if err := decryptSecurityEntityPrivateKey(entities[0], passphrase); err != nil {
			return "", err
		}
	}
	return strings.ToUpper(fmt.Sprintf("%x", entities[0].PrimaryKey.Fingerprint)), nil
}

func securityPGPPublicFingerprint(data []byte) (string, error) {
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	if err != nil || len(entities) != 1 {
		return "", errors.New("public key is not a valid keyring")
	}
	return strings.ToUpper(fmt.Sprintf("%x", entities[0].PrimaryKey.Fingerprint)), nil
}

func removeSecurityPGPRotationStages(paths ...string) error {
	var failures []string
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			failures = append(failures, err.Error())
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("remove staged security keys: %s", strings.Join(failures, "; "))
	}
	return nil
}

func syncSecurityPGPDirectory(directory string) (resultErr error) {
	file, err := os.Open(directory)
	if err != nil {
		return fmt.Errorf("open security key directory: %w", err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close security key directory: %w", err))
		}
	}()
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync security key directory: %w", err)
	}
	return nil
}
