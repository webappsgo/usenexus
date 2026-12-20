package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	protonarmor "github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/webappsgo/usenexus/src/server/service"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

const securityPGPLifetime = 2 * 365 * 24 * time.Hour

const (
	securityPGPPrivateFormatVersion = 1
	securityPGPPrivateKDFVersion    = "argon2id-1.3"
	securityPGPPrivateMemoryKiB     = 64 * 1024
	securityPGPPrivateIterations    = 3
	securityPGPPrivateParallelism   = 4
	securityPGPPrivateSaltSize      = 16
	securityPGPPrivateNonceSize     = 12
	securityPGPPrivateKeySize       = 32
)

var securityPGPKeyMu sync.Mutex

type securityPGPKeyInfo struct {
	Public      []byte
	Private     []byte
	Fingerprint string
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

type encryptedSecurityPGPPrivate struct {
	Version     int    `json:"version"`
	KDF         string `json:"kdf"`
	MemoryKiB   uint32 `json:"memory_kib"`
	Iterations  uint32 `json:"iterations"`
	Parallelism uint8  `json:"parallelism"`
	Salt        string `json:"salt"`
	Nonce       string `json:"nonce"`
	Ciphertext  string `json:"ciphertext"`
}

func (a *App) securityPGPDirectory() string {
	return filepath.Join(filepath.Dir(a.ConfigPath), "security")
}

func (a *App) legacySecurityPGPPassphrase() ([]byte, error) {
	if len(a.installationSecret()) < 32 {
		return nil, errors.New("installation secret is unavailable for PGP key encryption")
	}
	passphrase := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, a.installationSecret(), nil, []byte("usenexus-security-pgp-private-key-v1")), passphrase); err != nil {
		return nil, fmt.Errorf("derive PGP private-key passphrase: %w", err)
	}
	return passphrase, nil
}

func (a *App) encryptSecurityPGPPrivate(plaintext []byte) ([]byte, error) {
	if len(a.installationSecret()) < securityPGPPrivateKeySize {
		return nil, errors.New("installation secret is unavailable for PGP key encryption")
	}
	salt := make([]byte, securityPGPPrivateSaltSize)
	if _, err := io.ReadFull(cryptorand.Reader, salt); err != nil {
		return nil, fmt.Errorf("generate PGP private-key salt: %w", err)
	}
	nonce := make([]byte, securityPGPPrivateNonceSize)
	if _, err := io.ReadFull(cryptorand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate PGP private-key nonce: %w", err)
	}
	key := argon2.IDKey(a.installationSecret()[:securityPGPPrivateKeySize], salt, securityPGPPrivateIterations, securityPGPPrivateMemoryKiB, securityPGPPrivateParallelism, securityPGPPrivateKeySize)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("prepare PGP private-key cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("prepare PGP private-key authentication: %w", err)
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, securityPGPPrivateAAD())
	format := encryptedSecurityPGPPrivate{
		Version: securityPGPPrivateFormatVersion, KDF: securityPGPPrivateKDFVersion,
		MemoryKiB: securityPGPPrivateMemoryKiB, Iterations: securityPGPPrivateIterations,
		Parallelism: securityPGPPrivateParallelism, Salt: base64.StdEncoding.EncodeToString(salt),
		Nonce: base64.StdEncoding.EncodeToString(nonce), Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	}
	encoded, err := json.Marshal(format)
	if err != nil {
		return nil, fmt.Errorf("encode encrypted PGP private key: %w", err)
	}
	return encoded, nil
}

func (a *App) decryptSecurityPGPPrivate(encoded []byte) ([]byte, error) {
	var format encryptedSecurityPGPPrivate
	if err := json.Unmarshal(encoded, &format); err != nil {
		return nil, errors.New("encrypted PGP private key has an invalid envelope")
	}
	if format.Version != securityPGPPrivateFormatVersion || format.KDF != securityPGPPrivateKDFVersion ||
		format.MemoryKiB != securityPGPPrivateMemoryKiB || format.Iterations != securityPGPPrivateIterations || format.Parallelism != securityPGPPrivateParallelism {
		return nil, errors.New("encrypted PGP private key uses an unsupported KDF profile")
	}
	if len(a.installationSecret()) < securityPGPPrivateKeySize {
		return nil, errors.New("installation secret is unavailable for PGP key decryption")
	}
	salt, saltErr := base64.StdEncoding.DecodeString(format.Salt)
	nonce, nonceErr := base64.StdEncoding.DecodeString(format.Nonce)
	ciphertext, ciphertextErr := base64.StdEncoding.DecodeString(format.Ciphertext)
	if saltErr != nil || nonceErr != nil || ciphertextErr != nil || len(salt) != securityPGPPrivateSaltSize || len(nonce) != securityPGPPrivateNonceSize || len(ciphertext) < 16 {
		return nil, errors.New("encrypted PGP private key has invalid parameters")
	}
	key := argon2.IDKey(a.installationSecret()[:securityPGPPrivateKeySize], salt, format.Iterations, format.MemoryKiB, format.Parallelism, securityPGPPrivateKeySize)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("prepare PGP private-key cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("prepare PGP private-key authentication: %w", err)
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, securityPGPPrivateAAD())
	if err != nil {
		return nil, errors.New("decrypt PGP private key: authentication failed")
	}
	return plaintext, nil
}

func securityPGPPrivateAAD() []byte {
	return []byte("usenexus/security/pgp/private/v1")
}

func (a *App) generateSecurityPGPKeypair() (securityPGPKeyInfo, error) {
	securityPGPKeyMu.Lock()
	defer securityPGPKeyMu.Unlock()
	if err := a.recoverSecurityPGPRotationLocked(context.Background()); err != nil {
		return securityPGPKeyInfo{}, fmt.Errorf("recover previous security key rotation: %w", err)
	}
	return a.generateSecurityPGPKeypairAt(filepath.Join(a.securityPGPDirectory(), "pgp.pub.asc"), filepath.Join(a.securityPGPDirectory(), "pgp.priv.asc.enc"))
}

func (a *App) generateSecurityPGPKeypairAt(publicPath, privatePath string) (securityPGPKeyInfo, error) {
	var result securityPGPKeyInfo
	directory := a.securityPGPDirectory()
	if err := os.MkdirAll(directory, 0700); err != nil {
		return result, fmt.Errorf("create security key directory: %w", err)
	}
	if _, err := os.Stat(filepath.Join(directory, "pgp.priv.asc.enc")); err == nil && privatePath == filepath.Join(directory, "pgp.priv.asc.enc") {
		return result, errors.New("security PGP key already exists")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return result, fmt.Errorf("inspect security PGP key: %w", err)
	}
	created := time.Now().UTC().Truncate(time.Second)
	email := strings.ReplaceAll(strings.TrimSpace(a.configSnapshot().Server.Contact.Security.Email), "{fqdn}", a.requestFQDN(nil))
	if email == "" {
		return result, errors.New("security contact email is required for the PGP key identity")
	}
	appName := strings.TrimSpace(a.configSnapshot().Server.Branding.Title)
	if appName == "" {
		appName = "usenexus"
	}
	pgpConfig := &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, Curve: packet.Curve25519, DefaultHash: crypto.SHA256, Time: func() time.Time { return created }, KeyLifetimeSecs: uint32(securityPGPLifetime.Seconds())}
	entity, err := openpgp.NewEntity(appName+" Security", "", email, pgpConfig)
	if err != nil {
		return result, fmt.Errorf("generate Ed25519/Curve25519 keypair: %w", err)
	}
	var publicBuffer bytes.Buffer
	publicArmor, err := protonarmor.Encode(&publicBuffer, openpgp.PublicKeyType, nil)
	if err != nil {
		return result, fmt.Errorf("prepare security PGP public key: %w", err)
	}
	err = entity.Serialize(publicArmor)
	if err == nil {
		err = publicArmor.Close()
	}
	if err != nil {
		return result, fmt.Errorf("armor security PGP public key: %w", err)
	}
	var privateBuffer bytes.Buffer
	privateArmor, err := protonarmor.Encode(&privateBuffer, openpgp.PrivateKeyType, nil)
	if err != nil {
		return result, fmt.Errorf("prepare security PGP private key: %w", err)
	}
	err = entity.SerializePrivateWithoutSigning(privateArmor, pgpConfig)
	if err == nil {
		err = privateArmor.Close()
	}
	if err != nil {
		return result, fmt.Errorf("armor security PGP private key: %w", err)
	}
	public := publicBuffer.Bytes()
	private, err := a.encryptSecurityPGPPrivate(privateBuffer.Bytes())
	clear(privateBuffer.Bytes())
	if err != nil {
		return result, err
	}
	if err := writeSecurityPGPAtomic(publicPath, public, 0644); err != nil {
		return result, err
	}
	if err := writeSecurityPGPAtomic(privatePath, private, 0600); err != nil {
		_ = os.Remove(publicPath)
		return result, err
	}
	return securityPGPKeyInfo{Public: public, Private: private, Fingerprint: strings.ToUpper(fmt.Sprintf("%x", entity.PrimaryKey.Fingerprint)), CreatedAt: created, ExpiresAt: created.Add(securityPGPLifetime)}, nil
}

func decryptSecurityEntityPrivateKey(entity *openpgp.Entity, passphrase []byte) error {
	if err := entity.PrivateKey.Decrypt(passphrase); err != nil {
		return fmt.Errorf("decrypt security PGP primary key: %w", err)
	}
	for i := range entity.Subkeys {
		if entity.Subkeys[i].PrivateKey == nil {
			return errors.New("security PGP encryption subkey is missing")
		}
		if err := entity.Subkeys[i].PrivateKey.Decrypt(passphrase); err != nil {
			return fmt.Errorf("decrypt security PGP subkey: %w", err)
		}
	}
	return nil
}

func writeSecurityPGPAtomic(path string, data []byte, mode os.FileMode) (resultErr error) {
	file, err := os.CreateTemp(filepath.Dir(path), ".pgp-key-*")
	if err != nil {
		return fmt.Errorf("create staged security PGP key: %w", err)
	}
	temporary := file.Name()
	defer func() {
		if err := os.Remove(temporary); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove temporary security PGP key: %w", err))
		}
	}()
	if err := file.Chmod(mode); err != nil {
		return errors.Join(fmt.Errorf("protect staged security PGP key: %w", err), file.Close())
	}
	if _, err := file.Write(data); err != nil {
		return errors.Join(fmt.Errorf("write staged security PGP key: %w", err), file.Close())
	}
	if err := file.Sync(); err != nil {
		return errors.Join(fmt.Errorf("sync staged security PGP key: %w", err), file.Close())
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close staged security PGP key: %w", err)
	}
	if err := os.Rename(temporary, path); err != nil {
		return fmt.Errorf("install security PGP key: %w", err)
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open security PGP key directory: %w", err)
	}
	defer func() {
		if err := directory.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close security PGP key directory: %w", err))
		}
	}()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync security PGP key directory: %w", err)
	}
	return nil
}

func (a *App) loadSecurityPGPPublicKey() (*openpgp.Entity, error) {
	data, err := os.ReadFile(filepath.Join(a.securityPGPDirectory(), "pgp.pub.asc"))
	if err != nil {
		return nil, err
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	if err != nil || len(entities) != 1 {
		return nil, errors.New("stored security public key is invalid")
	}
	if _, ok := entities[0].EncryptionKey(time.Now()); !ok {
		return nil, errors.New("stored security public key cannot encrypt")
	}
	return entities[0], nil
}

func (a *App) serveSecurityPGPKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	securityPGPKeyMu.Lock()
	defer securityPGPKeyMu.Unlock()
	if err := a.recoverSecurityPGPRotationLocked(r.Context()); err != nil {
		a.internalError(w, r, err)
		return
	}
	data, err := os.ReadFile(filepath.Join(a.securityPGPDirectory(), "pgp.pub.asc"))
	if errors.Is(err, os.ErrNotExist) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if _, err := a.loadSecurityPGPPublicKey(); err != nil {
		a.internalError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/pgp-keys; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}

func (a *App) loadSecurityPGPPrivateKey() (openpgp.EntityList, error) {
	data, err := os.ReadFile(filepath.Join(a.securityPGPDirectory(), "pgp.priv.asc.enc"))
	if err != nil {
		return nil, err
	}
	var privateData []byte
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		privateData, err = a.decryptSecurityPGPPrivate(data)
		if err != nil {
			return nil, err
		}
		defer clear(privateData)
	} else {
		privateData = data
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(privateData))
	if err != nil || len(entities) != 1 {
		return nil, fmt.Errorf("parse encrypted security private key: invalid keyring")
	}
	if entities[0].PrivateKey.Encrypted {
		passphrase, err := a.legacySecurityPGPPassphrase()
		if err != nil {
			return nil, err
		}
		defer clear(passphrase)
		if err := decryptSecurityEntityPrivateKey(entities[0], passphrase); err != nil {
			return nil, err
		}
	}
	return entities, nil
}

func (a *App) encryptSecurityReportBody(plain []byte) ([]byte, string, error) {
	public, err := a.loadSecurityPGPPublicKey()
	if errors.Is(err, os.ErrNotExist) {
		privatePath := filepath.Join(a.securityPGPDirectory(), "pgp.priv.asc.enc")
		if _, privateErr := os.Stat(privatePath); privateErr == nil {
			return nil, "", errors.New("security PGP keypair is incomplete; refusing AES fallback")
		} else if !errors.Is(privateErr, os.ErrNotExist) {
			return nil, "", fmt.Errorf("inspect security PGP private key: %w", privateErr)
		}
		key, decodeErr := base64.StdEncoding.DecodeString(a.configSnapshot().Server.Security.EncryptionKey)
		if decodeErr != nil || len(key) != 32 {
			return nil, "", errors.New("security report encryption key is unavailable")
		}
		ciphertext, encryptErr := service.EncryptSecret(key, plain)
		return ciphertext, "aes-256-gcm", encryptErr
	}
	if err != nil {
		return nil, "", err
	}
	ciphertext, err := encryptSecurityReportWithPublicKey(plain, public)
	return ciphertext, "pgp", err
}

func encryptSecurityReportWithPublicKey(plain []byte, public *openpgp.Entity) ([]byte, error) {
	var buffer bytes.Buffer
	armorWriter, err := protonarmor.Encode(&buffer, "PGP MESSAGE", nil)
	if err != nil {
		return nil, fmt.Errorf("prepare armored security report: %w", err)
	}
	messageWriter, err := openpgp.Encrypt(armorWriter, []*openpgp.Entity{public}, nil, nil, nil)
	if err != nil {
		_ = armorWriter.Close()
		return nil, fmt.Errorf("prepare security report encryption: %w", err)
	}
	if _, err := messageWriter.Write(plain); err != nil {
		_ = messageWriter.Close()
		_ = armorWriter.Close()
		return nil, fmt.Errorf("encrypt security report with project key: %w", err)
	}
	if err := messageWriter.Close(); err != nil {
		_ = armorWriter.Close()
		return nil, fmt.Errorf("finish security report encryption: %w", err)
	}
	if err := armorWriter.Close(); err != nil {
		return nil, fmt.Errorf("finish armored security report: %w", err)
	}
	return buffer.Bytes(), nil
}

func (a *App) decryptSecurityReportBody(algorithm string, ciphertext []byte) ([]byte, error) {
	securityPGPKeyMu.Lock()
	defer securityPGPKeyMu.Unlock()
	return a.decryptSecurityReportBodyLocked(algorithm, ciphertext)
}

// decryptSecurityReportBodyLocked decrypts a report while the encryption-key
// lifecycle mutex is already held by the caller.
func (a *App) decryptSecurityReportBodyLocked(algorithm string, ciphertext []byte) ([]byte, error) {
	if algorithm == "pgp" {
		if err := a.recoverSecurityPGPRotationLocked(context.Background()); err != nil {
			return nil, fmt.Errorf("recover security key rotation before reading a report: %w", err)
		}
		private, err := a.loadSecurityPGPPrivateKey()
		if err != nil {
			return nil, err
		}
		return decryptSecurityReportWithPrivateKey(ciphertext, private)
	}
	if algorithm != "aes-256-gcm" {
		return nil, fmt.Errorf("unsupported security report encryption algorithm %q", algorithm)
	}
	key, err := decodeEncryptionKey(a.configSnapshot().Server.Security.EncryptionKey)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	plaintext, err := service.DecryptSecret(key, ciphertext)
	if err == nil {
		return plaintext, nil
	}
	previous, previousErr := a.previousEncryptionKey(context.Background(), key)
	if previousErr != nil {
		return nil, errors.New("security report cannot be decrypted with the current or previous encryption key")
	}
	defer clear(previous)
	plaintext, previousErr = service.DecryptSecret(previous, ciphertext)
	if previousErr != nil {
		return nil, errors.New("security report cannot be decrypted with the current or previous encryption key")
	}
	return plaintext, nil
}

func decryptSecurityReportWithPrivateKey(ciphertext []byte, private openpgp.EntityList) ([]byte, error) {
	block, err := protonarmor.Decode(bytes.NewReader(ciphertext))
	if err != nil || block.Type != "PGP MESSAGE" {
		return nil, errors.New("parse encrypted security report: invalid armor")
	}
	message, err := openpgp.ReadMessage(block.Body, private, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt security report with project key: %w", err)
	}
	plain, err := io.ReadAll(message.UnverifiedBody)
	if err != nil {
		return nil, fmt.Errorf("read decrypted security report: %w", err)
	}
	if message.SignatureError != nil {
		clear(plain)
		return nil, fmt.Errorf("verify security report signature: %w", message.SignatureError)
	}
	return plain, nil
}
