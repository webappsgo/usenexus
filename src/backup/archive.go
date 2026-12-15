package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"modernc.org/sqlite"
)

const (
	magic                  = "BKUP1"
	keyMemory       uint32 = 65536
	keyTime         uint32 = 3
	keyThreads      uint32 = 4
	keyLength              = 32
	maxBaseName            = 255
	defaultMaxBytes int64  = 8 << 30
)

// ErrInvalidPassword indicates a missing or incorrect archive password.
var ErrInvalidPassword = errors.New("invalid backup password")

// ErrCorruptArchive indicates malformed or unauthenticated archive contents.
var ErrCorruptArchive = errors.New("corrupt backup archive")

// ErrBaseMissing indicates an incremental's named full backup is unavailable.
var ErrBaseMissing = errors.New("ERR_BASE_MISSING")

// ErrBaseCorrupt indicates an incremental's base failed integrity or identity checks.
var ErrBaseCorrupt = errors.New("ERR_BASE_CORRUPT")

// ErrRestoreLimit indicates that a backup exceeds a configured restore limit.
var ErrRestoreLimit = errors.New("ERR_RESTORE_LIMIT")

// File records the size, modification time, and digest of one archive member.
type File struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	MTime  int64  `json:"mtime"`
	SHA256 string `json:"sha256"`
}

// Manifest describes the content and integrity metadata for a backup archive.
type Manifest struct {
	Version    string    `json:"version"`
	CreatedAt  time.Time `json:"created_at"`
	CreatedBy  string    `json:"created_by"`
	AppVersion string    `json:"app_version"`
	Contents   []string  `json:"contents"`
	Encrypted  bool      `json:"encrypted"`
	Encryption string    `json:"encryption_method,omitempty"`
	Type       string    `json:"type"`
	SnapshotAt time.Time `json:"snapshot_at"`
	Files      []File    `json:"files"`
	SHA256     string    `json:"sha256"`
	BaseBackup string    `json:"base_backup,omitempty"`
	BaseSHA256 string    `json:"base_sha256,omitempty"`
	Deleted    []string  `json:"deleted,omitempty"`
}

// InputFile is a single file captured at the backup snapshot instant.
type InputFile struct {
	Path  string
	Data  []byte
	MTime time.Time
}

// CreateOptions controls creation of full and incremental backup archives.
type CreateOptions struct {
	Version    string
	CreatedAt  time.Time
	CreatedBy  string
	AppVersion string
	SnapshotAt time.Time
	Password   string
	BaseBackup string
	BaseSHA256 string
	Deleted    []string
	Files      []InputFile
}

// RestoreLimits bounds files and expanded bytes accepted while reading an archive.
type RestoreLimits struct {
	MaxArchiveBytes int64
	MaxFiles        int
	MaxFileBytes    int64
	MaxTotalBytes   int64
	MaxPathLength   int
}

// Contents contains a verified manifest and the archive's file bytes.
type Contents struct {
	Manifest Manifest
	Files    map[string][]byte
}

// Create builds and verifies one complete archive in memory before returning it.
func Create(options CreateOptions) ([]byte, Manifest, error) {
	manifest, files, err := buildManifest(options)
	if err != nil {
		return nil, Manifest{}, err
	}
	plain, err := encodeTarGzip(manifest, files)
	if err != nil {
		return nil, Manifest{}, err
	}
	archive := plain
	if options.Password != "" {
		archive, err = encrypt(plain, options.Password, options.BaseBackup)
		if err != nil {
			return nil, Manifest{}, err
		}
	}
	contents, err := Read(bytes.NewReader(archive), options.Password, RestoreLimits{})
	if err != nil {
		return nil, Manifest{}, fmt.Errorf("verify backup after creation: %w", err)
	}
	return archive, contents.Manifest, nil
}

// FullFilename returns a dated scheduled name or a timestamped manual name.
func FullFilename(project string, snapshot time.Time, encrypted, scheduled bool) (string, error) {
	if project == "" || filepath.Base(project) != project || strings.ContainsAny(project, `/\\`) {
		return "", errors.New("invalid project name")
	}
	if snapshot.IsZero() {
		snapshot = time.Now().UTC()
	}
	layout := "2006-01-02_150405"
	if scheduled {
		layout = "2006-01-02"
	}
	name := project + "_backup_" + snapshot.UTC().Format(layout) + ".tar.gz"
	if encrypted {
		name += ".enc"
	}
	return name, nil
}

// IncrementalFilename returns the fixed daily or hourly cumulative name.
func IncrementalFilename(project, interval string, encrypted bool) (string, error) {
	if project == "" || filepath.Base(project) != project || strings.ContainsAny(project, `/\\`) {
		return "", errors.New("invalid project name")
	}
	if interval != "daily" && interval != "hourly" {
		return "", errors.New("incremental interval must be daily or hourly")
	}
	name := project + "-" + interval + ".tar.gz"
	if encrypted {
		name += ".enc"
	}
	return name, nil
}

func buildManifest(options CreateOptions) (Manifest, map[string][]byte, error) {
	created := options.CreatedAt.UTC()
	if created.IsZero() {
		created = time.Now().UTC()
	}
	snapshot := options.SnapshotAt.UTC()
	if snapshot.IsZero() {
		snapshot = created
	}
	deleted := make([]string, 0, len(options.Deleted))
	for _, name := range options.Deleted {
		clean, err := cleanPath(name)
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("invalid deleted backup path %q", name)
		}
		deleted = append(deleted, clean)
	}
	sort.Strings(deleted)
	for i := 1; i < len(deleted); i++ {
		if deleted[i] == deleted[i-1] {
			return Manifest{}, nil, fmt.Errorf("duplicate deleted backup path %q", deleted[i])
		}
	}
	typeName := "full"
	if options.BaseBackup != "" {
		typeName = "incremental"
		if !validBaseName(options.BaseBackup) || options.BaseSHA256 == "" {
			return Manifest{}, nil, errors.New("invalid incremental base reference")
		}
	}
	manifest := Manifest{Version: options.Version, CreatedAt: created, CreatedBy: options.CreatedBy, AppVersion: options.AppVersion, Encrypted: options.Password != "", Type: typeName, SnapshotAt: snapshot, BaseBackup: options.BaseBackup, BaseSHA256: options.BaseSHA256, Deleted: deleted}
	if manifest.Encrypted {
		manifest.Encryption = "AES-256-GCM"
	}
	files := make(map[string][]byte, len(options.Files))
	for _, input := range options.Files {
		name, err := cleanPath(input.Path)
		if err != nil || name == "manifest.json" {
			return Manifest{}, nil, fmt.Errorf("invalid backup path %q", input.Path)
		}
		if _, exists := files[name]; exists {
			return Manifest{}, nil, fmt.Errorf("duplicate backup path %q", name)
		}
		data := bytes.Clone(input.Data)
		files[name] = data
		mtime := input.MTime
		if mtime.IsZero() {
			mtime = snapshot
		}
		digest := sha256.Sum256(data)
		manifest.Files = append(manifest.Files, File{Path: name, Size: int64(len(data)), MTime: mtime.Unix(), SHA256: hex.EncodeToString(digest[:])})
		manifest.Contents = append(manifest.Contents, name)
	}
	sort.Slice(manifest.Files, func(i, j int) bool { return manifest.Files[i].Path < manifest.Files[j].Path })
	sort.Strings(manifest.Contents)
	manifest.SHA256 = manifestDigest(manifest.Files)
	return manifest, files, nil
}

func manifestDigest(files []File) string {
	ordered := append([]File(nil), files...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Path < ordered[j].Path })
	var data strings.Builder
	for _, file := range ordered {
		fmt.Fprintf(&data, "%s  %s\n", file.SHA256, file.Path)
	}
	digest := sha256.Sum256([]byte(data.String()))
	return hex.EncodeToString(digest[:])
}

func encodeTarGzip(manifest Manifest, files map[string][]byte) ([]byte, error) {
	manifestData, err := json.Marshal(manifest)
	if err != nil {
		return nil, err
	}
	var buffer bytes.Buffer
	gz := gzip.NewWriter(&buffer)
	tarWriter := tar.NewWriter(gz)
	names := make([]string, 0, len(files)+1)
	for name := range files {
		names = append(names, name)
	}
	names = append(names, "manifest.json")
	sort.Strings(names)
	for _, name := range names {
		data := files[name]
		if name == "manifest.json" {
			data = manifestData
		}
		header := &tar.Header{Name: name, Mode: 0600, Size: int64(len(data)), ModTime: manifest.SnapshotAt, Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		if err := tarWriter.WriteHeader(header); err != nil {
			return nil, err
		}
		if _, err := tarWriter.Write(data); err != nil {
			return nil, err
		}
	}
	if err := tarWriter.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return bytes.Clone(buffer.Bytes()), nil
}

func encrypt(plain []byte, password, baseName string) ([]byte, error) {
	if password == "" {
		return nil, errors.New("backup password cannot be empty")
	}
	if baseName != "" && !validBaseName(baseName) {
		return nil, errors.New("invalid incremental base filename")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate backup salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, keyTime, keyMemory, uint8(keyThreads), keyLength)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	keyID := hex.EncodeToString(mac.Sum(nil))[:8]
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate backup nonce: %w", err)
	}
	var header bytes.Buffer
	header.WriteString(magic)
	header.Write(salt)
	_ = binary.Write(&header, binary.BigEndian, keyMemory)
	_ = binary.Write(&header, binary.BigEndian, keyTime)
	_ = binary.Write(&header, binary.BigEndian, keyThreads)
	header.Write(nonce)
	header.WriteString(keyID)
	_ = binary.Write(&header, binary.BigEndian, uint16(len(baseName)))
	header.WriteString(baseName)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, plain, header.Bytes())
	return append(bytes.Clone(header.Bytes()), ciphertext...), nil
}

// Read decrypts, decompresses, bounds, and verifies a full or incremental archive.
func Read(reader io.Reader, password string, limits RestoreLimits) (Contents, error) {
	if limits.MaxArchiveBytes <= 0 {
		limits.MaxArchiveBytes = defaultMaxBytes
	}
	if limits.MaxFiles <= 0 {
		limits.MaxFiles = 100000
	}
	if limits.MaxPathLength <= 0 {
		limits.MaxPathLength = 4096
	}
	if limits.MaxFileBytes <= 0 {
		limits.MaxFileBytes = defaultMaxBytes
	}
	if limits.MaxTotalBytes <= 0 {
		limits.MaxTotalBytes = defaultMaxBytes
	}
	data, err := io.ReadAll(io.LimitReader(reader, limits.MaxArchiveBytes+1))
	if err != nil {
		return Contents{}, fmt.Errorf("read backup archive: %w", err)
	}
	if int64(len(data)) > limits.MaxArchiveBytes {
		return Contents{}, fmt.Errorf("%w: archive exceeds maximum archive size", ErrRestoreLimit)
	}
	encrypted := bytes.HasPrefix(data, []byte(magic))
	baseName := ""
	if encrypted {
		var headerErr error
		baseName, headerErr = encryptedBaseName(data)
		if headerErr != nil {
			return Contents{}, headerErr
		}
		data, err = decrypt(data, password)
		if err != nil {
			return Contents{}, err
		}
	} else if password != "" {
		return Contents{}, errors.New("backup archive is not encrypted")
	}
	contents, err := decodeTarGzip(data, limits)
	if err != nil {
		return Contents{}, err
	}
	if contents.Manifest.Encrypted != encrypted || (encrypted && contents.Manifest.Encryption != "AES-256-GCM") {
		return Contents{}, fmt.Errorf("%w: encryption metadata mismatch", ErrCorruptArchive)
	}
	if encrypted && contents.Manifest.BaseBackup != baseName {
		return Contents{}, fmt.Errorf("%w: base filename mismatch", ErrCorruptArchive)
	}
	return contents, nil
}

func encryptedBaseName(data []byte) (string, error) {
	const fixedHeader = 55
	if len(data) < fixedHeader || string(data[:5]) != magic {
		return "", ErrCorruptArchive
	}
	for _, value := range data[45:53] {
		if (value < '0' || value > '9') && (value < 'a' || value > 'f') {
			return "", ErrCorruptArchive
		}
	}
	baseLength := int(binary.BigEndian.Uint16(data[53:55]))
	if baseLength > maxBaseName || len(data) < fixedHeader+baseLength {
		return "", ErrCorruptArchive
	}
	name := string(data[fixedHeader : fixedHeader+baseLength])
	if baseLength > 0 && (!validBaseName(name) || !utf8.ValidString(name)) {
		return "", ErrCorruptArchive
	}
	return name, nil
}

// PasswordMatchesKeyID compares a password-derived key ID with an encrypted archive header.
func PasswordMatchesKeyID(data []byte, password string) (bool, error) {
	if _, err := encryptedBaseName(data); err != nil {
		return false, err
	}
	if password == "" {
		return false, ErrInvalidPassword
	}
	salt := data[5:21]
	memory := binary.BigEndian.Uint32(data[21:25])
	iterations := binary.BigEndian.Uint32(data[25:29])
	threads := binary.BigEndian.Uint32(data[29:33])
	if memory < 8192 || memory > 1048576 || iterations < 1 || iterations > 10 || threads < 1 || threads > 16 || memory < 8*threads {
		return false, ErrCorruptArchive
	}
	key := argon2.IDKey([]byte(password), salt, iterations, memory, uint8(threads), keyLength)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	expected := hex.EncodeToString(mac.Sum(nil))[:8]
	return hmac.Equal([]byte(data[45:53]), []byte(expected)), nil
}

func decrypt(data []byte, password string) ([]byte, error) {
	const fixedHeader = 55
	if len(data) < fixedHeader || string(data[:5]) != magic {
		return nil, ErrCorruptArchive
	}
	cursor := 5
	salt := data[cursor : cursor+16]
	cursor += 16
	memory := binary.BigEndian.Uint32(data[cursor : cursor+4])
	cursor += 4
	iterations := binary.BigEndian.Uint32(data[cursor : cursor+4])
	cursor += 4
	threads := binary.BigEndian.Uint32(data[cursor : cursor+4])
	cursor += 4
	nonce := data[cursor : cursor+12]
	cursor += 12
	keyID := string(data[cursor : cursor+8])
	cursor += 8
	baseLen := int(binary.BigEndian.Uint16(data[cursor : cursor+2]))
	if baseLen > maxBaseName || len(data) < fixedHeader+baseLen || memory < 8192 || memory > 1048576 || iterations < 1 || iterations > 10 || threads < 1 || threads > 16 || memory < 8*threads {
		return nil, ErrCorruptArchive
	}
	endHeader := fixedHeader + baseLen
	if baseLen > 0 && (!validBaseName(string(data[fixedHeader:endHeader])) || !utf8.Valid(data[fixedHeader:endHeader])) {
		return nil, ErrCorruptArchive
	}
	if password == "" {
		return nil, ErrInvalidPassword
	}
	key := argon2.IDKey([]byte(password), salt, iterations, memory, uint8(threads), keyLength)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	if !hmac.Equal([]byte(keyID), []byte(hex.EncodeToString(mac.Sum(nil))[:8])) {
		return nil, ErrInvalidPassword
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrCorruptArchive
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrCorruptArchive
	}
	plain, err := gcm.Open(nil, nonce, data[endHeader:], data[:endHeader])
	if err != nil {
		return nil, ErrInvalidPassword
	}
	return plain, nil
}

func decodeTarGzip(data []byte, limits RestoreLimits) (contents Contents, resultErr error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return Contents{}, fmt.Errorf("%w: invalid gzip: %v", ErrCorruptArchive, err)
	}
	defer func() {
		if err := gz.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close backup gzip stream: %w", err))
		}
	}()
	tr := tar.NewReader(gz)
	files := make(map[string][]byte)
	var manifestData []byte
	var total int64
	if limits.MaxPathLength <= 0 {
		limits.MaxPathLength = 4096
	}
	for count := 0; ; count++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Contents{}, fmt.Errorf("%w: read tar: %v", ErrCorruptArchive, err)
		}
		if count >= limits.MaxFiles+1 {
			return Contents{}, fmt.Errorf("%w: backup contains too many files", ErrRestoreLimit)
		}
		if len(h.Name) > limits.MaxPathLength {
			return Contents{}, fmt.Errorf("%w: archive member path is too long", ErrRestoreLimit)
		}
		name, pathErr := cleanPath(h.Name)
		if pathErr != nil || (h.Typeflag != tar.TypeReg && h.Typeflag != 0) || h.Size < 0 {
			return Contents{}, fmt.Errorf("%w: unsafe or oversized archive member %q", ErrCorruptArchive, h.Name)
		}
		if h.Size > limits.MaxFileBytes || total+h.Size > limits.MaxTotalBytes {
			return Contents{}, fmt.Errorf("%w: archive member size limit exceeded", ErrRestoreLimit)
		}
		if _, ok := files[name]; ok || (name == "manifest.json" && manifestData != nil) {
			return Contents{}, fmt.Errorf("%w: duplicate archive member %q", ErrCorruptArchive, name)
		}
		member, err := io.ReadAll(io.LimitReader(tr, h.Size+1))
		if err != nil || int64(len(member)) != h.Size {
			return Contents{}, fmt.Errorf("%w: incomplete archive member %q", ErrCorruptArchive, name)
		}
		total += h.Size
		if name == "manifest.json" {
			manifestData = member
		} else {
			files[name] = member
		}
	}
	if manifestData == nil {
		return Contents{}, fmt.Errorf("%w: missing manifest", ErrCorruptArchive)
	}
	var manifest Manifest
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		return Contents{}, fmt.Errorf("%w: invalid manifest", ErrCorruptArchive)
	}
	if err := verifyManifest(manifest, files); err != nil {
		return Contents{}, err
	}
	return Contents{Manifest: manifest, Files: files}, nil
}

func verifyManifest(manifest Manifest, files map[string][]byte) error {
	if manifest.Type != "full" && manifest.Type != "incremental" {
		return fmt.Errorf("%w: unsupported backup type", ErrCorruptArchive)
	}
	if manifest.Type == "incremental" && (!validBaseName(manifest.BaseBackup) || manifest.BaseSHA256 == "") {
		return fmt.Errorf("%w: invalid incremental base", ErrCorruptArchive)
	}
	if manifest.SHA256 != manifestDigest(manifest.Files) || len(manifest.Files) != len(files) {
		return fmt.Errorf("%w: manifest checksum or file set mismatch", ErrCorruptArchive)
	}
	seen := make(map[string]bool, len(manifest.Files))
	contentSet := make(map[string]bool, len(manifest.Contents))
	for _, name := range manifest.Contents {
		clean, err := cleanPath(name)
		if err != nil || contentSet[clean] {
			return fmt.Errorf("%w: invalid manifest contents list", ErrCorruptArchive)
		}
		contentSet[clean] = true
	}
	if len(contentSet) != len(manifest.Files) {
		return fmt.Errorf("%w: manifest contents list mismatch", ErrCorruptArchive)
	}
	for _, file := range manifest.Files {
		name, err := cleanPath(file.Path)
		data, ok := files[name]
		if err != nil || !ok || seen[name] || file.Size < 0 || int64(len(data)) != file.Size {
			return fmt.Errorf("%w: invalid file manifest entry", ErrCorruptArchive)
		}
		seen[name] = true
		if !contentSet[name] {
			return fmt.Errorf("%w: manifest contents list mismatch", ErrCorruptArchive)
		}
		digest := sha256.Sum256(data)
		if !hmac.Equal([]byte(file.SHA256), []byte(hex.EncodeToString(digest[:]))) {
			return fmt.Errorf("%w: checksum mismatch for %s", ErrCorruptArchive, name)
		}
	}
	return nil
}

// CreateIncremental emits only files whose size, mtime, or content differ from a full base.
func CreateIncremental(base Contents, baseName string, options CreateOptions) ([]byte, Manifest, error) {
	if err := verifyManifest(base.Manifest, base.Files); err != nil {
		return nil, Manifest{}, err
	}
	if base.Manifest.Type != "full" || !validBaseName(baseName) {
		return nil, Manifest{}, errors.New("incremental backup requires a valid full backup base")
	}
	baseFiles := make(map[string]File, len(base.Manifest.Files))
	for _, file := range base.Manifest.Files {
		baseFiles[file.Path] = file
	}
	current := make(map[string]InputFile, len(options.Files))
	changed := make([]InputFile, 0, len(options.Files))
	snapshot := options.SnapshotAt
	if snapshot.IsZero() {
		snapshot = options.CreatedAt
	}
	if snapshot.IsZero() {
		snapshot = time.Now().UTC()
	}
	for _, file := range options.Files {
		name, err := cleanPath(file.Path)
		if err != nil || name == "manifest.json" {
			return nil, Manifest{}, fmt.Errorf("invalid backup path %q", file.Path)
		}
		if _, duplicate := current[name]; duplicate {
			return nil, Manifest{}, fmt.Errorf("duplicate backup path %q", name)
		}
		file.Path = name
		current[name] = file
		digest := sha256.Sum256(file.Data)
		old, exists := baseFiles[name]
		mtime := file.MTime
		if mtime.IsZero() {
			mtime = snapshot
		}
		if !exists || old.Size != int64(len(file.Data)) || old.MTime != mtime.Unix() || !hmac.Equal([]byte(old.SHA256), []byte(hex.EncodeToString(digest[:]))) {
			changed = append(changed, file)
		}
	}
	deleted := make([]string, 0)
	for name := range baseFiles {
		if _, exists := current[name]; !exists {
			deleted = append(deleted, name)
		}
	}
	options.BaseBackup = baseName
	options.BaseSHA256 = base.Manifest.SHA256
	options.Files = changed
	options.Deleted = deleted
	return Create(options)
}

// ApplyIncremental validates and applies a cumulative incremental to its full base.
func ApplyIncremental(base, incremental Contents, baseName string) (Contents, error) {
	if err := verifyManifest(base.Manifest, base.Files); err != nil {
		return Contents{}, err
	}
	if err := verifyManifest(incremental.Manifest, incremental.Files); err != nil {
		return Contents{}, err
	}
	if base.Manifest.Type != "full" || incremental.Manifest.Type != "incremental" ||
		incremental.Manifest.BaseBackup != baseName || incremental.Manifest.BaseSHA256 != base.Manifest.SHA256 {
		return Contents{}, fmt.Errorf("%w: incremental base does not match", ErrBaseCorrupt)
	}
	merged := make(map[string][]byte, len(base.Files)+len(incremental.Files))
	for name, data := range base.Files {
		merged[name] = bytes.Clone(data)
	}
	metadata := make(map[string]File, len(base.Manifest.Files)+len(incremental.Manifest.Files))
	for _, file := range base.Manifest.Files {
		metadata[file.Path] = file
	}
	for _, name := range incremental.Manifest.Deleted {
		clean, err := cleanPath(name)
		if err != nil {
			return Contents{}, fmt.Errorf("%w: invalid deleted path", ErrCorruptArchive)
		}
		delete(merged, clean)
		delete(metadata, clean)
	}
	for name, data := range incremental.Files {
		merged[name] = bytes.Clone(data)
	}
	for _, file := range incremental.Manifest.Files {
		metadata[file.Path] = file
	}
	manifest := incremental.Manifest
	manifest.Type = "full"
	manifest.BaseBackup = ""
	manifest.BaseSHA256 = ""
	manifest.Deleted = nil
	manifest.Files = nil
	manifest.Contents = nil
	for name := range merged {
		file, ok := metadata[name]
		if !ok {
			return Contents{}, fmt.Errorf("%w: missing merged metadata for %s", ErrCorruptArchive, name)
		}
		manifest.Files = append(manifest.Files, file)
		manifest.Contents = append(manifest.Contents, name)
	}
	if err := checkLimits(Contents{Manifest: manifest, Files: merged}, RestoreLimits{}); err != nil {
		return Contents{}, err
	}
	sort.Slice(manifest.Files, func(i, j int) bool { return manifest.Files[i].Path < manifest.Files[j].Path })
	sort.Strings(manifest.Contents)
	manifest.SHA256 = manifestDigest(manifest.Files)
	return Contents{Manifest: manifest, Files: merged}, nil
}

func checkLimits(contents Contents, limits RestoreLimits) error {
	if limits.MaxFiles <= 0 {
		limits.MaxFiles = 100000
	}
	if limits.MaxFileBytes <= 0 {
		limits.MaxFileBytes = defaultMaxBytes
	}
	if limits.MaxTotalBytes <= 0 {
		limits.MaxTotalBytes = defaultMaxBytes
	}
	if limits.MaxPathLength <= 0 {
		limits.MaxPathLength = 4096
	}
	if len(contents.Files) > limits.MaxFiles {
		return fmt.Errorf("%w: backup contains too many files", ErrRestoreLimit)
	}
	var total int64
	for name, data := range contents.Files {
		if len(name) > limits.MaxPathLength {
			return fmt.Errorf("%w: archive member path is too long", ErrRestoreLimit)
		}
		size := int64(len(data))
		if size > limits.MaxFileBytes || size > limits.MaxTotalBytes-total {
			return fmt.Errorf("%w: backup exceeds expanded size limits", ErrRestoreLimit)
		}
		total += size
	}
	return nil
}

func cleanPath(name string) (string, error) {
	if name == "" || strings.ContainsRune(name, '\\') || strings.HasPrefix(name, "/") || path.Clean(name) != name || name == "." || name == ".." || strings.HasPrefix(name, "../") || strings.Contains(name, ":") || strings.ContainsAny(name, "\x00\r\n") {
		return "", errors.New("unsafe archive path")
	}
	return name, nil
}

func validBaseName(name string) bool {
	return name != "" && name != "." && name != ".." && len(name) <= maxBaseName && filepath.Base(name) == name && !strings.ContainsAny(name, `/\\`) && utf8.ValidString(name)
}

// Extract writes validated archive entries into a new staging directory.
func Extract(contents Contents, destination string) error {
	return ExtractWithLimits(contents, destination, RestoreLimits{})
}

// ExtractWithLimits writes a verified archive into a new staging directory under configured limits.
func ExtractWithLimits(contents Contents, destination string, limits RestoreLimits) error {
	if err := verifyManifest(contents.Manifest, contents.Files); err != nil {
		return err
	}
	if err := checkLimits(contents, limits); err != nil {
		return err
	}
	if _, err := os.Lstat(destination); err == nil {
		return fmt.Errorf("restore destination already exists: %s", destination)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect restore destination: %w", err)
	}
	if err := os.MkdirAll(destination, 0700); err != nil {
		return fmt.Errorf("create restore staging directory: %w", err)
	}
	complete := false
	defer func() {
		if !complete {
			_ = os.RemoveAll(destination)
		}
	}()
	for name, data := range contents.Files {
		clean, err := cleanPath(name)
		if err != nil {
			return err
		}
		restoredPath := clean
		if strings.HasPrefix(clean, "ssl-external/") {
			base := strings.TrimPrefix(clean, "ssl-external/")
			if base != "server-cert.pem" && base != "server-key.pem" {
				return fmt.Errorf("invalid external TLS archive path %s", clean)
			}
			restoredPath = filepath.ToSlash(filepath.Join("ssl", base))
		}
		output := filepath.Join(destination, filepath.FromSlash(restoredPath))
		if err := os.MkdirAll(filepath.Dir(output), 0700); err != nil {
			return fmt.Errorf("create restore directory: %w", err)
		}
		if err := os.WriteFile(output, data, 0600); err != nil {
			return fmt.Errorf("write restored file %s: %w", restoredPath, err)
		}
	}
	complete = true
	return nil
}

// VerifySQLite checks a database snapshot with SQLite's integrity_check pragma.
// tempBase must be a project-scoped OS temp directory with owner-only access.
func VerifySQLite(data []byte, tempBase string) (resultErr error) {
	if tempBase == "" {
		return errors.New("SQLite verification temp directory is required")
	}
	if err := os.MkdirAll(tempBase, 0700); err != nil {
		return fmt.Errorf("create SQLite verification temp directory: %w", err)
	}
	staging, err := os.MkdirTemp(tempBase, "backup-verify-")
	if err != nil {
		return fmt.Errorf("create SQLite verification staging directory: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(staging); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove SQLite verification staging directory: %w", err))
		}
	}()
	filename := filepath.Join(staging, "snapshot.db")
	if err := os.WriteFile(filename, data, 0600); err != nil {
		return fmt.Errorf("write SQLite verification snapshot: %w", err)
	}
	connector, err := sqlite.NewConnector(filename)
	if err != nil {
		return fmt.Errorf("open SQLite verification snapshot: %w", err)
	}
	database := sql.OpenDB(connector)
	defer func() {
		if err := database.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close SQLite verification database: %w", err))
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var result string
	if err := database.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&result); err != nil {
		return fmt.Errorf("check SQLite backup integrity: %w", err)
	}
	if result != "ok" {
		return fmt.Errorf("SQLite integrity check failed: %s", result)
	}
	return nil
}

// VerifyDatabases runs SQLite integrity checks on the server and user database files present.
func VerifyDatabases(contents Contents, tempBase string) error {
	for name, data := range contents.Files {
		base := filepath.Base(name)
		if base != "server.db" && base != "users.db" {
			continue
		}
		if err := VerifySQLite(data, tempBase); err != nil {
			return fmt.Errorf("verify %s: %w", name, err)
		}
	}
	return nil
}
