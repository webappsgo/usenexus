package server

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/backup"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/importer"
)

const maxImportRequestBytes = 32 << 10

type importRequest struct {
	DryRun         bool   `json:"dry_run"`
	SkipErrors     bool   `json:"skip_errors"`
	SourceRoot     string `json:"source_root,omitempty"`
	INNSpoolDir    string `json:"inn_spool_dir,omitempty"`
	SpoolDir       string `json:"spool_dir,omitempty"`
	ActiveFile     string `json:"active_file,omitempty"`
	NewsgroupsFile string `json:"newsgroups_file,omitempty"`
	PeerConfigFile string `json:"peer_config_file,omitempty"`
	ListsDir       string `json:"lists_dir,omitempty"`
	List           string `json:"list,omitempty"`
	SkipArchives   bool   `json:"skip_archives,omitempty"`
	MboxFile       string `json:"mbox_file,omitempty"`
	DatabaseDSN    string `json:"database_dsn,omitempty"`
	Group          string `json:"group,omitempty"`
	CreateGroup    bool   `json:"create_group,omitempty"`
	GroupFilter    string `json:"group_filter,omitempty"`
}

func (a *App) importAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.clientAdminAuth(w, r, true)
	if !ok {
		return
	}
	if identity.admin == nil {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Server administrator access is required.")
		return
	}
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}
	format := importer.Format(strings.ToLower(strings.TrimSpace(chi.URLParam(r, "format"))))
	if format != importer.FormatINN && format != importer.FormatMailman2 && format != importer.FormatMailman3 && format != importer.FormatMbox {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Format must be inn, mailman2, mailman3, or mbox.")
		return
	}
	if a.DataDir == "" {
		writeAPIError(w, http.StatusServiceUnavailable, "IMPORT_UNAVAILABLE", "The server data directory is unavailable.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxImportRequestBytes)
	decoder := newRequestJSONDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request importRequest
	if err := decoder.Decode(&request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Import request must be a valid JSON object.")
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Import request must contain one JSON object.")
		return
	}
	if request.SourceRoot != "" || request.SpoolDir != "" {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Import source and spool directories are selected by the server.")
		return
	}
	dataRoot, err := filepath.Abs(a.DataDir)
	if err != nil {
		a.internalError(w, r, fmt.Errorf("resolve server data directory: %w", err))
		return
	}
	dataRoot, err = filepath.EvalSymlinks(dataRoot)
	if err != nil {
		a.internalError(w, r, fmt.Errorf("resolve server data directory: %w", err))
		return
	}
	sourceRoot := filepath.Join(dataRoot, "imports")
	if err := os.MkdirAll(sourceRoot, 0700); err != nil {
		a.internalError(w, r, fmt.Errorf("prepare import source directory: %w", err))
		return
	}
	info, err := os.Lstat(sourceRoot)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		writeAPIError(w, http.StatusServiceUnavailable, "IMPORT_UNAVAILABLE", "The server import source directory is unavailable.")
		return
	}
	if a.Store == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "IMPORT_UNAVAILABLE", "The server database is unavailable.")
		return
	}
	serverConfig := a.configSnapshot().Server
	importLimits, err := backup.LimitsFromConfig(config.RestoreConfig{
		MaxArchiveSize:  serverConfig.Import.MaxArchiveSize,
		MaxExpandedSize: serverConfig.Import.MaxExpandedSize,
		MaxFiles:        serverConfig.Import.MaxFiles,
		MaxFileSize:     serverConfig.Import.MaxFileSize,
		MaxRatio:        serverConfig.Import.MaxRatio,
		MaxPathLength:   4096,
	})
	if err != nil {
		a.internalError(w, r, fmt.Errorf("load import source limits: %w", err))
		return
	}
	options := importer.Options{
		Format: format, SourceRoot: sourceRoot, SpoolDir: request.INNSpoolDir,
		ActiveFile: request.ActiveFile, NewsgroupsFile: request.NewsgroupsFile,
		PeerConfigFile: request.PeerConfigFile,
		ListsDir:       request.ListsDir, List: request.List, SkipArchives: request.SkipArchives,
		MboxFile: request.MboxFile, DatabaseDSN: request.DatabaseDSN,
		Group: request.Group, CreateGroup: request.CreateGroup,
		GroupFilter: request.GroupFilter, DryRun: request.DryRun,
		SkipErrors: request.SkipErrors, ArticleSpoolDir: filepath.Join(a.DataDir, "spool"),
		MaxFileBytes: importLimits.MaxFileBytes, MaxTotalBytes: importLimits.MaxTotalBytes, MaxFiles: importLimits.MaxFiles,
	}
	plan, err := importer.Run(r.Context(), options, a.Store)
	if err != nil {
		if format == importer.FormatMailman3 {
			writeAPIError(w, http.StatusUnprocessableEntity, "IMPORT_FAILED", "The Mailman 3 database import failed. Verify the read-only database source and schema.")
			return
		}
		writeAPIError(w, http.StatusUnprocessableEntity, "IMPORT_FAILED", "The import source is invalid or could not be applied.")
		return
	}
	if !request.DryRun {
		a.recordAudit(r, audit.Entry{
			Event: "data.imported", Category: "configuration", Severity: "info",
			Actor:   audit.Actor{Type: "admin", ID: identity.admin.Username},
			Target:  map[string]any{"type": "import", "format": string(format)},
			Details: map[string]any{"groups": plan.ImportedGroups, "members": plan.ImportedMembers, "articles": plan.ImportedArticles, "peers": plan.ImportedPeers, "duplicates": plan.Duplicates, "skipped": plan.Skipped},
			Result:  "success",
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"format": string(format), "dry_run": plan.DryRun,
		"planned":    map[string]int{"groups": len(plan.Groups), "members": len(plan.Members), "articles": len(plan.Articles), "peers": len(plan.Peers)},
		"imported":   map[string]int{"groups": plan.ImportedGroups, "members": plan.ImportedMembers, "articles": plan.ImportedArticles, "peers": plan.ImportedPeers},
		"duplicates": plan.Duplicates, "skipped": plan.Skipped, "errors": plan.Errors, "warnings": plan.Warnings,
	}})
}
