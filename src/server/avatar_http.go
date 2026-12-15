package server

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/draw"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/server/store"
	_ "golang.org/x/image/bmp"
	_ "golang.org/x/image/webp"
)

const avatarUploadLimit = 2 << 20

var avatarOwnerIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

type avatarResponse struct {
	Type string            `json:"type"`
	URLs map[string]string `json:"urls"`
}

func avatarURLs(ownerType, ownerID string, avatar store.Avatar, email string, tor bool) avatarResponse {
	if avatar.Type == "upload" && !tor {
		urls := make(map[string]string, 5)
		for _, size := range []string{"original", "256", "128", "64", "32"} {
			urls[size] = fmt.Sprintf("/uploads/avatars/%s_%s_%s.png", ownerType, ownerID, size)
		}
		return avatarResponse{Type: "upload", URLs: urls}
	}
	if !tor && ownerType == "user" {
		hash := md5.Sum([]byte(strings.ToLower(strings.TrimSpace(email))))
		digest := hex.EncodeToString(hash[:])
		urls := make(map[string]string, 4)
		for _, size := range []string{"256", "128", "64", "32"} {
			urls[size] = fmt.Sprintf("https://www.gravatar.com/avatar/%s?s=%s&d=identicon", digest, size)
		}
		return avatarResponse{Type: "gravatar", URLs: urls}
	}
	return avatarResponse{Type: "default", URLs: map[string]string{"256": "/server/avatar-default", "128": "/server/avatar-default", "64": "/server/avatar-default", "32": "/server/avatar-default"}}
}

func (a *App) userAvatarAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	avatar, err := a.Store.Avatar(r.Context(), "user", user.ID)
	if err != nil {
		http.Error(w, "avatar unavailable", http.StatusInternalServerError)
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, avatarURLs("user", user.ID, avatar, user.Email, a.isTorRequest(r)))
	case http.MethodDelete:
		if err := a.removeAvatarFiles("user", user.ID); err != nil {
			http.Error(w, "avatar could not be reset", http.StatusInternalServerError)
			return
		}
		if err := a.Store.SetAvatar(r.Context(), store.Avatar{OwnerType: "user", OwnerID: user.ID, Type: "gravatar"}); err != nil {
			http.Error(w, "avatar could not be reset", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, avatarURLs("user", user.ID, store.Avatar{Type: "gravatar"}, user.Email, a.isTorRequest(r)))
	case http.MethodPatch:
		var request struct {
			Type string `json:"type"`
			URL  string `json:"url"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&request) != nil || request.Type != "gravatar" || strings.TrimSpace(request.URL) != "" {
			http.Error(w, "only Gravatar reset is supported; external avatar URLs are rejected", http.StatusUnprocessableEntity)
			return
		}
		if err := a.removeAvatarFiles("user", user.ID); err != nil {
			http.Error(w, "avatar could not be reset", http.StatusInternalServerError)
			return
		}
		if err := a.Store.SetAvatar(r.Context(), store.Avatar{OwnerType: "user", OwnerID: user.ID, Type: "gravatar"}); err != nil {
			http.Error(w, "avatar could not be reset", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, avatarURLs("user", user.ID, store.Avatar{Type: "gravatar"}, user.Email, a.isTorRequest(r)))
	case http.MethodPost:
		if err := a.uploadAvatar(w, r, "user", user.ID); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		writeJSON(w, http.StatusOK, avatarURLs("user", user.ID, store.Avatar{Type: "upload"}, user.Email, a.isTorRequest(r)))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *App) organizationAvatarAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	org, err := a.Store.OrganizationBySlug(r.Context(), chi.URLParam(r, "slug"), user.ID, false)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if org.Visibility != "public" && org.YourRole == "" {
		http.NotFound(w, r)
		return
	}
	avatar, err := a.Store.Avatar(r.Context(), "org", org.ID)
	if err != nil {
		http.Error(w, "avatar unavailable", http.StatusInternalServerError)
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, avatarURLs("org", org.ID, avatar, "", a.isTorRequest(r)))
	case http.MethodDelete, http.MethodPatch:
		if org.YourRole != "owner" && org.YourRole != "admin" {
			http.Error(w, "organization administrator required", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPatch {
			var request struct {
				Type string `json:"type"`
				URL  string `json:"url"`
			}
			if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&request) != nil || request.Type != "gravatar" || strings.TrimSpace(request.URL) != "" {
				http.Error(w, "only Gravatar reset is supported; external avatar URLs are rejected", http.StatusUnprocessableEntity)
				return
			}
		}
		if err := a.removeAvatarFiles("org", org.ID); err != nil {
			http.Error(w, "avatar could not be reset", http.StatusInternalServerError)
			return
		}
		avatar = store.Avatar{OwnerType: "org", OwnerID: org.ID, Type: "gravatar"}
		if err := a.Store.SetAvatar(r.Context(), avatar); err != nil {
			http.Error(w, "avatar could not be reset", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, avatarURLs("org", org.ID, avatar, "", a.isTorRequest(r)))
	case http.MethodPost:
		if org.YourRole != "owner" && org.YourRole != "admin" {
			http.Error(w, "organization administrator required", http.StatusForbidden)
			return
		}
		if err := a.uploadAvatar(w, r, "org", org.ID); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		writeJSON(w, http.StatusOK, avatarURLs("org", org.ID, store.Avatar{Type: "upload"}, "", a.isTorRequest(r)))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *App) uploadAvatar(w http.ResponseWriter, r *http.Request, ownerType, ownerID string) (resultErr error) {
	r.Body = http.MaxBytesReader(w, r.Body, avatarUploadLimit+64*1024)
	if err := r.ParseMultipartForm(avatarUploadLimit); err != nil {
		return errors.New("avatar upload exceeds 2 MB or is invalid")
	}
	if r.MultipartForm != nil {
		defer func() {
			if err := r.MultipartForm.RemoveAll(); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("remove avatar upload temporary files: %w", err))
			}
		}()
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		return errors.New("avatar file is required")
	}
	defer func() {
		if err := file.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close uploaded avatar: %w", err))
		}
	}()
	data, err := io.ReadAll(io.LimitReader(file, avatarUploadLimit+1))
	if err != nil || len(data) == 0 || len(data) > avatarUploadLimit {
		return errors.New("avatar upload exceeds 2 MB or is invalid")
	}
	config, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || config.Width < 64 || config.Height < 64 {
		return errors.New("avatar must be a supported raster image at least 64 by 64 pixels")
	}
	if config.Width > 8192 || config.Height > 8192 {
		return errors.New("avatar dimensions are too large")
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return errors.New("avatar image could not be decoded")
	}
	if img.Bounds().Dx() > 8192 || img.Bounds().Dy() > 8192 {
		return errors.New("avatar dimensions are too large")
	}
	root := filepath.Join(a.DataDir, "avatars")
	if err := os.MkdirAll(root, 0700); err != nil {
		return fmt.Errorf("avatar storage unavailable")
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("avatar storage unavailable")
	}
	square := centerCrop(img)
	if square.Bounds().Dx() > 1024 {
		square = resizeAvatar(square, 1024)
	}
	for _, size := range []int{0, 256, 128, 64, 32} {
		variant := square
		name := "original"
		if size > 0 {
			name = fmt.Sprint(size)
			variant = resizeAvatar(square, size)
		}
		var output bytes.Buffer
		if err := png.Encode(&output, variant); err != nil {
			return errors.New("avatar image could not be encoded")
		}
		path := filepath.Join(root, fmt.Sprintf("%s_%s_%s.png", ownerType, ownerID, name))
		if err := writeAvatarFile(path, output.Bytes()); err != nil {
			return errors.New("avatar storage unavailable")
		}
	}
	if err := a.Store.SetAvatar(r.Context(), store.Avatar{OwnerType: ownerType, OwnerID: ownerID, Type: "upload", Extension: "png"}); err != nil {
		return fmt.Errorf("avatar settings could not be saved")
	}
	return nil
}

func centerCrop(source image.Image) image.Image {
	bounds := source.Bounds()
	size := bounds.Dx()
	if bounds.Dy() < size {
		size = bounds.Dy()
	}
	x := bounds.Min.X + (bounds.Dx()-size)/2
	y := bounds.Min.Y + (bounds.Dy()-size)/2
	result := image.NewRGBA(image.Rect(0, 0, size, size))
	draw.Draw(result, result.Bounds(), source, image.Pt(x, y), draw.Src)
	return result
}

func resizeAvatar(source image.Image, size int) image.Image {
	out := image.NewRGBA(image.Rect(0, 0, size, size))
	src := source.Bounds()
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			sx := src.Min.X + x*src.Dx()/size
			sy := src.Min.Y + y*src.Dy()/size
			out.Set(x, y, source.At(sx, sy))
		}
	}
	return out
}

func writeAvatarFile(path string, content []byte) (resultErr error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".avatar-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if tmp != nil {
			if err := tmp.Close(); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("close temporary avatar: %w", err))
			}
		}
		if err := os.Remove(tmpName); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove temporary avatar: %w", err))
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		return err
	}
	if _, err := tmp.Write(content); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	tmp = nil
	return os.Rename(tmpName, path)
}

func (a *App) removeAvatarFiles(ownerType, ownerID string) error {
	if a.DataDir == "" || !avatarOwnerIDPattern.MatchString(ownerID) {
		return nil
	}
	root := filepath.Join(a.DataDir, "avatars")
	if info, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("avatar storage unavailable")
	}
	for _, size := range []string{"original", "256", "128", "64", "32"} {
		path := filepath.Join(root, fmt.Sprintf("%s_%s_%s.png", ownerType, ownerID, size))
		if info, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("avatar storage unavailable")
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) serveAvatar(w http.ResponseWriter, r *http.Request) {
	ownerType := chi.URLParam(r, "owner_type")
	ownerID := chi.URLParam(r, "owner_id")
	size := chi.URLParam(r, "size")
	ext := chi.URLParam(r, "extension")
	if (ownerType != "user" && ownerType != "org") || !avatarOwnerIDPattern.MatchString(ownerID) || (size != "original" && size != "256" && size != "128" && size != "64" && size != "32") || ext != "png" {
		http.NotFound(w, r)
		return
	}
	root := filepath.Join(a.DataDir, "avatars")
	path := filepath.Join(root, fmt.Sprintf("%s_%s_%s.png", ownerType, ownerID, size))
	avatar, avatarErr := a.Store.Avatar(r.Context(), ownerType, ownerID)
	info, err := os.Lstat(path)
	if avatarErr != nil || avatar.Type != "upload" || err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		http.NotFound(w, r)
		return
	}
	var visibility string
	_, user, authenticated := a.currentUser(r)
	if ownerType == "user" {
		_, err := a.Store.UserByID(r.Context(), ownerID)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		settings, err := a.Store.UserPrivacySettings(r.Context(), ownerID)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		visibility = settings.Visibility
		if visibility != "public" && (!authenticated || user.ID != ownerID) {
			http.NotFound(w, r)
			return
		}
	} else {
		org, err := a.Store.OrganizationByID(r.Context(), ownerID)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		visibility = org.Visibility
		if visibility != "public" {
			if !authenticated {
				http.NotFound(w, r)
				return
			}
			memberOrg, memberErr := a.Store.OrganizationBySlug(r.Context(), org.Slug, user.ID, false)
			if memberErr != nil || memberOrg.YourRole == "" {
				http.NotFound(w, r)
				return
			}
		}
	}
	if visibility == "public" {
		w.Header().Set("Cache-Control", "public, max-age=300")
		etag := fmt.Sprintf("\"%x-%x\"", info.Size(), info.ModTime().UnixNano())
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	} else {
		w.Header().Set("Cache-Control", "private, no-store")
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeFile(w, r, path)
}

func (a *App) avatarDefault(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = io.WriteString(w, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128"><rect width="128" height="128" rx="64" fill="#566173"/><circle cx="64" cy="46" r="24" fill="#dce3ed"/><path d="M20 118c4-26 20-40 44-40s40 14 44 40" fill="#dce3ed"/></svg>`)
}
