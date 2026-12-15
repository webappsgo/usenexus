package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
)

type brandingField struct{ Name, Label, Value string }
type brandingData struct {
	Fields               []brandingField
	CSRF, Action, Error  string
	VerificationCustom   string
	NoIndex, OG, Twitter bool
	SitemapImages        bool
}

var brandingTemplate = template.Must(template.New("admin-branding").Parse(`<section class="section-card"><h2>Branding and SEO</h2>{{if .Error}}<p role="alert" class="error">{{.Error}}</p>{{end}}<form method="post" enctype="multipart/form-data" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}">{{range .Fields}}<label>{{.Label}} <input class="input" name="{{.Name}}" value="{{.Value}}"></label>{{end}}<label>Custom verification tags (one per line)<textarea class="input" name="verification_custom" rows="4">{{.VerificationCustom}}</textarea><span>Use name|attribute=value or property|attribute=value.</span></label><label><input type="checkbox" name="sitemap_include_images"{{if .SitemapImages}} checked{{end}}> Include image URLs in the sitemap</label><label><input type="checkbox" name="noindex"{{if .NoIndex}} checked{{end}}> noindex,nofollow</label><label><input type="checkbox" name="opengraph_enabled"{{if .OG}} checked{{end}}> OpenGraph enabled</label><label><input type="checkbox" name="twitter_enabled"{{if .Twitter}} checked{{end}}> Twitter cards enabled</label><button class="btn btn-primary" type="submit">Save branding</button></form></section>`))

func (a *App) adminBrandingPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	b, seo, ui := a.configSnapshot().Server.Branding, a.configSnapshot().Server.SEO, a.configSnapshot().Web.UI
	problem := ""
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 7<<20)
		if err := r.ParseMultipartForm(6 << 20); err != nil || !a.validSessionCSRF(r, session) {
			a.renderBrandingPage(w, r, b, seo, ui, "The form expired or could not be read.", http.StatusForbidden)
			return
		}
		b.Title, b.Tagline, b.Description = strings.TrimSpace(r.FormValue("title")), strings.TrimSpace(r.FormValue("tagline")), strings.TrimSpace(r.FormValue("description"))
		b.Logo, b.Favicon = strings.TrimSpace(r.FormValue("logo")), strings.TrimSpace(r.FormValue("favicon"))
		seo.Keywords, seo.Author, seo.OGImage = splitAdminLines(r.FormValue("keywords")), strings.TrimSpace(r.FormValue("author")), strings.TrimSpace(r.FormValue("og_image"))
		seo.TwitterHandle, seo.TitleSeparator, seo.Canonical = strings.TrimSpace(r.FormValue("twitter_handle")), r.FormValue("title_separator"), strings.TrimSpace(r.FormValue("canonical"))
		seo.NoIndex = r.FormValue("noindex") == "on"
		seo.OpenGraph.Enabled = r.FormValue("opengraph_enabled") == "on"
		seo.OpenGraph.Type = strings.TrimSpace(r.FormValue("opengraph_type"))
		seo.OpenGraph.SiteName = strings.TrimSpace(r.FormValue("opengraph_site_name"))
		seo.Twitter.Enabled = r.FormValue("twitter_enabled") == "on"
		seo.Twitter.Card = r.FormValue("twitter_card")
		seo.Twitter.Creator = strings.TrimSpace(r.FormValue("twitter_creator"))
		seo.Verification.Google = strings.TrimSpace(r.FormValue("verification_google"))
		seo.Verification.Bing = strings.TrimSpace(r.FormValue("verification_bing"))
		seo.Verification.Yandex = strings.TrimSpace(r.FormValue("verification_yandex"))
		seo.Verification.Baidu = strings.TrimSpace(r.FormValue("verification_baidu"))
		seo.Verification.Pinterest = strings.TrimSpace(r.FormValue("verification_pinterest"))
		seo.Verification.Facebook = strings.TrimSpace(r.FormValue("verification_facebook"))
		if value := strings.TrimSpace(r.FormValue("sitemap_max_urls")); value != "" {
			maxURLs, err := strconv.Atoi(value)
			if err != nil {
				problem = "Sitemap maximum URLs must be an integer between 1 and 50000."
			} else {
				seo.Sitemap.MaxURLs = maxURLs
			}
		}
		seo.Sitemap.IncludeImages = r.FormValue("sitemap_include_images") == "on"
		seo.Verification.Custom = nil
		for _, line := range splitAdminLines(r.FormValue("verification_custom")) {
			attribute, content, found := strings.Cut(line, "=")
			if !found {
				problem = "Custom verification tags must use name|attribute=value or property|attribute=value."
				break
			}
			kind, value, found := strings.Cut(attribute, "|")
			if !found {
				problem = "Custom verification tags must specify name or property before the attribute."
				break
			}
			tag := config.VerificationMetaTag{Content: strings.TrimSpace(content)}
			switch strings.TrimSpace(kind) {
			case "name":
				tag.Name = strings.TrimSpace(value)
			case "property":
				tag.Property = strings.TrimSpace(value)
			default:
				problem = "Custom verification tag attribute must be name or property."
			}
			if problem != "" {
				break
			}
			seo.Verification.Custom = append(seo.Verification.Custom, tag)
		}
		ui.Theme, ui.Accent = r.FormValue("theme"), r.FormValue("accent")
		for _, upload := range []struct {
			name   string
			target *string
		}{{"logo_file", &b.Logo}, {"favicon_file", &b.Favicon}, {"og_image_file", &seo.OGImage}} {
			asset, err := storeBrandingImage(a.ConfigPath, r, upload.name)
			if err != nil {
				problem = err.Error()
				break
			}
			if asset != "" {
				*upload.target = asset
			}
		}
		seo.MetaTags = map[string]string{}
		for _, line := range splitAdminLines(r.FormValue("meta_tags")) {
			key, value, found := strings.Cut(line, "=")
			if !found {
				problem = "Meta tags must use name=value, one per line."
				break
			}
			seo.MetaTags[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
		if problem == "" {
			if err := config.ValidateBrandingSettings(b, seo, ui); err != nil {
				problem = err.Error()
			}
		}
		if problem != "" {
			a.renderBrandingPage(w, r, b, seo, ui, problem, http.StatusUnprocessableEntity)
			return
		}
		if err := config.SaveBrandingSettings(a.ConfigPath, b, seo, ui); err != nil {
			a.Logger.Error("save branding settings", "error", err)
			a.renderBrandingPage(w, r, b, seo, ui, "Branding could not be saved.", http.StatusServiceUnavailable)
			return
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Branding, cfg.Server.SEO, cfg.Web.UI = b, seo, ui })
		a.recordAudit(r, audit.Entry{Event: "admin.branding_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		page := "branding"
		if strings.HasSuffix(r.URL.Path, "/seo") {
			page = "seo"
		}
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/"+page+"?status="+url.QueryEscape("Branding saved."), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.renderBrandingPage(w, r, b, seo, ui, "", http.StatusOK)
}

func (a *App) renderBrandingPage(w http.ResponseWriter, r *http.Request, b config.BrandingConfig, s config.SEOConfig, u config.WebUIConfig, problem string, status int) {
	csrf := ""
	if session, _, ok := a.currentAdmin(r); ok {
		if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
			csrf = cookie.Value
		}
	}
	fields := []brandingField{{"title", "Title", b.Title}, {"tagline", "Tagline", b.Tagline}, {"description", "Description", b.Description}, {"logo", "Logo URL/data URI/asset filename", b.Logo}, {"favicon", "Favicon URL/data URI/asset filename", b.Favicon}, {"theme", "Theme (dark/light/auto)", u.Theme}, {"accent", "Accent color", u.Accent}, {"keywords", "Keywords (comma separated)", strings.Join(s.Keywords, ", ")}, {"author", "Author", s.Author}, {"og_image", "OpenGraph image URL/data URI/asset filename", s.OGImage}, {"twitter_handle", "Twitter handle", s.TwitterHandle}, {"title_separator", "Title separator", s.TitleSeparator}, {"canonical", "Canonical HTTPS origin", s.Canonical}, {"opengraph_type", "OpenGraph type", s.OpenGraph.Type}, {"opengraph_site_name", "OpenGraph site name", s.OpenGraph.SiteName}, {"twitter_card", "Twitter card (summary/summary_large_image)", s.Twitter.Card}, {"twitter_creator", "Twitter creator", s.Twitter.Creator}, {"verification_google", "Google Search Console code", s.Verification.Google}, {"verification_bing", "Bing Webmaster code", s.Verification.Bing}, {"verification_yandex", "Yandex Webmaster code", s.Verification.Yandex}, {"verification_baidu", "Baidu Webmaster code", s.Verification.Baidu}, {"verification_pinterest", "Pinterest verification code", s.Verification.Pinterest}, {"verification_facebook", "Facebook domain verification code", s.Verification.Facebook}}
	fields = append(fields, brandingField{"sitemap_max_urls", "Sitemap maximum URLs (1–50000)", strconv.Itoa(s.Sitemap.MaxURLs)})
	tags := make([]string, 0, len(s.MetaTags))
	for name, value := range s.MetaTags {
		tags = append(tags, name+"="+value)
	}
	fields = append(fields, brandingField{"meta_tags", "Custom meta tags, name=value per line", strings.Join(tags, "\n")})
	customVerification := make([]string, 0, len(s.Verification.Custom))
	for _, tag := range s.Verification.Custom {
		if tag.Name != "" {
			customVerification = append(customVerification, "name|"+tag.Name+"="+tag.Content)
		} else {
			customVerification = append(customVerification, "property|"+tag.Property+"="+tag.Content)
		}
	}
	var body strings.Builder
	action := "/server/" + a.configSnapshot().Server.AdminPath + "/branding"
	if strings.HasSuffix(r.URL.Path, "/seo") {
		action = "/server/" + a.configSnapshot().Server.AdminPath + "/seo"
	}
	if err := brandingTemplate.Execute(&body, brandingData{Fields: fields, CSRF: csrf, Action: action, Error: problem, VerificationCustom: strings.Join(customVerification, "\n"), NoIndex: s.NoIndex, OG: s.OpenGraph.Enabled, Twitter: s.Twitter.Enabled, SitemapImages: s.Sitemap.IncludeImages}); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Branding and SEO", Body: template.HTML(body.String()), Message: r.URL.Query().Get("status")}, status)
}

func (a *App) adminBrandingAPI(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"branding": a.configSnapshot().Server.Branding, "seo": a.configSnapshot().Server.SEO, "ui": a.configSnapshot().Web.UI})
	case http.MethodPatch:
		if token.Scope == "read" {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
			return
		}
		var update struct {
			Branding *config.BrandingConfig `json:"branding"`
			SEO      *config.SEOConfig      `json:"seo"`
			UI       *config.WebUIConfig    `json:"ui"`
		}
		if err := decodeAdminJSON(w, r, 1<<20, &update); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid branding object is required.")
			return
		}
		b, s, u := a.configSnapshot().Server.Branding, a.configSnapshot().Server.SEO, a.configSnapshot().Web.UI
		if update.Branding != nil {
			b = *update.Branding
		}
		if update.SEO != nil {
			s = *update.SEO
		}
		if update.UI != nil {
			u = *update.UI
		}
		if err := config.ValidateBrandingSettings(b, s, u); err != nil {
			status := http.StatusUnprocessableEntity
			if errors.Is(err, config.ErrBrandingImageTooLarge) {
				status = http.StatusRequestEntityTooLarge
			}
			writeAPIError(w, status, "VALIDATION_FAILED", "Branding settings are invalid.")
			return
		}
		createdAssets := []string{}
		for _, field := range []*string{&b.Logo, &b.Favicon, &s.OGImage} {
			if !strings.HasPrefix(*field, "data:") {
				continue
			}
			asset, path, err := storeBrandingDataURI(a.ConfigPath, *field)
			if err != nil {
				for _, created := range createdAssets {
					_ = os.Remove(created)
				}
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Branding image data is invalid.")
				return
			}
			*field = asset
			createdAssets = append(createdAssets, path)
		}
		if err := config.SaveBrandingSettings(a.ConfigPath, b, s, u); err != nil {
			for _, created := range createdAssets {
				_ = os.Remove(created)
			}
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Branding, cfg.Server.SEO, cfg.Web.UI = b, s, u })
		a.recordAudit(r, audit.Entry{Event: "admin.branding_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"success": true})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH for branding settings.")
	}
}

func storeBrandingDataURI(configPath, value string) (assetName, assetPath string, resultErr error) {
	mediaType, data, err := config.DecodeBrandingDataURI(value)
	if err != nil {
		return "", "", err
	}
	extension := map[string]string{"image/png": ".png", "image/jpeg": ".jpg", "image/webp": ".webp", "image/x-icon": ".ico", "image/svg+xml": ".svg"}[mediaType]
	if extension == "" || (extension == ".svg" && !isSafeBrandingSVG(data)) {
		return "", "", errors.New("branding image content is invalid")
	}
	nameBytes := make([]byte, 16)
	if _, err := rand.Read(nameBytes); err != nil {
		return "", "", err
	}
	assetName = hex.EncodeToString(nameBytes) + extension
	directory := filepath.Join(filepath.Dir(configPath), "assets")
	if err := os.MkdirAll(directory, 0700); err != nil {
		return "", "", err
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return "", "", err
	}
	temporary, err := os.CreateTemp(directory, ".branding-data-*")
	if err != nil {
		return "", "", err
	}
	temporaryPath := temporary.Name()
	defer func() {
		if err := os.Remove(temporaryPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove temporary branding data: %w", err))
		}
	}()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return "", "", err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return "", "", err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return "", "", err
	}
	if err := temporary.Close(); err != nil {
		return "", "", err
	}
	assetPath = filepath.Join(directory, assetName)
	if err := os.Rename(temporaryPath, assetPath); err != nil {
		return "", "", err
	}
	return assetName, assetPath, nil
}

func storeBrandingImage(configPath string, r *http.Request, field string) (asset string, resultErr error) {
	file, _, err := r.FormFile(field)
	if err == http.ErrMissingFile {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read %s upload: %w", field, err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close %s upload: %w", field, err))
		}
	}()
	data, err := io.ReadAll(io.LimitReader(file, (2<<20)+1))
	if err != nil {
		return "", fmt.Errorf("read %s upload: %w", field, err)
	}
	if len(data) == 0 || len(data) > 2<<20 {
		return "", errors.New("branding image must be between 1 byte and 2 MiB")
	}
	ext := ""
	mimeType := http.DetectContentType(data)
	switch {
	case strings.HasPrefix(mimeType, "image/png"):
		ext = ".png"
	case strings.HasPrefix(mimeType, "image/jpeg"):
		ext = ".jpg"
	case strings.HasPrefix(mimeType, "image/webp"):
		ext = ".webp"
	case strings.HasPrefix(mimeType, "image/x-icon"), strings.HasPrefix(mimeType, "image/vnd.microsoft.icon"):
		ext = ".ico"
	case isSafeBrandingSVG(data):
		ext = ".svg"
	default:
		return "", errors.New("upload must be PNG, JPEG, WebP, ICO, or a safe SVG image")
	}
	randomName := make([]byte, 16)
	if _, err := rand.Read(randomName); err != nil {
		return "", fmt.Errorf("name uploaded asset: %w", err)
	}
	assetName := hex.EncodeToString(randomName) + ext
	assetDir := filepath.Join(filepath.Dir(configPath), "assets")
	if err := os.MkdirAll(assetDir, 0700); err != nil {
		return "", fmt.Errorf("create branding asset directory: %w", err)
	}
	if err := os.Chmod(assetDir, 0700); err != nil {
		return "", fmt.Errorf("secure branding asset directory: %w", err)
	}
	temp, err := os.CreateTemp(assetDir, ".branding-*")
	if err != nil {
		return "", fmt.Errorf("create branding asset: %w", err)
	}
	tempName := temp.Name()
	defer func() {
		if err := os.Remove(tempName); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove temporary branding asset: %w", err))
		}
	}()
	if err := temp.Chmod(0600); err != nil {
		_ = temp.Close()
		return "", fmt.Errorf("secure branding asset: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return "", fmt.Errorf("write branding asset: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return "", fmt.Errorf("sync branding asset: %w", err)
	}
	if err := temp.Close(); err != nil {
		return "", fmt.Errorf("close branding asset: %w", err)
	}
	if err := os.Rename(tempName, filepath.Join(assetDir, assetName)); err != nil {
		return "", fmt.Errorf("publish branding asset: %w", err)
	}
	return assetName, nil
}

func isSafeBrandingSVG(data []byte) bool {
	decoder := xml.NewDecoder(strings.NewReader(string(data)))
	rootSeen := false
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return rootSeen
		}
		if err != nil {
			return false
		}
		switch value := token.(type) {
		case xml.StartElement:
			name := strings.ToLower(value.Name.Local)
			if !rootSeen {
				if name != "svg" {
					return false
				}
				rootSeen = true
			}
			if name == "script" || name == "foreignobject" || name == "iframe" || name == "object" || name == "embed" {
				return false
			}
			for _, attr := range value.Attr {
				key, val := strings.ToLower(attr.Name.Local), strings.TrimSpace(strings.ToLower(attr.Value))
				if strings.HasPrefix(key, "on") || (key == "href" && val != "" && !strings.HasPrefix(val, "#") && !strings.HasPrefix(val, "data:image/")) {
					return false
				}
			}
		}
	}
}
