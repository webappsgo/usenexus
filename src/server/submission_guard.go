package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"
)

const (
	submissionGuardRetention = 5 * time.Second
	maxSubmissionBodyBytes   = 16 << 20
)

type submissionGuard struct {
	mu      sync.Mutex
	entries map[string]*submissionEntry
}

type submissionEntry struct {
	done     chan struct{}
	response *submissionResponse
}

type submissionResponse struct {
	status int
	header http.Header
	body   []byte
}

func (guard *submissionGuard) Middleware(app *App, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !isFormRequest(r) {
			next.ServeHTTP(w, r)
			return
		}

		body, err := io.ReadAll(io.LimitReader(r.Body, maxSubmissionBodyBytes+1))
		if err != nil {
			app.renderErrorPage(w, r, http.StatusBadRequest, "Invalid form", "The submitted form could not be read.")
			return
		}
		if len(body) > maxSubmissionBodyBytes {
			app.renderErrorPage(w, r, http.StatusRequestEntityTooLarge, "Form too large", "The submitted form exceeds the allowed size.")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		key := submissionKey(app, r, body)

		guard.mu.Lock()
		if guard.entries == nil {
			guard.entries = make(map[string]*submissionEntry)
		}
		entry := guard.entries[key]
		if entry != nil && entry.response == nil {
			done := entry.done
			guard.mu.Unlock()
			select {
			case <-done:
				replaySubmissionResponse(w, entry.response)
				return
			case <-r.Context().Done():
				return
			}
		}

		entry = &submissionEntry{done: make(chan struct{})}
		guard.entries[key] = entry
		guard.mu.Unlock()

		recorder := httptest.NewRecorder()
		next.ServeHTTP(recorder, r)
		result := recorder.Result()
		responseBody, readErr := io.ReadAll(result.Body)
		_ = result.Body.Close()
		if readErr != nil {
			responseBody = nil
		}
		response := &submissionResponse{
			status: result.StatusCode,
			header: result.Header.Clone(),
			body:   responseBody,
		}
		replaySubmissionResponse(w, response)

		guard.mu.Lock()
		entry.response = response
		close(entry.done)
		guard.mu.Unlock()
		time.AfterFunc(submissionGuardRetention, func() {
			guard.mu.Lock()
			if guard.entries[key] == entry {
				delete(guard.entries, key)
			}
			guard.mu.Unlock()
		})

	})
}

func isFormRequest(r *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return false
	}
	return mediaType == "application/x-www-form-urlencoded" || mediaType == "multipart/form-data"
}

func submissionKey(app *App, r *http.Request, body []byte) string {
	identity := ""
	for _, cookieName := range []string{app.adminSessionCookieName(), app.userSessionCookieName()} {
		if cookie, err := r.Cookie(cookieName); err == nil && cookie.Value != "" {
			identity = cookieName + ":" + cookie.Value
			break
		}
	}
	if authorization := r.Header.Get("Authorization"); authorization != "" {
		authorizationHash := sha256.Sum256([]byte(authorization))
		identity += ":authorization:" + hex.EncodeToString(authorizationHash[:])
	}
	if identity == "" {
		identity = "address:" + app.clientIP(r)
		if cookie, err := r.Cookie(userCSRFCookie); err == nil && cookie.Value != "" {
			csrfHash := sha256.Sum256([]byte(cookie.Value))
			identity += ":" + userCSRFCookie + ":" + hex.EncodeToString(csrfHash[:])
		}
	}

	bodyHash := sha256.Sum256(body)
	keyHash := sha256.Sum256([]byte(strings.Join([]string{identity, r.Method, r.URL.Path, hex.EncodeToString(bodyHash[:])}, "\x00")))
	return hex.EncodeToString(keyHash[:])
}

func replaySubmissionResponse(w http.ResponseWriter, response *submissionResponse) {
	for name, values := range response.header {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	w.WriteHeader(response.status)
	_, _ = w.Write(response.body)
}
