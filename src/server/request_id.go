package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
)

type requestIDContextKey struct{}

func RequestIDFromContext(ctx context.Context) string {
	requestID, _ := ctx.Value(requestIDContextKey{}).(string)
	return requestID
}

func (a *App) requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := r.Header.Get("X-Request-ID")
		if requestID == "" {
			requestID = r.Header.Get("X-Correlation-ID")
		}
		if requestID == "" {
			requestID = r.Header.Get("X-Trace-ID")
		}
		if !validRequestID(requestID) {
			invalid := requestID != ""
			var err error
			requestID, err = newRequestID()
			if err != nil {
				if a.Logger != nil {
					a.Logger.Error("generate request ID", "error", err)
				}
				http.Error(w, "Service temporarily unavailable", http.StatusServiceUnavailable)
				return
			}
			if invalid && a.Logger != nil {
				a.Logger.Warn("invalid request ID; generated replacement", "request_id", requestID)
			}
		}
		w.Header().Set("X-Request-ID", requestID)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestIDContextKey{}, requestID)))
	})
}

func validRequestID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	compact := make([]byte, 0, 32)
	for index := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		compact = append(compact, value[index])
	}
	decoded := make([]byte, 16)
	if _, err := hex.Decode(decoded, compact); err != nil {
		return false
	}
	return decoded[6]>>4 == 4 && decoded[8]>>6 == 2
}

func newRequestID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	value[6] = value[6]&0x0f | 0x40
	value[8] = value[8]&0x3f | 0x80
	encoded := hex.EncodeToString(value[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:], nil
}
