package server

import (
	"net/http"
	"path"
	"strings"
)

func (a *App) csrfRequired(r *http.Request) bool {
	if r == nil || r.URL == nil || !a.configSnapshot().Server.CSRF.Enabled {
		return false
	}
	requestPath := r.URL.Path
	if requestPath == "/api" || strings.HasPrefix(requestPath, "/api/") {
		return false
	}
	for _, pattern := range a.configSnapshot().Server.CSRF.ExemptPaths {
		if matchPathGlob(pattern, requestPath) {
			return false
		}
	}
	return true
}

func matchPathGlob(pattern, requestPath string) bool {
	if !strings.HasPrefix(pattern, "/") || !strings.HasPrefix(requestPath, "/") {
		return false
	}
	patterns := strings.Split(strings.TrimPrefix(pattern, "/"), "/")
	segments := strings.Split(strings.TrimPrefix(requestPath, "/"), "/")
	var match func(int, int) bool
	match = func(patternIndex, pathIndex int) bool {
		if patternIndex == len(patterns) {
			return pathIndex == len(segments)
		}
		if patterns[patternIndex] == "**" {
			for next := pathIndex; next <= len(segments); next++ {
				if match(patternIndex+1, next) {
					return true
				}
			}
			return false
		}
		if pathIndex == len(segments) {
			return false
		}
		segmentMatches, err := path.Match(patterns[patternIndex], segments[pathIndex])
		return err == nil && segmentMatches && match(patternIndex+1, pathIndex+1)
	}
	return match(0, 0)
}

func (a *App) validPreferenceCSRF(r *http.Request) bool {
	return !a.csrfRequired(r) || validPreferenceCSRF(r)
}
