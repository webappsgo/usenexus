package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type contactAntiSpamState struct {
	sync.Mutex
	byIP       map[string][]time.Time
	byEmail    map[string][]time.Time
	global     []time.Time
	strikes    map[string][]time.Time
	banned     map[string]time.Time
	duplicates map[string]time.Time
}

var contactAntiSpam = contactAntiSpamState{
	byIP: make(map[string][]time.Time), byEmail: make(map[string][]time.Time),
	strikes: make(map[string][]time.Time), banned: make(map[string]time.Time),
	duplicates: make(map[string]time.Time),
}

func (a *App) contactRateLimit(r *http.Request, email string, count bool) (string, time.Duration) {
	policy := a.configSnapshot().Server.Pages.Contact.Antispam
	window, err := time.ParseDuration(policy.Window)
	if err != nil || window <= 0 {
		window = time.Hour
	}
	now := time.Now()
	ip := a.clientIP(r)
	if a.isTorRequest(r) || a.isI2PRequest(r) {
		ip = ""
	}
	email = strings.ToLower(strings.TrimSpace(email))
	contactAntiSpam.Lock()
	defer contactAntiSpam.Unlock()
	for key, until := range contactAntiSpam.banned {
		if !now.Before(until) {
			delete(contactAntiSpam.banned, key)
		}
	}
	pruneContactBuckets(contactAntiSpam.byIP, now.Add(-window))
	pruneContactBuckets(contactAntiSpam.byEmail, now.Add(-window))
	pruneContactBuckets(contactAntiSpam.strikes, now.Add(-window))
	if ip != "" {
		if until := contactAntiSpam.banned[ip]; now.Before(until) {
			return "banned", until.Sub(now)
		}
	}
	contactAntiSpam.global = liveContactTimes(contactAntiSpam.global, now.Add(-window))
	if ip != "" {
		contactAntiSpam.byIP[ip] = liveContactTimes(contactAntiSpam.byIP[ip], now.Add(-window))
	}
	if email != "" {
		contactAntiSpam.byEmail[email] = liveContactTimes(contactAntiSpam.byEmail[email], now.Add(-window))
	}
	if ip != "" && policy.PerIP > 0 && len(contactAntiSpam.byIP[ip]) >= policy.PerIP {
		return "rate_ip", window - now.Sub(contactAntiSpam.byIP[ip][0])
	}
	if policy.PerEmail > 0 && len(contactAntiSpam.byEmail[email]) >= policy.PerEmail {
		return "rate_email", window - now.Sub(contactAntiSpam.byEmail[email][0])
	}
	if policy.Global > 0 && len(contactAntiSpam.global) >= policy.Global {
		return "rate_global", window - now.Sub(contactAntiSpam.global[0])
	}
	if count {
		if len(contactAntiSpam.byEmail) >= 50000 && contactAntiSpam.byEmail[email] == nil {
			return "rate_global", window
		}
		if email != "" {
			contactAntiSpam.byEmail[email] = append(contactAntiSpam.byEmail[email], now)
		}
		if ip != "" {
			if len(contactAntiSpam.byIP) >= 50000 && contactAntiSpam.byIP[ip] == nil {
				return "rate_global", window
			}
			contactAntiSpam.byIP[ip] = append(contactAntiSpam.byIP[ip], now)
		}
		contactAntiSpam.global = append(contactAntiSpam.global, now)
	}
	return "", 0
}

func pruneContactBuckets(values map[string][]time.Time, cutoff time.Time) {
	for key, entries := range values {
		live := liveContactTimes(entries, cutoff)
		if len(live) == 0 {
			delete(values, key)
		} else {
			values[key] = live
		}
	}
}

func liveContactTimes(values []time.Time, after time.Time) []time.Time {
	index := 0
	for index < len(values) && values[index].Before(after) {
		index++
	}
	return append([]time.Time(nil), values[index:]...)
}

func (a *App) addContactStrike(r *http.Request, reason string) time.Duration {
	policy := a.configSnapshot().Server.Pages.Contact.Antispam
	if policy.Strikes <= 0 || a.isTorRequest(r) || a.isI2PRequest(r) {
		return 0
	}
	ip := a.clientIP(r)
	if ip == "" {
		return 0
	}
	window, err := time.ParseDuration(policy.Window)
	if err != nil || window <= 0 {
		window = time.Hour
	}
	banFor := time.Duration(policy.BanHours) * time.Hour
	now := time.Now()
	contactAntiSpam.Lock()
	defer contactAntiSpam.Unlock()
	contactAntiSpam.strikes[ip] = liveContactTimes(contactAntiSpam.strikes[ip], now.Add(-window))
	if len(contactAntiSpam.strikes) >= 50000 && contactAntiSpam.strikes[ip] == nil {
		return 0
	}
	contactAntiSpam.strikes[ip] = append(contactAntiSpam.strikes[ip], now)
	if len(contactAntiSpam.strikes[ip]) < policy.Strikes || banFor <= 0 {
		return 0
	}
	contactAntiSpam.banned[ip] = now.Add(banFor)
	delete(contactAntiSpam.strikes, ip)
	return banFor
}

func (a *App) isDuplicateContact(value generalContactRequest) bool {
	window := time.Duration(a.configSnapshot().Server.Pages.Contact.Antispam.DuplicateWindowHours) * time.Hour
	if window <= 0 {
		return false
	}
	parts := []string{strings.ToLower(strings.TrimSpace(value.Email)), strings.ToLower(strings.Join(strings.Fields(value.Subject), " ")), strings.ToLower(strings.Join(strings.Fields(value.Message), " "))}
	digest := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	key := hex.EncodeToString(digest[:])
	now := time.Now()
	contactAntiSpam.Lock()
	defer contactAntiSpam.Unlock()
	for existing, expires := range contactAntiSpam.duplicates {
		if !now.Before(expires) {
			delete(contactAntiSpam.duplicates, existing)
		}
	}
	if _, found := contactAntiSpam.duplicates[key]; found {
		return true
	}
	if len(contactAntiSpam.duplicates) >= 10000 {
		var oldestKey string
		var oldest time.Time
		for existing, expires := range contactAntiSpam.duplicates {
			if oldest.IsZero() || expires.Before(oldest) {
				oldestKey, oldest = existing, expires
			}
		}
		delete(contactAntiSpam.duplicates, oldestKey)
	}
	contactAntiSpam.duplicates[key] = now.Add(window)
	return false
}

func logContactBlocked(a *App, r *http.Request, reason string) {
	if a != nil && a.Logger != nil {
		a.Logger.Warn("contact.spam_blocked", "reason", reason, "ip", a.clientIP(r))
	}
}

func rejectContactRateLimit(w http.ResponseWriter, r *http.Request, api bool, app *App, reason string, retry time.Duration) {
	if retry <= 0 {
		retry = time.Minute
	}
	seconds := int(retry.Round(time.Second).Seconds())
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	logContactBlocked(app, r, reason)
	if api {
		writeAPIError(w, http.StatusTooManyRequests, "RATE_LIMITED", "Please try again later.")
		return
	}
	http.Error(w, "Please try again later.", http.StatusTooManyRequests)
}

func contactStrike(w http.ResponseWriter, r *http.Request, api bool, app *App, reason string) bool {
	logContactBlocked(app, r, reason)
	ban := app.addContactStrike(r, reason)
	if ban <= 0 {
		return false
	}
	seconds := int(ban.Round(time.Second).Seconds())
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	if api {
		writeAPIError(w, http.StatusTooManyRequests, "RATE_LIMITED", "Please try again later.")
	} else {
		http.Error(w, "Please try again later.", http.StatusTooManyRequests)
	}
	return true
}
