package name

import (
	"regexp"
	"strings"

	"golang.org/x/text/unicode/norm"
)

var slugPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)

var reserved = map[string]struct{}{}

func init() {
	for _, name := range strings.Fields(`api server static assets healthz health status metrics version webhook webhooks internal private public well-known cgi-bin tmp temp backup backups peers debug test dev staging null undefined nil true false default index home main admin administrator administration root superuser sysadmin sysop system sys operator owner staff moderator mod manager management manage console panel cpanel backend config configuration wp-admin wp-login phpmyadmin adminer webmaster postmaster hostmaster abuse noreply no-reply bot bots anonymous guest everyone nobody me self www mail ftp smtp imap pop ns ns1 ns2 localhost login logout register signup signin signout auth oauth callback account accounts profile settings dashboard user users org orgs organization organizations team teams group groups password reset verify invite invites preferences search explore discover trending help support docs documentation about contact terms privacy legal security info new edit delete create update all download downloads upload billing sales hello graphql mcp swagger rest rpc ws websocket cdn media uploads files images css js fonts img .well-known robots.txt sitemap.xml feed.xml rss.xml atom.xml favicon.ico manifest.json humans.txt security.txt llms.txt ads.txt feed rss atom sitemap robots favicon manifest browserconfig.xml sw.js service-worker.js`) {
		reserved[name] = struct{}{}
	}
}

var privileged = map[string]struct{}{
	"admin": {}, "administrator": {}, "administration": {}, "root": {}, "superuser": {}, "sysadmin": {}, "sysop": {}, "system": {}, "sys": {}, "operator": {}, "owner": {}, "staff": {}, "moderator": {}, "mod": {}, "manager": {}, "management": {}, "manage": {}, "console": {}, "panel": {}, "cpanel": {}, "backend": {}, "config": {}, "configuration": {}, "webmaster": {}, "postmaster": {}, "hostmaster": {}, "abuse": {}, "noreply": {}, "no-reply": {}, "bot": {}, "bots": {},
}

var fileExtensions = []string{".xml", ".txt", ".json", ".ico", ".html", ".htm", ".php", ".js", ".css", ".map", ".webmanifest", ".png", ".jpg", ".svg", ".zip"}

func Normalize(value string) string {
	return strings.ToLower(norm.NFKC.String(strings.TrimSpace(value)))
}

func IsReserved(value string) bool {
	value = Normalize(value)
	value = strings.TrimPrefix(value, "@")
	if value == "" || strings.HasPrefix(value, ".") || strings.HasPrefix(value, "_") {
		return true
	}
	if _, ok := reserved[value]; ok {
		return true
	}
	for _, extension := range fileExtensions {
		if strings.HasSuffix(value, extension) {
			return true
		}
	}
	for name := range privileged {
		if strings.HasPrefix(value, name) {
			suffix := strings.TrimPrefix(value, name)
			digitsOnly := suffix != ""
			for _, digit := range suffix {
				if digit < '0' || digit > '9' {
					digitsOnly = false
					break
				}
			}
			if digitsOnly {
				return true
			}
		}
	}
	return false
}

func ValidSlug(value string) bool {
	value = Normalize(value)
	return ValidSlugSyntax(value) && !IsReserved(value)
}

// ValidSlugSyntax reports whether a normalized slug matches the syntax and length rules.
func ValidSlugSyntax(value string) bool {
	value = Normalize(value)
	return len(value) >= 2 && len(value) <= 39 && !strings.Contains(value, "--") && slugPattern.MatchString(value)
}
