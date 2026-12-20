package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/server/store"
)

const (
	atomFeedType = "application/atom+xml; charset=utf-8"
	rssFeedType  = "application/rss+xml; charset=utf-8"
)

var errFeedGroupUnavailable = errors.New("public feed group is unavailable")

type feedItem struct {
	Article store.Article
	Group   string
	Link    string
}

type atomDocument struct {
	XMLName xml.Name     `xml:"http://www.w3.org/2005/Atom feed"`
	Title   string       `xml:"title"`
	ID      string       `xml:"id"`
	Link    atomFeedLink `xml:"link"`
	Entries []atomEntry  `xml:"entry"`
}

type atomFeedLink struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr,omitempty"`
}

type atomEntry struct {
	Title   string       `xml:"title"`
	ID      string       `xml:"id"`
	Link    atomFeedLink `xml:"link"`
	Updated string       `xml:"updated"`
	Summary string       `xml:"summary"`
}

type rssDocument struct {
	XMLName xml.Name   `xml:"rss"`
	Version string     `xml:"version,attr"`
	Channel rssChannel `xml:"channel"`
}

type rssChannel struct {
	Title string    `xml:"title"`
	Link  string    `xml:"link"`
	Desc  string    `xml:"description"`
	Items []rssItem `xml:"item"`
}

type rssItem struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	GUID        string `xml:"guid"`
	GUIDIsPerma bool   `xml:"isPermaLink,attr"`
	PubDate     string `xml:"pubDate"`
	Description string `xml:"description"`
}

func (a *App) atomFeed(w http.ResponseWriter, r *http.Request) {
	a.writeSyndicationFeed(w, r, "", true)
}

func (a *App) rssFeed(w http.ResponseWriter, r *http.Request) {
	a.writeSyndicationFeed(w, r, "", false)
}

func (a *App) groupAtomFeed(w http.ResponseWriter, r *http.Request) {
	a.writeSyndicationFeed(w, r, chi.URLParam(r, "group"), true)
}

func (a *App) groupRSSFeed(w http.ResponseWriter, r *http.Request) {
	a.writeSyndicationFeed(w, r, chi.URLParam(r, "group"), false)
}

func (a *App) writeSyndicationFeed(w http.ResponseWriter, r *http.Request, groupName string, atom bool) {
	feedPath := "/feed.xml"
	if groupName != "" {
		feedPath = "/groups/" + groupName + "/feed.xml"
		if !atom {
			feedPath = "/groups/" + groupName + "/rss.xml"
		}
	} else if !atom {
		feedPath = "/rss.xml"
	}
	feedURL, absolute := a.BuildAbsoluteURL(r, feedPath)
	if !absolute {
		a.warnMissingPublicOrigin(r, "syndication feed")
		http.Error(w, "feed URL is unavailable", http.StatusServiceUnavailable)
		return
	}
	title := strings.TrimSpace(a.configSnapshot().Server.SEO.Feed.Title)
	if title == "" {
		title = "usenexus"
	}
	items, err := a.publicFeedItems(r, groupName)
	if err != nil {
		if errors.Is(err, errPublicOriginUnavailable) {
			a.warnMissingPublicOrigin(r, "syndication feed")
			http.Error(w, "feed URL is unavailable", http.StatusServiceUnavailable)
			return
		}
		if errors.Is(err, errFeedGroupUnavailable) {
			http.NotFound(w, r)
			return
		}
		a.internalError(w, r, err)
		return
	}
	maxItems := a.configSnapshot().Server.SEO.Feed.MaxItems
	if maxItems < 1 || maxItems > 200 {
		maxItems = 50
	}
	if len(items) > maxItems {
		items = items[:maxItems]
	}
	var data []byte
	contentType := atomFeedType
	if atom {
		data, err = marshalAtomFeed(title, feedURL, items)
	} else {
		contentType = rssFeedType
		data, err = marshalRSSFeed(title, feedURL, items)
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	digest := sha256.Sum256(data)
	etag := `"` + hex.EncodeToString(digest[:]) + `"`
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("ETag", etag)
	if matchesETag(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if len(items) != 0 {
		latest := items[0].Article.Date.UTC().Truncate(time.Second)
		w.Header().Set("Last-Modified", latest.Format(http.TimeFormat))
		if r.Header.Get("If-None-Match") == "" {
			if since := r.Header.Get("If-Modified-Since"); since != "" {
				if parsed, parseErr := http.ParseTime(since); parseErr == nil && !latest.After(parsed) {
					w.WriteHeader(http.StatusNotModified)
					return
				}
			}
		}
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

func (a *App) publicFeedItems(r *http.Request, groupName string) ([]feedItem, error) {
	groups, err := a.Store.ListGroups(r.Context())
	if err != nil {
		return nil, err
	}
	if groupName != "" {
		group, err := a.Store.GroupByName(r.Context(), groupName)
		if err != nil || group.Visibility != "public" {
			return nil, errFeedGroupUnavailable
		}
		groups = []store.Group{group}
	}
	items := make([]feedItem, 0)
	seen := make(map[string]struct{})
	for _, group := range groups {
		if group.Visibility != "public" {
			continue
		}
		articles, err := a.Store.ListVisibleGroupArticles(r.Context(), group.Name, 100)
		if err != nil {
			return nil, err
		}
		for _, article := range articles {
			if article.MessageID == "" || article.Date.IsZero() {
				continue
			}
			if _, duplicate := seen[article.MessageID]; duplicate {
				continue
			}
			seen[article.MessageID] = struct{}{}
			permalink, absolute := a.BuildAbsoluteURL(r, "/articles/"+url.PathEscape(article.MessageID))
			if !absolute {
				return nil, errPublicOriginUnavailable
			}
			items = append(items, feedItem{Article: article, Group: group.Name, Link: permalink})
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Article.Date.Equal(items[j].Article.Date) {
			return items[i].Article.MessageID > items[j].Article.MessageID
		}
		return items[i].Article.Date.After(items[j].Article.Date)
	})
	return items, nil
}

func marshalAtomFeed(title, feedURL string, items []feedItem) ([]byte, error) {
	document := atomDocument{Title: feedText(title, 140), ID: feedURL, Link: atomFeedLink{Href: feedURL, Rel: "self"}, Entries: make([]atomEntry, 0, len(items))}
	for _, item := range items {
		document.Entries = append(document.Entries, atomEntry{Title: feedText(item.Article.Subject, 140), ID: item.Link, Link: atomFeedLink{Href: item.Link}, Updated: item.Article.Date.UTC().Format(time.RFC3339), Summary: feedText(item.Group+" · "+item.Article.Subject, 280)})
	}
	data, err := xml.Marshal(document)
	if err != nil {
		return nil, fmt.Errorf("encode Atom feed: %w", err)
	}
	return append([]byte(xml.Header), data...), nil
}

func marshalRSSFeed(title, feedURL string, items []feedItem) ([]byte, error) {
	document := rssDocument{Version: "2.0", Channel: rssChannel{Title: feedText(title, 140), Link: feedURL, Desc: feedText(title, 280), Items: make([]rssItem, 0, len(items))}}
	for _, item := range items {
		document.Channel.Items = append(document.Channel.Items, rssItem{Title: feedText(item.Article.Subject, 140), Link: item.Link, GUID: item.Link, GUIDIsPerma: true, PubDate: item.Article.Date.UTC().Format(time.RFC822Z), Description: feedText(item.Group+" · "+item.Article.Subject, 280)})
	}
	data, err := xml.Marshal(document)
	if err != nil {
		return nil, fmt.Errorf("encode RSS feed: %w", err)
	}
	return append([]byte(xml.Header), data...), nil
}

func feedText(value string, maxRunes int) string {
	value = strings.Join(strings.Fields(strings.ToValidUTF8(value, "")), " ")
	var clean strings.Builder
	for _, char := range value {
		if char == '\t' || char == '\n' || char == '\r' || char >= 0x20 && char <= 0xD7FF || char >= 0xE000 && char <= 0xFFFD || char >= 0x10000 && char <= 0x10FFFF {
			clean.WriteRune(char)
		}
	}
	runes := []rune(clean.String())
	if len(runes) > maxRunes {
		runes = runes[:maxRunes]
	}
	return string(runes)
}

func matchesETag(header, etag string) bool {
	for _, candidate := range strings.Split(header, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || candidate == etag || strings.TrimPrefix(candidate, "W/") == etag {
			return true
		}
	}
	return false
}
