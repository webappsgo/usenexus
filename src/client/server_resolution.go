package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type serverCandidate struct {
	source   string
	url      string
	explicit bool
}

func resolveServerAddress(flagURL, envURL, domain, port, configured string, cluster []string, official string) (string, []string, error) {
	var candidates []serverCandidate
	if flagURL != "" {
		candidates = append(candidates, serverCandidate{source: "--server", url: flagURL, explicit: true})
	} else if envURL != "" {
		candidates = append(candidates, serverCandidate{source: "USENEXUS_SERVER_PRIMARY", url: envURL, explicit: true})
	}
	if flagURL == "" && envURL == "" && domain != "" {
		host := strings.TrimSpace(strings.Split(domain, ",")[0])
		candidateURL := host
		if parsed, err := url.Parse(host); err != nil || parsed.Scheme == "" || parsed.Host == "" {
			scheme := "https"
			candidateURL = scheme + "://" + host
			if port != "" && !strings.Contains(host, "://") {
				portValue := strings.TrimSpace(strings.Split(port, ",")[0])
				if portValue == "80" {
					scheme = "http"
				}
				candidateURL = scheme + "://" + host + ":" + portValue
			}
		}
		candidates = append(candidates, serverCandidate{source: "DOMAIN/PORT", url: candidateURL, explicit: true})
	}
	if flagURL == "" && envURL == "" {
		if configured != "" {
			candidates = append(candidates, serverCandidate{source: "server.primary", url: configured})
		}
		for _, node := range cluster {
			candidates = append(candidates, serverCandidate{source: "server.cluster", url: node})
		}
		if official != "" {
			candidates = append(candidates, serverCandidate{source: "OfficialSite", url: official})
		}
	}

	var tried []string
	for _, candidate := range candidates {
		tried = append(tried, candidate.url)
		if err := validateServerAddress(candidate.url); err != nil {
			if candidate.explicit {
				return "", tried, fmt.Errorf("%s server %q failed /api/autodiscover: %w", candidate.source, candidate.url, err)
			}
			continue
		}
		return strings.TrimRight(candidate.url, "/"), tried, nil
	}
	return "", tried, nil
}

func validServerURL(value string) bool {
	parsed, err := url.Parse(strings.TrimSpace(value))
	return err == nil && parsed.Host != "" && parsed.User == nil && parsed.RawQuery == "" && parsed.Fragment == "" && (parsed.Scheme == "https" || parsed.Scheme == "http")
}

func validateServerAddress(value string) (resultErr error) {
	if !validServerURL(value) {
		return errors.New("URL must be an HTTP or HTTPS origin")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	endpoint := strings.TrimRight(value, "/") + "/api/autodiscover"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", projectName+"-cli/"+Version)
	client := &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if len(via) > 0 && !sameOrigin(via[0].URL, request.URL) {
			return errors.New("autodiscover redirect changed origin")
		}
		return nil
	}}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close autodiscovery response: %w", err))
		}
	}()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", response.StatusCode)
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result); err != nil {
		return errors.New("invalid discovery response")
	}
	if !result.OK || result.Data.Name != projectName {
		return errors.New("response is not this project's discovery document")
	}
	return nil
}
