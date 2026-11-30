// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google-agentic-trust/trusted-discovery/api/v1alpha1"
	"github.com/google-agentic-trust/trusted-discovery/pkg/identity"
)

// FetchOptions configures how ARD and AI Catalog sources are loaded and filtered.
type FetchOptions struct {
	AllowHTTPLoopback bool
	Timeout           time.Duration
	Query             string
	TypeFilter        string
	HTTPClient        *http.Client
}

// LoadSources loads ARD / AI Catalog entries from one or more local files, bare domains,
// static `.well-known` manifest URLs, or live ARD Registry endpoints, and merges detached
// multi-contributor `trustManifests[]` overlays matching the same `(identifier, digest)`.
func LoadSources(ctx context.Context, sources []string, opts FetchOptions) ([]v1alpha1.ArdEntry, error) {
	if len(sources) == 0 {
		return nil, errors.New("at least one --source (file, domain, or URL) is required")
	}
	var all []v1alpha1.ArdEntry
	for _, src := range sources {
		src = strings.TrimSpace(src)
		if src == "" {
			continue
		}
		entries, err := loadSingleSource(ctx, src, opts)
		if err != nil {
			return nil, fmt.Errorf("load source %q: %w", src, err)
		}
		all = append(all, entries...)
	}
	merged := MergeEntries(all)
	return FilterEntries(merged, opts.Query, opts.TypeFilter), nil
}

func loadSingleSource(ctx context.Context, src string, opts FetchOptions) ([]v1alpha1.ArdEntry, error) {
	if strings.HasPrefix(src, "file://") {
		u, err := url.Parse(src)
		if err != nil {
			return nil, err
		}
		return loadLocalCatalogFile(u.Path)
	}
	if !strings.HasPrefix(src, "https://") && !strings.HasPrefix(src, "http://") {
		if info, err := os.Stat(src); err == nil && !info.IsDir() {
			return loadLocalCatalogFile(src)
		}
		if err := v1alpha1.ValidatePublisherDomain(strings.ToLower(src)); err == nil {
			return discoverFromBaseURL(ctx, "https://"+strings.ToLower(src), opts)
		}
		return nil, fmt.Errorf("%q is neither an existing local file nor a valid domain or HTTPS URL", src)
	}
	return discoverFromURL(ctx, src, opts)
}

func loadLocalCatalogFile(path string) ([]v1alpha1.ArdEntry, error) {
	cleanPath := filepath.Clean(path)
	info, err := os.Stat(cleanPath)
	if err != nil {
		return nil, err
	}
	if info.Size() > identity.DefaultMaxFetchBytes*4 {
		return nil, fmt.Errorf("catalog file %q exceeds maximum allowed size", cleanPath)
	}
	raw, err := os.ReadFile(cleanPath)
	if err != nil {
		return nil, err
	}
	return ParseCatalogPayload(raw)
}

// ParseCatalogPayload decodes any supported ARD / AI Catalog JSON payload:
// - `ArdManifest` / `AICatalog` (`entries[]`)
// - `ListResponse` (`items[]`)
// - `SearchResponse` (`results[]`)
// - Single `ArdEntry` (`identifier` + `type`)
func ParseCatalogPayload(raw []byte) ([]v1alpha1.ArdEntry, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty JSON payload")
	}

	var probe map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}

	if _, hasEntries := probe["entries"]; hasEntries {
		var manifest v1alpha1.ArdManifest
		if err := json.Unmarshal(trimmed, &manifest); err != nil {
			return nil, fmt.Errorf("decode catalog entries: %w", err)
		}
		return manifest.Entries, nil
	}
	if _, hasItems := probe["items"]; hasItems {
		var lr v1alpha1.ListResponse
		if err := json.Unmarshal(trimmed, &lr); err != nil {
			return nil, fmt.Errorf("decode list items: %w", err)
		}
		return lr.Items, nil
	}
	if _, hasResults := probe["results"]; hasResults {
		var sr v1alpha1.SearchResponse
		if err := json.Unmarshal(trimmed, &sr); err != nil {
			return nil, fmt.Errorf("decode search results: %w", err)
		}
		out := make([]v1alpha1.ArdEntry, 0, len(sr.Results))
		for _, r := range sr.Results {
			out = append(out, r.ArdEntry)
		}
		return out, nil
	}
	if _, hasID := probe["identifier"]; hasID {
		var single v1alpha1.ArdEntry
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return nil, fmt.Errorf("decode single entry: %w", err)
		}
		return []v1alpha1.ArdEntry{single}, nil
	}
	return nil, errors.New("unrecognized catalog JSON shape: expected entries[], items[], results[], or single ArdEntry")
}

func discoverFromURL(ctx context.Context, rawURL string, opts FetchOptions) ([]v1alpha1.ArdEntry, error) {
	u, err := validateSourceURL(rawURL, opts.AllowHTTPLoopback)
	if err != nil {
		return nil, err
	}
	if u.Path != "" && u.Path != "/" {
		if strings.HasSuffix(strings.ToLower(u.Path), ".json") || strings.HasSuffix(u.Path, "/agents") || strings.HasSuffix(u.Path, "/resources") {
			raw, err := fetchSourceBytes(ctx, rawURL, opts)
			if err != nil {
				return nil, err
			}
			return ParseCatalogPayload(raw)
		}
		if strings.HasSuffix(u.Path, "/search") {
			return postSearchEndpoint(ctx, rawURL, opts)
		}
	}
	return discoverFromBaseURL(ctx, strings.TrimRight(rawURL, "/"), opts)
}

func discoverFromBaseURL(ctx context.Context, baseURL string, opts FetchOptions) ([]v1alpha1.ArdEntry, error) {
	if strings.TrimSpace(opts.Query) != "" {
		for _, searchPath := range []string{"/v1/search", "/search"} {
			entries, err := postSearchEndpoint(ctx, baseURL+searchPath, opts)
			if err == nil {
				return entries, nil
			}
		}
	}

	var tried []string
	for _, candidatePath := range []string{
		"/.well-known/ard.json",
		"/.well-known/ai-catalog.json",
		"/v1/resources",
		"/agents",
	} {
		target := baseURL + candidatePath
		raw, err := fetchSourceBytes(ctx, target, opts)
		if err != nil {
			tried = append(tried, fmt.Sprintf("%s (%v)", target, err))
			continue
		}
		entries, err := ParseCatalogPayload(raw)
		if err != nil {
			tried = append(tried, fmt.Sprintf("%s (%v)", target, err))
			continue
		}
		return entries, nil
	}
	return nil, fmt.Errorf("no ARD or AI Catalog discovered from %s; tried: %s", baseURL, strings.Join(tried, "; "))
}

func postSearchEndpoint(ctx context.Context, searchURL string, opts FetchOptions) ([]v1alpha1.ArdEntry, error) {
	if _, err := validateSourceURL(searchURL, opts.AllowHTTPLoopback); err != nil {
		return nil, err
	}
	httpClient := selectHTTPClient(searchURL, opts)
	reqBody := v1alpha1.SearchRequest{
		Query: v1alpha1.QueryModel{
			Text: strings.TrimSpace(opts.Query),
		},
		Federation: v1alpha1.FederationAuto,
	}
	if mediaTypes := expandTypeFilter(opts.TypeFilter); len(mediaTypes) > 0 {
		reqBody.Query.Filter = map[string]any{"type": mediaTypes}
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, searchURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, searchURL)
	}
	limited := io.LimitReader(resp.Body, identity.DefaultMaxFetchBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > identity.DefaultMaxFetchBytes {
		return nil, fmt.Errorf("search response from %s exceeded %d bytes", searchURL, identity.DefaultMaxFetchBytes)
	}
	return ParseCatalogPayload(raw)
}

func fetchSourceBytes(ctx context.Context, rawURL string, opts FetchOptions) ([]byte, error) {
	u, err := validateSourceURL(rawURL, opts.AllowHTTPLoopback)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(u.Scheme, "https") && !isLoopbackHost(u.Hostname()) && opts.HTTPClient == nil {
		return identity.SafeFetchBytes(ctx, identity.NewSafeHTTPClient(effectiveTimeout(opts.Timeout)), rawURL, identity.DefaultMaxFetchBytes)
	}
	httpClient := selectHTTPClient(rawURL, opts)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	limited := io.LimitReader(resp.Body, identity.DefaultMaxFetchBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > identity.DefaultMaxFetchBytes {
		return nil, fmt.Errorf("response exceeded %d bytes", identity.DefaultMaxFetchBytes)
	}
	return raw, nil
}

func selectHTTPClient(rawURL string, opts FetchOptions) *http.Client {
	if opts.HTTPClient != nil {
		return opts.HTTPClient
	}
	u, err := url.Parse(rawURL)
	if err == nil && opts.AllowHTTPLoopback && isLoopbackHost(u.Hostname()) {
		return &http.Client{
			Timeout: effectiveTimeout(opts.Timeout),
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return identity.NewSafeHTTPClient(effectiveTimeout(opts.Timeout))
}

func effectiveTimeout(d time.Duration) time.Duration {
	if d <= 0 {
		return identity.DefaultFetchTimeout
	}
	return d
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func validateSourceURL(rawURL string, allowHTTPLoopback bool) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid URL %q: %w", rawURL, err)
	}
	if u.User != nil {
		return nil, fmt.Errorf("credentials in URL %q are prohibited", rawURL)
	}
	if allowHTTPLoopback && isLoopbackHost(u.Hostname()) && (strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")) {
		return u, nil
	}
	return identity.ValidateSafeFetchURL(rawURL)
}

// MergeEntries merges ARD / AI Catalog entries across multiple sources.
// When a detached attestation overlay provides additional `TrustManifest`s for the same
// `(identifier, digest)`, its non-duplicate manifests are appended to the canonical entry.
func MergeEntries(entries []v1alpha1.ArdEntry) []v1alpha1.ArdEntry {
	var out []v1alpha1.ArdEntry
	indexByKey := make(map[string]int, len(entries))

	for _, e := range entries {
		key := e.Identifier + "|" + e.Digest
		idx, exists := indexByKey[key]
		if !exists {
			normalized := e
			allManifests := e.AllTrustManifests()
			if len(allManifests) > 0 {
				normalized.TrustManifest = nil
				normalized.TrustManifests = allManifests
			}
			indexByKey[key] = len(out)
			out = append(out, normalized)
			continue
		}

		dst := &out[idx]
		if dst.URL == "" && e.URL != "" {
			dst.URL = e.URL
		}
		if dst.Version == "" && e.Version != "" {
			dst.Version = e.Version
		}
		if dst.DisplayName == "" && e.DisplayName != "" {
			dst.DisplayName = e.DisplayName
		}
		if dst.Description == "" && e.Description != "" {
			dst.Description = e.Description
		}
		if len(dst.Data) == 0 && len(e.Data) > 0 {
			dst.Data = e.Data
		}

		existingSigs := make(map[string]bool, len(dst.TrustManifests))
		for _, tm := range dst.TrustManifests {
			existingSigs[manifestDedupKey(&tm)] = true
		}
		for _, tm := range e.AllTrustManifests() {
			mk := manifestDedupKey(&tm)
			if !existingSigs[mk] {
				existingSigs[mk] = true
				dst.TrustManifests = append(dst.TrustManifests, tm)
			}
		}
	}
	return out
}

func manifestDedupKey(tm *v1alpha1.TrustManifest) string {
	if tm.Signature != nil && tm.Signature.JWS != "" {
		return tm.EffectiveIdentity() + "|" + tm.Signature.JWS
	}
	d, err := identity.ComputeTrustManifestDigest(tm)
	if err == nil {
		return tm.EffectiveIdentity() + "|" + d
	}
	return tm.EffectiveIdentity()
}

// FilterEntries applies optional client-side text and resource-type filtering.
func FilterEntries(entries []v1alpha1.ArdEntry, query string, typeFilter string) []v1alpha1.ArdEntry {
	allowedTypes := expandTypeFilter(typeFilter)
	typeSet := make(map[string]bool, len(allowedTypes))
	for _, t := range allowedTypes {
		typeSet[strings.ToLower(t)] = true
	}
	tokens := strings.Fields(strings.ToLower(strings.TrimSpace(query)))
	if len(typeSet) == 0 && len(tokens) == 0 {
		return entries
	}

	var out []v1alpha1.ArdEntry
	for _, e := range entries {
		if len(typeSet) > 0 && !typeSet[strings.ToLower(e.Type)] {
			continue
		}
		if len(tokens) > 0 && !matchesTokens(&e, tokens) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func matchesTokens(e *v1alpha1.ArdEntry, tokens []string) bool {
	haystack := strings.ToLower(strings.Join([]string{
		e.Identifier,
		e.DisplayName,
		e.Description,
		strings.Join(e.Capabilities, " "),
		strings.Join(e.Tags, " "),
		strings.Join(e.RepresentativeQueries, " "),
	}, " "))
	for _, tok := range tokens {
		if strings.Contains(haystack, tok) {
			return true
		}
	}
	return false
}

func expandTypeFilter(typeFilter string) []string {
	switch strings.ToLower(strings.TrimSpace(typeFilter)) {
	case "", "all":
		return nil
	case "mcp":
		return []string{v1alpha1.MediaTypeMCPServerCard}
	case "a2a", "agent":
		return []string{v1alpha1.MediaTypeA2AAgentCard, v1alpha1.MediaTypeAgentCard}
	case "skill", "skills":
		return []string{
			v1alpha1.MediaTypeAgentSkillsMD,
			v1alpha1.MediaTypeAgentSkillsJSON,
			v1alpha1.MediaTypeAgentSkillsZIP,
			v1alpha1.MediaTypeAgentSkillsGZIP,
		}
	default:
		return []string{strings.TrimSpace(typeFilter)}
	}
}
