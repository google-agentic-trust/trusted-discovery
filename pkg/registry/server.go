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

// Package registry implements an in-cluster and federated Agentic Resource Discovery (ARD v0.91)
// and AI Catalog (v0.9.0) HTTP server supporting `/.well-known/ard.json`, `POST /search`,
// `POST /explore`, `GET /agents`, and `auto`/`referrals`/`none` federation modes.
package registry

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google-agentic-trust/trusted-discovery/api/v1alpha1"
	"github.com/google-agentic-trust/trusted-discovery/pkg/identity"
)

const (
	defaultPageSize    = 10
	maxPageSize        = 100
	maxRequestBodySize = 1 * 1024 * 1024 // 1 MiB
	relevanceCutoff    = 15
)

// Config configures an ARD Registry Server instance.
type Config struct {
	HostInfo           v1alpha1.HostInfo
	SourceURI          string
	Referrals          []v1alpha1.RegistryReferral
	Verifier           *identity.Verifier
	TrustPolicy        *v1alpha1.AgentTrustPolicySpec
	UpstreamHTTPClient *http.Client
	// Optional API token required via `Authorization: Bearer <token>` when RequireAuth is true.
	RequireAuth     bool
	BearerToken     string
	RateLimitPerSec int
}

// Server is a thread-safe ARD v0.91 & AI Catalog v0.9.0 Registry Server.
type Server struct {
	mu          sync.RWMutex
	cfg         Config
	entries     []v1alpha1.ArdEntry
	rateMu      sync.Mutex
	windowStart time.Time
	reqCount    int
}

// NewServer creates a new ARD Registry Server.
func NewServer(cfg Config) *Server {
	if cfg.HostInfo.DisplayName == "" {
		cfg.HostInfo.DisplayName = "Trusted-Discovery Kubernetes ARD Registry"
	}
	if cfg.SourceURI == "" {
		cfg.SourceURI = "https://ard-registry.ate-system.svc.cluster.local/api/v1/"
	}
	if cfg.RateLimitPerSec <= 0 {
		cfg.RateLimitPerSec = 200
	}
	return &Server{
		cfg:         cfg,
		windowStart: time.Now(),
	}
}

// UpsertEntry validates (and optionally cryptographically verifies) an ArdEntry and indexes it.
func (s *Server) UpsertEntry(ctx context.Context, entry v1alpha1.ArdEntry) error {
	if s.cfg.Verifier != nil && s.cfg.TrustPolicy != nil {
		if _, err := s.cfg.Verifier.VerifyEntry(ctx, &entry, s.cfg.TrustPolicy); err != nil {
			return fmt.Errorf("admission rejected by trust policy: %w", err)
		}
	} else {
		if _, err := v1alpha1.ValidateArdEntry(&entry); err != nil {
			return fmt.Errorf("invalid ARD entry: %w", err)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.entries {
		if s.entries[i].Identifier == entry.Identifier && s.entries[i].Version == entry.Version {
			s.entries[i] = entry
			return nil
		}
	}
	s.entries = append(s.entries, entry)
	return nil
}

// ReplaceEntries validates and atomically replaces the in-memory entry catalog.
func (s *Server) ReplaceEntries(ctx context.Context, entries []v1alpha1.ArdEntry) error {
	validated := make([]v1alpha1.ArdEntry, 0, len(entries))
	for _, entry := range entries {
		if s.cfg.Verifier != nil && s.cfg.TrustPolicy != nil {
			if _, err := s.cfg.Verifier.VerifyEntry(ctx, &entry, s.cfg.TrustPolicy); err != nil {
				return fmt.Errorf("admission rejected by trust policy: %w", err)
			}
		} else {
			if _, err := v1alpha1.ValidateArdEntry(&entry); err != nil {
				return fmt.Errorf("invalid ARD entry: %w", err)
			}
		}
		validated = append(validated, entry)
	}
	s.mu.Lock()
	s.entries = validated
	s.mu.Unlock()
	return nil
}

// Handler returns the hardened http.Handler serving all ARD & AI Catalog endpoints.
func (s *Server) Handler() http.Handler {
	return s.HandlerWithExtraRoutes(nil)
}

// HandlerWithExtraRoutes returns the hardened http.Handler serving all ARD & AI Catalog endpoints
// alongside any additional routes registered on the mux.
func (s *Server) HandlerWithExtraRoutes(registerExtra func(mux *http.ServeMux)) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/ard.json", s.handleWellKnownManifest)
	mux.HandleFunc("/.well-known/ai-catalog.json", s.handleWellKnownManifest)
	mux.HandleFunc("/search", s.handleSearch)
	mux.HandleFunc("/explore", s.handleExplore)
	mux.HandleFunc("/agents", s.handleListAgents)
	mux.HandleFunc("/healthz", s.handleHealthz)
	if registerExtra != nil {
		registerExtra(mux)
	}
	return s.securityMiddleware(mux)
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Mandatory secure web headers (CSP, nosniff, DENY clickjacking, no-store, permissions policy)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")

		// Propagate W3C traceparent correlation if valid ASCII (ARD §5.5)
		if tp := r.Header.Get("traceparent"); tp != "" && len(tp) <= 128 && !strings.ContainsAny(tp, "\r\n") {
			w.Header().Set("traceparent", tp)
		}

		// Strict HTTP Method allow-list (only GET and POST permitted; disable TRACE, PUT, DELETE, etc.)
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "INVALID_ARGUMENT", "HTTP method not allowed; only GET and POST are supported")
			return
		}

		// Rate limiting check
		if !s.allowRequest() {
			writeAPIError(w, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "Too many requests; rate limit exceeded")
			return
		}

		// Optional Bearer authentication check (skip on /healthz)
		if s.cfg.RequireAuth && r.URL.Path != "/healthz" {
			authHeader := r.Header.Get("Authorization")
			const prefix = "Bearer "
			if !strings.HasPrefix(authHeader, prefix) {
				writeAPIError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "Missing or invalid Bearer token")
				return
			}
			presented := strings.TrimPrefix(authHeader, prefix)
			if subtle.ConstantTimeCompare([]byte(presented), []byte(s.cfg.BearerToken)) != 1 {
				writeAPIError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "Invalid credentials")
				return
			}
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodySize)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) allowRequest() bool {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	now := time.Now()
	if now.Sub(s.windowStart) >= time.Second {
		s.windowStart = now
		s.reqCount = 0
	}
	s.reqCount++
	return s.reqCount <= s.cfg.RateLimitPerSec
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "INVALID_ARGUMENT", "GET required")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleWellKnownManifest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "INVALID_ARGUMENT", "GET required")
		return
	}
	s.mu.RLock()
	entriesCopy := make([]v1alpha1.ArdEntry, len(s.entries))
	copy(entriesCopy, s.entries)
	s.mu.RUnlock()

	manifest := v1alpha1.ArdManifest{
		SpecVersion: "0.9.0",
		Host:        &s.cfg.HostInfo,
		Entries:     entriesCopy,
	}
	w.Header().Set("Content-Type", v1alpha1.MediaTypeAICatalog)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(manifest)
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "INVALID_ARGUMENT", "POST required for /search")
		return
	}
	var req v1alpha1.SearchRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "INVALID_ARGUMENT", fmt.Sprintf("Malformed search request: %v", err))
		return
	}
	if strings.TrimSpace(req.Query.Text) == "" {
		writeAPIError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "query.text is required for POST /search (ARD §5.3.2)")
		return
	}

	fedMode := req.Federation
	if fedMode == "" {
		fedMode = v1alpha1.FederationAuto
	}
	if fedMode != v1alpha1.FederationAuto && fedMode != v1alpha1.FederationReferrals && fedMode != v1alpha1.FederationNone {
		writeAPIError(w, http.StatusBadRequest, "INVALID_ARGUMENT", fmt.Sprintf("Unsupported federation mode %q: must be auto, referrals, or none", fedMode))
		return
	}

	pageSize := req.PageSize
	if pageSize <= 0 {
		pageSize = defaultPageSize
	} else if pageSize > maxPageSize {
		pageSize = maxPageSize
	}
	offset, err := decodePageToken(req.PageToken)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "Invalid pageToken")
		return
	}

	matched, err := s.evaluateQuery(req.Query)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
		return
	}

	localCount := len(matched)
	upstreamCount := 0

	// Federation handling (ARD §5.4)
	var referrals []v1alpha1.RegistryReferral
	if fedMode == v1alpha1.FederationReferrals {
		referrals = append(referrals, s.cfg.Referrals...)
	} else if fedMode == v1alpha1.FederationAuto && len(s.cfg.Referrals) > 0 {
		upstreamResults := s.fetchUpstreamFederation(r.Context(), req.Query)
		seen := make(map[string]bool, len(matched))
		for _, item := range matched {
			seen[item.Identifier] = true
		}
		for _, up := range upstreamResults {
			if !seen[up.Identifier] {
				seen[up.Identifier] = true
				matched = append(matched, up)
				upstreamCount++
			}
		}
		sort.SliceStable(matched, func(i, j int) bool {
			return matched[i].Score > matched[j].Score
		})
	}

	s.logf("\033[1;33mPOST /search\033[0m query=\033[35m%q\033[0m federation=\033[36m%s\033[0m -> localHits=\033[1;32m%d\033[0m upstreamHits=\033[1;32m%d\033[0m referrals=\033[1;33m%d\033[0m",
		req.Query.Text, fedMode, localCount, upstreamCount, len(referrals))

	var nextPageToken string
	if offset > len(matched) {
		matched = nil
	} else {
		end := offset + pageSize
		if end < len(matched) {
			nextPageToken = encodePageToken(end)
			matched = matched[offset:end]
		} else {
			matched = matched[offset:]
		}
	}
	if matched == nil {
		matched = []v1alpha1.SearchResultItem{}
	}

	resp := v1alpha1.SearchResponse{
		Results:   matched,
		Referrals: referrals,
		PageToken: nextPageToken,
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleExplore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "INVALID_ARGUMENT", "POST required for /explore")
		return
	}
	var req v1alpha1.ExploreRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "INVALID_ARGUMENT", fmt.Sprintf("Malformed explore request: %v", err))
		return
	}
	if len(req.ResultType.Facets) == 0 {
		writeAPIError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "resultType.facets is required for POST /explore")
		return
	}

	matched, err := s.evaluateQuery(req.Query)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
		return
	}

	facetsOut := make(map[string]v1alpha1.ExploreFacetResult, len(req.ResultType.Facets))
	for _, fReq := range req.ResultType.Facets {
		limit := fReq.Limit
		if limit <= 0 {
			limit = 20
		}
		minCount := fReq.MinCount
		if minCount <= 0 {
			minCount = 1
		}
		counts := make(map[string]int)
		for _, item := range matched {
			vals, err := extractFieldValues(&item.ArdEntry, fReq.Field)
			if err != nil {
				writeAPIError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
				return
			}
			for _, v := range vals {
				counts[v]++
			}
		}
		var buckets []v1alpha1.ExploreFacetBucket
		for val, c := range counts {
			if c >= minCount {
				buckets = append(buckets, v1alpha1.ExploreFacetBucket{Value: val, Count: c})
			}
		}
		sort.Slice(buckets, func(i, j int) bool {
			if buckets[i].Count != buckets[j].Count {
				return buckets[i].Count > buckets[j].Count
			}
			return buckets[i].Value < buckets[j].Value
		})
		otherCount := 0
		if len(buckets) > limit {
			for _, b := range buckets[limit:] {
				otherCount += b.Count
			}
			buckets = buckets[:limit]
		}
		if buckets == nil {
			buckets = []v1alpha1.ExploreFacetBucket{}
		}
		facetsOut[fReq.Field] = v1alpha1.ExploreFacetResult{
			Buckets:    buckets,
			OtherCount: otherCount,
		}
	}

	writeJSON(w, http.StatusOK, v1alpha1.ExploreResponse{
		ResultType: "facets",
		Facets:     facetsOut,
	})
}

func (s *Server) logf(format string, args ...any) {
	host := s.cfg.HostInfo.DisplayName
	if host == "" {
		host = "Trusted-Discovery Registry"
	}
	msg := fmt.Sprintf(format, args...)
	fmt.Printf("\033[1;36m[%s]\033[0m %s\n", host, msg)
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		s.handlePostAgents(w, r)
		return
	}
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "INVALID_ARGUMENT", "GET or POST required for /agents")
		return
	}
	q := r.URL.Query()
	filterExpr := strings.TrimSpace(q.Get("filter"))
	pageSize := 20
	if ps := q.Get("pageSize"); ps != "" {
		parsed, err := strconv.Atoi(ps)
		if err != nil || parsed <= 0 || parsed > maxPageSize {
			writeAPIError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "Invalid pageSize parameter")
			return
		}
		pageSize = parsed
	}
	offset, err := decodePageToken(q.Get("pageToken"))
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "Invalid pageToken")
		return
	}

	s.mu.RLock()
	all := make([]v1alpha1.ArdEntry, len(s.entries))
	copy(all, s.entries)
	s.mu.RUnlock()

	var filtered []v1alpha1.ArdEntry
	for _, entry := range all {
		ok, err := matchEBNFFilter(&entry, filterExpr)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
			return
		}
		if ok {
			filtered = append(filtered, entry)
		}
	}

	total := len(filtered)
	if filterExpr != "" {
		s.logf("\033[1;33mGET /agents\033[0m filter=\033[35m%q\033[0m -> matched \033[1;32m%d/%d\033[0m entries in-memory", filterExpr, total, len(all))
	} else {
		s.logf("\033[1;33mGET /agents\033[0m (no filter) -> returning \033[1;32m%d\033[0m entries", total)
	}

	var nextToken string
	if offset > total {
		filtered = nil
	} else {
		end := offset + pageSize
		if end < total {
			nextToken = encodePageToken(end)
			filtered = filtered[offset:end]
		} else {
			filtered = filtered[offset:]
		}
	}
	if filtered == nil {
		filtered = []v1alpha1.ArdEntry{}
	}
	writeJSON(w, http.StatusOK, v1alpha1.ListResponse{
		Items:     filtered,
		Total:     total,
		PageToken: nextToken,
	})
}

func (s *Server) handlePostAgents(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "INVALID_ARGUMENT", fmt.Sprintf("Failed to read body: %v", err))
		return
	}
	replaceAll := r.URL.Query().Get("replace") == "true"

	// Accept either an ArdManifest ({"entries":[...]}), an AgentResource CRD ({"spec":{"entry":{...}}}), or a single ArdEntry
	var entries []v1alpha1.ArdEntry
	var probe struct {
		Entries []v1alpha1.ArdEntry `json:"entries"`
		Spec    *struct {
			Entry v1alpha1.ArdEntry `json:"entry"`
		} `json:"spec"`
		Identifier string `json:"identifier"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		writeAPIError(w, http.StatusBadRequest, "INVALID_ARGUMENT", fmt.Sprintf("Malformed JSON payload: %v", err))
		return
	}
	switch {
	case len(probe.Entries) > 0 || (replaceAll && probe.Identifier == "" && probe.Spec == nil):
		entries = probe.Entries
	case probe.Spec != nil && probe.Spec.Entry.Identifier != "":
		entries = []v1alpha1.ArdEntry{probe.Spec.Entry}
	default:
		var single v1alpha1.ArdEntry
		if err := json.Unmarshal(raw, &single); err != nil {
			writeAPIError(w, http.StatusBadRequest, "INVALID_ARGUMENT", fmt.Sprintf("Malformed ArdEntry JSON: %v", err))
			return
		}
		entries = []v1alpha1.ArdEntry{single}
	}

	if replaceAll {
		if err := s.ReplaceEntries(r.Context(), entries); err != nil {
			s.logf("\033[1;31mPOST /agents (REJECTED)\033[0m %v", err)
			writeAPIError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
			return
		}
		s.logf("\033[1;32mPOST /agents?replace=true\033[0m Catalog updated with \033[1;32m%d\033[0m entry/entries:", len(entries))
		for _, e := range entries {
			badge := "\033[33m[UNSIGNED]\033[0m"
			if len(e.TrustManifests) > 0 {
				badge = fmt.Sprintf("\033[32m[%d signed TrustManifest(s)]\033[0m", len(e.TrustManifests))
			}
			fmt.Printf("    \033[36m↳\033[0m %-44s (%s) %s\n", e.Identifier, e.Type, badge)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "replaced",
			"count":   len(entries),
			"entries": entries,
		})
		return
	}

	for _, entry := range entries {
		if err := s.UpsertEntry(r.Context(), entry); err != nil {
			s.logf("\033[1;31mPOST /agents (REJECTED)\033[0m %s: %v", entry.Identifier, err)
			writeAPIError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
			return
		}
		s.logf("\033[1;32mPOST /agents (REGISTERED)\033[0m %s (%s, trustManifests=%d)",
			entry.Identifier, entry.Type, len(entry.TrustManifests))
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":  "registered",
		"count":   len(entries),
		"entries": entries,
	})
}

func (s *Server) evaluateQuery(q v1alpha1.QueryModel) ([]v1alpha1.SearchResultItem, error) {
	s.mu.RLock()
	snapshot := make([]v1alpha1.ArdEntry, len(s.entries))
	copy(snapshot, s.entries)
	s.mu.RUnlock()

	var results []v1alpha1.SearchResultItem
	for _, entry := range snapshot {
		ok, err := matchesStructuredFilter(&entry, q.Filter)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		score := 100
		if strings.TrimSpace(q.Text) != "" {
			score = computeSemanticRelevance(q.Text, &entry)
			if score < relevanceCutoff {
				continue
			}
		}
		// Per ARD §5.3.2, representativeQueries serve indexing and are omitted from search result items.
		resultEntry := entry
		resultEntry.RepresentativeQueries = nil
		results = append(results, v1alpha1.SearchResultItem{
			ArdEntry: resultEntry,
			Score:    score,
			Source:   s.cfg.SourceURI,
		})
	}

	sort.SliceStable(results, func(i, j int) bool {
		return results[i].Score > results[j].Score
	})
	return results, nil
}

func computeSemanticRelevance(queryText string, entry *v1alpha1.ArdEntry) int {
	queryTokens := tokenize(queryText)
	if len(queryTokens) == 0 {
		return 0
	}

	// Build weighted corpus from representativeQueries (highest weight), capabilities, displayName, description, tags.
	var (
		repCorpus  []string
		capCorpus  []string
		descCorpus []string
	)
	for _, rq := range entry.RepresentativeQueries {
		repCorpus = append(repCorpus, tokenize(rq)...)
	}
	for _, capName := range entry.Capabilities {
		capCorpus = append(capCorpus, tokenize(capName)...)
	}
	for _, tag := range entry.Tags {
		capCorpus = append(capCorpus, tokenize(tag)...)
	}
	descCorpus = append(descCorpus, tokenize(entry.DisplayName)...)
	descCorpus = append(descCorpus, tokenize(entry.Description)...)

	repSet := toSet(repCorpus)
	capSet := toSet(capCorpus)
	descSet := toSet(descCorpus)

	matchedWeight := 0.0
	for _, qt := range queryTokens {
		switch {
		case repSet[qt]:
			matchedWeight += 1.0
		case capSet[qt]:
			matchedWeight += 0.9
		case descSet[qt]:
			matchedWeight += 0.75
		default:
			// Substring prefix match (e.g., "test" matching "testing")
			if hasPrefixMatch(qt, repSet) || hasPrefixMatch(qt, capSet) || hasPrefixMatch(qt, descSet) {
				matchedWeight += 0.65
			}
		}
	}

	if matchedWeight == 0 {
		return 0
	}
	ratio := matchedWeight / float64(len(queryTokens))
	if ratio > 1.0 {
		ratio = 1.0
	}
	score := int(25 + ratio*73)
	// Exact substring match bonus in representativeQueries
	qLower := strings.ToLower(strings.TrimSpace(queryText))
	for _, rq := range entry.RepresentativeQueries {
		if strings.Contains(strings.ToLower(rq), qLower) {
			score = 98
			break
		}
	}
	if score > 100 {
		score = 100
	}
	return score
}

func matchesStructuredFilter(entry *v1alpha1.ArdEntry, filter map[string]any) (bool, error) {
	if len(filter) == 0 {
		return true, nil
	}
	for fieldPath, rawConstraint := range filter {
		var allowedValues []string
		switch v := rawConstraint.(type) {
		case string:
			allowedValues = []string{v}
		case []any:
			for _, elem := range v {
				if s, ok := elem.(string); ok {
					allowedValues = append(allowedValues, s)
				}
			}
		case []string:
			allowedValues = v
		default:
			return false, fmt.Errorf("invalid filter value for key %q", fieldPath)
		}

		entryValues, err := extractFieldValues(entry, fieldPath)
		if err != nil {
			return false, err
		}
		// OR within a single key, AND across keys (ARD §5.3.1)
		matchedKey := false
		for _, ev := range entryValues {
			for _, av := range allowedValues {
				if strings.EqualFold(ev, av) {
					matchedKey = true
					break
				}
			}
			if matchedKey {
				break
			}
		}
		if !matchedKey {
			return false, nil
		}
	}
	return true, nil
}

func extractFieldValues(entry *v1alpha1.ArdEntry, fieldPath string) ([]string, error) {
	switch fieldPath {
	case "type":
		return []string{entry.Type}, nil
	case "identifier":
		return []string{entry.Identifier}, nil
	case "displayName":
		return []string{entry.ResolveDisplayName()}, nil
	case "version":
		if entry.Version == "" {
			return nil, nil
		}
		return []string{entry.Version}, nil
	case "tags":
		return entry.Tags, nil
	case "capabilities":
		return entry.Capabilities, nil
	case "publisher":
		if parsed, err := v1alpha1.ParseURN(entry.Identifier); err == nil {
			return []string{parsed.Publisher}, nil
		}
		return nil, nil
	case "trustManifest.attestations.type":
		var out []string
		for _, tm := range entry.AllTrustManifests() {
			for _, att := range tm.Attestations {
				out = append(out, att.Type)
			}
		}
		return out, nil
	case "trustManifest.identity":
		var out []string
		for _, tm := range entry.AllTrustManifests() {
			if id := tm.EffectiveIdentity(); id != "" {
				out = append(out, id)
			}
		}
		return out, nil
	default:
		if strings.HasPrefix(fieldPath, "metadata.") {
			key := strings.TrimPrefix(fieldPath, "metadata.")
			if entry.Metadata != nil {
				if v, ok := entry.Metadata[key]; ok {
					return []string{fmt.Sprintf("%v", v)}, nil
				}
			}
			return nil, nil
		}
		return nil, fmt.Errorf("unsupported filter field path %q", fieldPath)
	}
}

func matchEBNFFilter(entry *v1alpha1.ArdEntry, expr string) (bool, error) {
	if expr == "" {
		return true, nil
	}
	clauses := strings.Split(expr, "AND")
	for _, clause := range clauses {
		clause = strings.TrimSpace(clause)
		parts := strings.SplitN(clause, "=", 2)
		if len(parts) != 2 {
			return false, fmt.Errorf("invalid EBNF filter clause %q: expected field = 'value'", clause)
		}
		field := strings.TrimSpace(parts[0])
		val := strings.Trim(strings.TrimSpace(parts[1]), "'\"")
		switch field {
		case "type":
			if !strings.EqualFold(entry.Type, val) {
				return false, nil
			}
		case "displayName":
			if !strings.Contains(strings.ToLower(entry.ResolveDisplayName()), strings.ToLower(val)) {
				return false, nil
			}
		case "publisherId", "publisher":
			parsed, err := v1alpha1.ParseURN(entry.Identifier)
			if err != nil || !strings.EqualFold(parsed.Publisher, val) {
				return false, nil
			}
		default:
			return false, fmt.Errorf("unsupported List filter field %q", field)
		}
	}
	return true, nil
}

func (s *Server) fetchUpstreamFederation(ctx context.Context, q v1alpha1.QueryModel) []v1alpha1.SearchResultItem {
	client := s.cfg.UpstreamHTTPClient
	if client == nil {
		client = identity.NewSafeHTTPClient(5 * time.Second)
	}
	var merged []v1alpha1.SearchResultItem
	for _, ref := range s.cfg.Referrals {
		// Prevent recursive loop by setting Federation: none on upstream calls
		upReq := v1alpha1.SearchRequest{
			Query:      q,
			Federation: v1alpha1.FederationNone,
			PageSize:   10,
		}
		body, err := json.Marshal(upReq)
		if err != nil {
			continue
		}
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, ref.URL, bytes.NewReader(body))
		if err != nil {
			continue
		}
		httpReq.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(httpReq)
		if err != nil {
			continue
		}
		limited, _ := io.ReadAll(io.LimitReader(resp.Body, maxRequestBodySize))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}
		var searchResp v1alpha1.SearchResponse
		if err := json.Unmarshal(limited, &searchResp); err != nil {
			continue
		}
		merged = append(merged, searchResp.Results...)
	}
	return merged
}

var stopWords = map[string]bool{
	"a": true, "an": true, "the": true, "and": true, "or": true, "for": true,
	"to": true, "in": true, "of": true, "on": true, "with": true, "me": true,
	"find": true, "get": true, "what": true, "is": true,
}

func tokenize(s string) []string {
	var out []string
	var cur strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			cur.WriteRune(r)
		} else if cur.Len() > 0 {
			tok := cur.String()
			cur.Reset()
			if !stopWords[tok] && len(tok) > 1 {
				out = append(out, tok)
			}
		}
	}
	if cur.Len() > 0 {
		tok := cur.String()
		if !stopWords[tok] && len(tok) > 1 {
			out = append(out, tok)
		}
	}
	return out
}

func toSet(tokens []string) map[string]bool {
	m := make(map[string]bool, len(tokens))
	for _, t := range tokens {
		m[t] = true
	}
	return m
}

func hasPrefixMatch(q string, set map[string]bool) bool {
	if len(q) < 3 {
		return false
	}
	for k := range set {
		if strings.HasPrefix(k, q) || strings.HasPrefix(q, k) {
			return true
		}
	}
	return false
}

func encodePageToken(offset int) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(offset)))
}

func decodePageToken(tok string) (int, error) {
	if tok == "" {
		return 0, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(string(raw))
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid offset")
	}
	return n, nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeAPIError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, v1alpha1.APIError{
		ErrorCode: code,
		Message:   msg,
	})
}
