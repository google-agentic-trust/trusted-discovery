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

package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google-agentic-trust/trusted-discovery/api/v1alpha1"
)

func TestARDRegistrySearchExploreAndFederation(t *testing.T) {
	ctx := context.Background()

	// Create an upstream mock "Remote Partner ARD Registry" for federation testing
	upstreamSrv := NewServer(Config{
		HostInfo:  v1alpha1.HostInfo{DisplayName: "Remote Partner ARD Registry"},
		SourceURI: "https://registry.example.org/v1/",
	})
	_ = upstreamSrv.UpsertEntry(ctx, v1alpha1.ArdEntry{
		Identifier:   "urn:air:partner.example.org:analytics:mcp",
		DisplayName:  "Warehouse Analytics MCP",
		Type:         v1alpha1.MediaTypeMCPServerCard,
		URL:          "https://analytics-mcp.example.org/mcp",
		Capabilities: []string{"SQLQuery", "CodeReview", "IssueTriage"},
		RepresentativeQueries: []string{
			"code review and issue triage",
			"run warehouse analytics query",
		},
	})
	upstreamTS := httptest.NewServer(upstreamSrv.Handler())
	defer upstreamTS.Close()

	// Create local in-cluster ARD registry with referral to the upstream cloud registry
	localSrv := NewServer(Config{
		HostInfo:  v1alpha1.HostInfo{DisplayName: "In-Cluster K8s ARD Registry"},
		SourceURI: "https://ard-registry.ate-system.svc.cluster.local/api/v1/",
		Referrals: []v1alpha1.RegistryReferral{
			{
				Identifier:  "urn:air:registry.example.org:upstream-catalog:registry",
				DisplayName: "Remote Partner ARD Registry",
				Type:        v1alpha1.MediaTypeAIRegistry,
				URL:         upstreamTS.URL + "/search",
			},
		},
		UpstreamHTTPClient: upstreamTS.Client(),
	})

	_ = localSrv.UpsertEntry(ctx, v1alpha1.ArdEntry{
		Identifier:   "urn:air:acme.com:github-triage:mcp",
		DisplayName:  "Acme GitHub Triage MCP",
		Type:         v1alpha1.MediaTypeMCPServerCard,
		URL:          "https://mcp.acme.com/github",
		Tags:         []string{"devtools", "git"},
		Capabilities: []string{"PullRequestReview", "IssueTriage"},
		RepresentativeQueries: []string{
			"code review and issue triage for github repositories",
			"analyze pull request diffs",
		},
		TrustManifest: &v1alpha1.TrustManifest{
			Identity: "did:web:acme.com",
			Attestations: []v1alpha1.Attestation{
				{Type: "SOC2-Type2", URI: "https://trust.acme.com/soc2.pdf"},
			},
		},
	})
	_ = localSrv.UpsertEntry(ctx, v1alpha1.ArdEntry{
		Identifier:  "urn:air:acme.com:go-testing:skill",
		DisplayName: "Golang Testing Skill",
		Type:        v1alpha1.MediaTypeAgentSkillsMD,
		URL:         "https://skills.acme.com/golang-testing/SKILL.md",
		Tags:        []string{"golang", "testing"},
		RepresentativeQueries: []string{
			"golang testing best practices and table-driven tests",
			"write unit tests in go",
		},
	})

	localTS := httptest.NewServer(localSrv.Handler())
	defer localTS.Close()

	// 1. Verify /.well-known/ard.json and security headers
	wkResp, err := localTS.Client().Get(localTS.URL + "/.well-known/ard.json")
	if err != nil {
		t.Fatalf("GET /.well-known/ard.json: %v", err)
	}
	defer wkResp.Body.Close()
	if wkResp.Header.Get("X-Content-Type-Options") != "nosniff" || wkResp.Header.Get("X-Frame-Options") != "DENY" {
		t.Errorf("missing mandatory security headers: %v", wkResp.Header)
	}
	var manifest v1alpha1.ArdManifest
	if err := json.NewDecoder(wkResp.Body).Decode(&manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if len(manifest.Entries) != 2 {
		t.Errorf("expected 2 entries in well-known manifest, got %d", len(manifest.Entries))
	}

	// 2. Verify POST /search in "referrals" mode returns local match + cloud referral
	searchReq := v1alpha1.SearchRequest{
		Query: v1alpha1.QueryModel{
			Text: "code review and issue triage",
			Filter: map[string]any{
				"type":                            []string{v1alpha1.MediaTypeMCPServerCard},
				"trustManifest.attestations.type": []string{"SOC2-Type2"},
			},
		},
		Federation: v1alpha1.FederationReferrals,
	}
	reqBytes, _ := json.Marshal(searchReq)
	sResp, err := localTS.Client().Post(localTS.URL+"/search", "application/json", bytes.NewReader(reqBytes))
	if err != nil {
		t.Fatalf("POST /search: %v", err)
	}
	defer sResp.Body.Close()
	var searchOut v1alpha1.SearchResponse
	if err := json.NewDecoder(sResp.Body).Decode(&searchOut); err != nil {
		t.Fatalf("decode search response: %v", err)
	}
	if len(searchOut.Results) != 1 || searchOut.Results[0].Identifier != "urn:air:acme.com:github-triage:mcp" {
		t.Errorf("expected 1 local result in referrals mode, got: %+v", searchOut.Results)
	}
	if len(searchOut.Referrals) != 1 || searchOut.Referrals[0].Identifier != "urn:air:registry.example.org:upstream-catalog:registry" {
		t.Errorf("expected 1 cloud referral, got: %+v", searchOut.Referrals)
	}

	// 3. Verify POST /search in "auto" federation mode merges local + upstream federated results
	autoReq := v1alpha1.SearchRequest{
		Query: v1alpha1.QueryModel{
			Text: "code review and issue triage",
		},
		Federation: v1alpha1.FederationAuto,
	}
	autoBytes, _ := json.Marshal(autoReq)
	autoResp, err := localTS.Client().Post(localTS.URL+"/search", "application/json", bytes.NewReader(autoBytes))
	if err != nil {
		t.Fatalf("POST /search auto: %v", err)
	}
	defer autoResp.Body.Close()
	var autoOut v1alpha1.SearchResponse
	if err := json.NewDecoder(autoResp.Body).Decode(&autoOut); err != nil {
		t.Fatalf("decode auto search response: %v", err)
	}
	if len(autoOut.Results) != 2 {
		t.Errorf("expected 2 merged results (1 local + 1 upstream cloud) in auto federation mode, got %d", len(autoOut.Results))
	}

	// 4. Verify POST /explore facet aggregation
	exploreReq := v1alpha1.ExploreRequest{
		ResultType: v1alpha1.ExploreResultType{
			Facets: []v1alpha1.ExploreFacetRequest{
				{Field: "type"},
				{Field: "publisher"},
			},
		},
	}
	expBytes, _ := json.Marshal(exploreReq)
	expResp, err := localTS.Client().Post(localTS.URL+"/explore", "application/json", bytes.NewReader(expBytes))
	if err != nil {
		t.Fatalf("POST /explore: %v", err)
	}
	defer expResp.Body.Close()
	var expOut v1alpha1.ExploreResponse
	if err := json.NewDecoder(expResp.Body).Decode(&expOut); err != nil {
		t.Fatalf("decode explore response: %v", err)
	}
	if len(expOut.Facets["type"].Buckets) != 2 {
		t.Errorf("expected 2 type buckets in explore response, got: %+v", expOut.Facets["type"])
	}

	// 5. Verify disallowed HTTP method (DELETE) is rejected with 405
	delReq, _ := http.NewRequest(http.MethodDelete, localTS.URL+"/agents", nil)
	delResp, err := localTS.Client().Do(delReq)
	if err != nil {
		t.Fatalf("DELETE /agents: %v", err)
	}
	defer delResp.Body.Close()
	if delResp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("expected 405 Method Not Allowed for DELETE, got %d", delResp.StatusCode)
	}
}
