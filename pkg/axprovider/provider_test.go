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

package axprovider

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google-agentic-trust/trusted-discovery/api/v1alpha1"
	"github.com/google-agentic-trust/trusted-discovery/pkg/identity"
	"github.com/google-agentic-trust/trusted-discovery/pkg/registry"
)

func TestAXProviderResolveMCPAndSetupSkills(t *testing.T) {
	ctx := context.Background()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resolver := identity.NewStaticKeyResolver()
	signer := "did:web:example.org"
	kid := "did:web:example.org#key-1"
	resolver.RegisterKey(kid, &priv.PublicKey)

	now := time.Now().UTC()
	verifier := identity.NewVerifier(resolver)
	verifier.Now = func() time.Time { return now }

	mcpDigest := identity.ComputeSHA256Digest([]byte(`{"mcp":"code-review"}`))
	mcpTM := v1alpha1.TrustManifest{
		Contributor: signer,
		Subject: &v1alpha1.Subject{
			Identifier: "urn:air:example.org:code-review:mcp",
			Type:       v1alpha1.MediaTypeMCPServerCard,
			Digest:     mcpDigest,
		},
	}
	_ = identity.SignTrustManifest(&mcpTM, priv, signer, kid, v1alpha1.ProfileDIDWebV1, now, nil)

	skillDigest := identity.ComputeSHA256Digest([]byte(`# Golang Testing`))
	skillTM := v1alpha1.TrustManifest{
		Contributor: signer,
		Subject: &v1alpha1.Subject{
			Identifier: "urn:air:example.org:golang-testing:skill",
			Type:       v1alpha1.MediaTypeAgentSkillsMD,
			Digest:     skillDigest,
		},
	}
	_ = identity.SignTrustManifest(&skillTM, priv, signer, kid, v1alpha1.ProfileDIDWebV1, now, nil)

	regSrv := registry.NewServer(registry.Config{})
	_ = regSrv.UpsertEntry(ctx, v1alpha1.ArdEntry{
		Identifier:  "urn:air:example.org:code-review:mcp",
		DisplayName: "Example Code Review MCP",
		Type:        v1alpha1.MediaTypeMCPServerCard,
		URL:         "https://mcp.example.org/code-review",
		Digest:      mcpDigest,
		RepresentativeQueries: []string{
			"code review and issue triage",
			"review pull requests",
		},
		TrustManifests: []v1alpha1.TrustManifest{mcpTM},
	})
	_ = regSrv.UpsertEntry(ctx, v1alpha1.ArdEntry{
		Identifier:  "urn:air:example.org:golang-testing:skill",
		DisplayName: "Golang Testing Skill",
		Type:        v1alpha1.MediaTypeAgentSkillsMD,
		URL:         "https://skills.example.org/golang-testing/SKILL.md",
		Digest:      skillDigest,
		Description: "Write idiomatic table-driven Go unit tests.",
		RepresentativeQueries: []string{
			"golang testing",
			"go unit test patterns",
		},
		TrustManifests: []v1alpha1.TrustManifest{skillTM},
	})

	ts := httptest.NewServer(regSrv.Handler())
	defer ts.Close()

	trustPolicy := &v1alpha1.AgentTrustPolicySpec{
		RequireSignedManifest:   true,
		RequirePublisherBinding: true,
	}

	prov := NewProvider(ts.URL, verifier, trustPolicy)
	prov.HTTPClient = ts.Client()

	// 1. Test MCP registry resolution
	mcpServers, err := prov.ResolveMCP(ctx, &MCPConfig{
		Registries: []RegistryQuery{
			{Provider: "ard", Project: "team-workspace", Query: "code review and issue triage"},
		},
	})
	if err != nil {
		t.Fatalf("ResolveMCP failed: %v", err)
	}
	if len(mcpServers) != 1 || mcpServers[0].URL != "https://mcp.example.org/code-review" {
		t.Errorf("expected 1 resolved MCP server, got %+v", mcpServers)
	}

	// 2. Test Skills registry resolution and materialization
	tmpWS := t.TempDir()
	skillsDir, installed, err := prov.SetupSkills(ctx, tmpWS, &SkillsConfig{
		Path: ".skills",
		Registries: []RegistryQuery{
			{Provider: "ard", Project: "team-workspace", Query: "golang testing"},
		},
	})
	if err != nil {
		t.Fatalf("SetupSkills failed: %v", err)
	}
	if len(installed) != 1 || installed[0] != "urn:air:example.org:golang-testing:skill" {
		t.Errorf("expected 1 installed skill, got %v", installed)
	}
	skillFile := filepath.Join(skillsDir, "golang-testing", "SKILL.md")
	if _, err := os.Stat(skillFile); err != nil {
		t.Errorf("expected materialized SKILL.md at %s: %v", skillFile, err)
	}

	// 3. Test path traversal rejection
	if _, _, err := prov.SetupSkills(ctx, tmpWS, &SkillsConfig{Path: "../outside-workspace"}); err == nil {
		t.Error("expected path traversal outside workspace to be rejected")
	}
}
