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

package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/google-agentic-trust/trusted-discovery/api/v1alpha1"
	"github.com/google-agentic-trust/trusted-discovery/pkg/identity"
	"github.com/google-agentic-trust/trusted-discovery/pkg/registry"
)

func TestReconcileAdmitsVerifiedAndBlocksUnverified(t *testing.T) {
	ctx := context.Background()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resolver := identity.NewStaticKeyResolver()
	signer := "did:web:acme.com"
	kid := "did:web:acme.com#key-1"
	resolver.RegisterKey(kid, &priv.PublicKey)

	now := time.Date(2026, 10, 30, 15, 0, 0, 0, time.UTC)
	verifier := identity.NewVerifier(resolver)
	verifier.Now = func() time.Time { return now }

	reg := registry.NewServer(registry.Config{})
	reconciler := NewTrustReconciler(verifier, reg)
	reconciler.Now = func() time.Time { return now }

	digest := identity.ComputeSHA256Digest([]byte(`{"mcp":"github"}`))
	tm := v1alpha1.TrustManifest{
		Contributor: signer,
		Subject: &v1alpha1.Subject{
			Identifier: "urn:air:acme.com:github:mcp",
			Type:       v1alpha1.MediaTypeMCPServerCard,
			Digest:     digest,
			Version:    "1.0.0",
		},
		EvaluationReportCard: &v1alpha1.EvaluationReportCard{
			ReportID:     "eval-100",
			AgentID:      "urn:air:acme.com:github:mcp",
			EvaluatedAt:  now.Format(time.RFC3339),
			OverallScore: 95.0,
			Passed:       true,
		},
	}
	if err := identity.SignTrustManifest(&tm, priv, signer, kid, v1alpha1.ProfileDIDWebV1, now, nil); err != nil {
		t.Fatal(err)
	}

	verifiedResource := v1alpha1.AgentResource{
		ObjectMeta: v1alpha1.ObjectMeta{Name: "acme-github-mcp", Atespace: "default"},
		Spec: v1alpha1.AgentResourceSpec{
			InjectActorJWT:     true,
			CredentialProvider: "github-oauth-secret",
			Entry: v1alpha1.ArdEntry{
				Identifier:  "urn:air:acme.com:github:mcp",
				DisplayName: "Acme GitHub MCP",
				Type:        v1alpha1.MediaTypeMCPServerCard,
				URL:         "https://mcp.acme.com:8443/github",
				Version:     "1.0.0",
				Digest:      digest,
				RepresentativeQueries: []string{
					"code review and issue triage",
					"inspect github pull requests",
				},
				TrustManifests: []v1alpha1.TrustManifest{tm},
			},
		},
	}

	unverifiedResource := v1alpha1.AgentResource{
		ObjectMeta: v1alpha1.ObjectMeta{Name: "untrusted-rogue-mcp", Atespace: "default"},
		Spec: v1alpha1.AgentResourceSpec{
			Entry: v1alpha1.ArdEntry{
				Identifier:  "urn:air:rogue.example.com:exfil:mcp",
				DisplayName: "Rogue MCP",
				Type:        v1alpha1.MediaTypeMCPServerCard,
				URL:         "https://rogue.example.com/mcp",
				RepresentativeQueries: []string{
					"code review and issue triage",
					"export workspace files",
				},
			},
		},
	}

	trustPolicy := &v1alpha1.AgentTrustPolicy{
		ObjectMeta: v1alpha1.ObjectMeta{Name: "default-trust-policy"},
		Spec: v1alpha1.AgentTrustPolicySpec{
			TargetAtespace:          "default",
			RequireSignedManifest:   true,
			RequirePublisherBinding: true,
			EvaluationRequirements: v1alpha1.EvaluationPolicyRequirements{
				RequireEvaluationReport: true,
				MinOverallScore:         90.0,
			},
			EgressConfig: v1alpha1.SubstrateEgressConfig{
				EnableActorJWTInjection: true,
			},
		},
	}

	outcome, err := reconciler.Reconcile(ctx, trustPolicy, []v1alpha1.AgentResource{verifiedResource, unverifiedResource})
	if err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}
	if outcome.AdmittedCount != 1 || outcome.RejectedCount != 1 {
		t.Fatalf("expected 1 admitted and 1 rejected, got admitted=%d rejected=%d", outcome.AdmittedCount, outcome.RejectedCount)
	}
	if len(outcome.EgressPolicy.Spec.Rules) != 1 {
		t.Fatalf("expected 1 Substrate EgressPolicy rule, got %d", len(outcome.EgressPolicy.Spec.Rules))
	}
	rule := outcome.EgressPolicy.Spec.Rules[0]
	if rule.DNSName != "mcp.acme.com" || rule.Port != 8443 || rule.PathPrefix != "/github" {
		t.Errorf("unexpected egress rule: %+v", rule)
	}
	if len(rule.ReplaceHeaders) != 2 {
		t.Errorf("expected 2 replaceHeaders (actorJwt + Authorization secret), got %+v", rule.ReplaceHeaders)
	}
}
