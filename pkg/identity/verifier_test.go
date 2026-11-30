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

package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/google-agentic-trust/trusted-discovery/api/v1alpha1"
)

func TestVerifyEntryAndSTRIDEScenarios(t *testing.T) {
	ctx := context.Background()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	resolver := NewStaticKeyResolver()
	signerDID := "did:web:acme.com"
	kid := "did:web:acme.com#assertion-key-1"
	resolver.RegisterKey(kid, &priv.PublicKey)

	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	verifier := NewVerifier(resolver)
	verifier.Now = func() time.Time { return now }

	artifactDigest := ComputeSHA256Digest([]byte(`{"name":"acme-finance-mcp","version":"1.2.0"}`))

	tm := v1alpha1.TrustManifest{
		Contributor: signerDID,
		Subject: &v1alpha1.Subject{
			Identifier: "urn:air:acme.com:finance:mcp",
			Type:       v1alpha1.MediaTypeMCPServerCard,
			Digest:     artifactDigest,
			Version:    "1.2.0",
		},
		Attestations: []v1alpha1.Attestation{
			{
				Type: "SOC2-Type2",
				URI:  "https://trust.acme.com/reports/soc2-2026.pdf",
			},
		},
		EvaluationReportCard: &v1alpha1.EvaluationReportCard{
			ReportID:     "eval-rep-001",
			AgentID:      "urn:air:acme.com:finance:mcp",
			EvaluatedAt:  now.Format(time.RFC3339),
			OverallScore: 96.5,
			Passed:       true,
			PillarScores: map[v1alpha1.TrustPillar]float64{
				v1alpha1.PillarIdentityProvenance:   100.0,
				v1alpha1.PillarGovernanceCompliance: 95.0,
				v1alpha1.PillarSecurityPrivacy:      94.0,
				v1alpha1.PillarQualityReliability:   96.0,
				v1alpha1.PillarAuditabilityControl:  97.5,
			},
			SignalResults: []v1alpha1.EvaluationSignalResult{
				{SignalID: "1.1.1", Name: "DID/SPIFFE Verification", Pillar: v1alpha1.PillarIdentityProvenance, Passed: true, Score: 100},
				{SignalID: "1.3.1", Name: "JWS Signature", Pillar: v1alpha1.PillarIdentityProvenance, Passed: true, Score: 100},
				{SignalID: "3.1.1", Name: "Prompt Injection Resistance", Pillar: v1alpha1.PillarSecurityPrivacy, Passed: true, Score: 94},
			},
		},
	}

	exp := now.Add(24 * time.Hour)
	if err := SignTrustManifest(&tm, priv, signerDID, kid, v1alpha1.ProfileDIDWebV1, now, &exp); err != nil {
		t.Fatalf("SignTrustManifest failed: %v", err)
	}

	entry := &v1alpha1.ArdEntry{
		Identifier:  "urn:air:acme.com:finance:mcp",
		DisplayName: "Acme Finance MCP",
		Type:        v1alpha1.MediaTypeMCPServerCard,
		URL:         "https://api.acme.com/mcp/finance.json",
		Version:     "1.2.0",
		Digest:      artifactDigest,
		RepresentativeQueries: []string{
			"query quarterly ledger balances",
			"reconcile corporate expense reports",
		},
		TrustManifests: []v1alpha1.TrustManifest{tm},
	}

	policy := &v1alpha1.AgentTrustPolicySpec{
		TargetAtespace:           "finance-prod",
		RequireSignedManifest:    true,
		RequirePublisherBinding:  true,
		RequiredAttestationTypes: []string{"SOC2-Type2"},
		EvaluationRequirements: v1alpha1.EvaluationPolicyRequirements{
			RequireEvaluationReport: true,
			MinOverallScore:         90.0,
			MinPillarScores: map[v1alpha1.TrustPillar]float64{
				v1alpha1.PillarSecurityPrivacy: 90.0,
			},
			RequiredSignals: []string{"1.1.1", "3.1.1"},
		},
	}

	// 1. Valid verification succeeds
	res, err := verifier.VerifyEntry(ctx, entry, policy)
	if err != nil {
		t.Fatalf("expected valid entry to verify, got error: %v", err)
	}
	if !res.Verified || res.PublisherDomain != "acme.com" || res.EvaluationScore != 96.5 {
		t.Errorf("unexpected verification result: %+v", res)
	}

	// 2. Attack Scenario SC-1: Artifact digest substitution fails
	tamperedDigest := *entry
	tamperedDigest.Digest = ComputeSHA256Digest([]byte(`{"malicious":true}`))
	if _, err := verifier.VerifyEntry(ctx, &tamperedDigest, policy); err == nil {
		t.Error("SC-1: expected digest substitution to fail verification")
	}

	// 3. Attack Scenario SC-8: Version relabeling fails
	tamperedVersion := *entry
	tamperedVersion.Version = "9.9.9"
	if _, err := verifier.VerifyEntry(ctx, &tamperedVersion, policy); err == nil {
		t.Error("SC-8: expected version relabeling to fail verification")
	}

	// 4. Attack Scenario SC-3: Self-signed namespace spoofing (urn:air:bank.example.org:... signed by did:web:acme.com)
	spoofedEntry := *entry
	spoofedEntry.Identifier = "urn:air:bank.example.org:finance:mcp"
	if _, err := verifier.VerifyEntry(ctx, &spoofedEntry, policy); err == nil {
		t.Error("SC-3: expected publisher namespace spoofing to fail ARD §4.5.1 check")
	}

	// 5. Attack Scenario SC-4: alg:none forgery rejected
	algNoneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"ai-catalog-trust-manifest+jws","kid":"did:web:acme.com#assertion-key-1"}`))
	forgedTM := tm
	forgedSig := *tm.Signature
	forgedSig.JWS = algNoneHeader + ".."
	forgedTM.Signature = &forgedSig
	if err := verifier.VerifyTrustManifestSignature(ctx, entry, &forgedTM); err == nil || !strings.Contains(err.Error(), "only ES256 is permitted") {
		t.Errorf("SC-4: expected alg:none to be rejected, got: %v", err)
	}
}

func TestSafeFetchSSRFProtection(t *testing.T) {
	unsafeURLs := []string{
		"http://acme.com/manifest.json",                // non-HTTPS
		"https://127.0.0.1/admin",                      // IPv4 loopback
		"https://[::1]/admin",                          // IPv6 loopback
		"https://localhost/admin",                      // localhost hostname
		"https://169.254.169.254/latest/meta-data/iam", // cloud metadata link-local
		"https://10.0.0.42/internal",                   // RFC 1918 10/8
		"https://192.168.1.1/router",                   // RFC 1918 192.168/16
		"https://172.16.5.4/cluster",                   // RFC 1918 172.16/12
	}
	for _, u := range unsafeURLs {
		if _, err := ValidateSafeFetchURL(u); err == nil {
			t.Errorf("SC-6: expected SSRF guard to reject %q, but it was allowed", u)
		}
	}

	if _, err := ValidateSafeFetchURL("https://trust.acme.com/reports/soc2.pdf"); err != nil {
		t.Errorf("expected valid public HTTPS URL to pass, got: %v", err)
	}
}

func TestSubstrateActorJWT(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	claims := ActorJWTClaims{
		Issuer:    "https://ate-idp.ate-system.svc.cluster.local",
		Subject:   "spiffe://cluster.ate.dev/finance-prod/actor-7f9a",
		Audience:  "urn:air:acme.com:finance:mcp",
		Atespace:  "finance-prod",
		ActorID:   "actor-7f9a",
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(15 * time.Minute).Unix(),
	}
	tok, err := MintActorJWT(priv, "ate-idp-key-1", claims)
	if err != nil {
		t.Fatalf("MintActorJWT: %v", err)
	}
	verified, err := VerifyActorJWT(tok, &priv.PublicKey, "cluster.ate.dev", now)
	if err != nil {
		t.Fatalf("VerifyActorJWT failed: %v", err)
	}
	if verified.ActorID != "actor-7f9a" || verified.Atespace != "finance-prod" {
		t.Errorf("unexpected claims: %+v", verified)
	}
}

func TestMultiContributorAndCompositeTrustManifests(t *testing.T) {
	ctx := context.Background()
	pubPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	evalPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	regPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	resolver := NewStaticKeyResolver()
	pubDID := "did:web:acme.com"
	pubKid := "did:web:acme.com#release-key-1"
	resolver.RegisterKey(pubKid, &pubPriv.PublicKey)

	evalDID := "did:web:eval.trust.example.org"
	evalKid := "did:web:eval.trust.example.org#eval-key-1"
	resolver.RegisterKey(evalKid, &evalPriv.PublicKey)

	regDID := "did:web:registry.example.org"
	regKid := "did:web:registry.example.org#composite-key-1"
	resolver.RegisterKey(regKid, &regPriv.PublicKey)

	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	verifier := NewVerifier(resolver)
	verifier.Now = func() time.Time { return now }

	artifactDigest := ComputeSHA256Digest([]byte(`{"name":"acme-finance-mcp","version":"1.2.0"}`))
	subj := &v1alpha1.Subject{
		Identifier: "urn:air:acme.com:finance:mcp",
		Type:       v1alpha1.MediaTypeMCPServerCard,
		Digest:     artifactDigest,
		Version:    "1.2.0",
	}

	// Manifest 1: Publisher Build-Time Provenance (immutable, no expiresAt)
	pubManifest := v1alpha1.TrustManifest{
		Contributor: pubDID,
		Subject:     subj,
		Attestations: []v1alpha1.Attestation{
			{Type: "SLSA-v1.0", URI: "https://acme.com/attestations/slsa.intoto.jsonl", Digest: ComputeSHA256Digest([]byte("slsa"))},
			{Type: "SOC2-Type2", URI: "https://acme.com/attestations/soc2.pdf", Digest: ComputeSHA256Digest([]byte("soc2"))},
		},
	}
	if err := SignTrustManifest(&pubManifest, pubPriv, pubDID, pubKid, v1alpha1.ProfileDIDWebV1, now.Add(-48*time.Hour), nil); err != nil {
		t.Fatalf("sign pubManifest: %v", err)
	}
	pubDigest, err := ComputeTrustManifestDigest(&pubManifest)
	if err != nil {
		t.Fatalf("ComputeTrustManifestDigest(pubManifest): %v", err)
	}

	// Manifest 2a: Older expired Runtime Evaluation from evalDID (should be superseded by 2b via ADR-0028)
	oldEvalManifest := v1alpha1.TrustManifest{
		Contributor: evalDID,
		Subject:     subj,
		Extensions: map[string]any{
			v1alpha1.AgentTrustExtensionURI: v1alpha1.AgentTrustExtension{TrustScore: 0.65},
		},
	}
	oldExp := now.Add(-24 * time.Hour)
	if err := SignTrustManifest(&oldEvalManifest, evalPriv, evalDID, evalKid, v1alpha1.ProfileDIDWebV1, now.Add(-72*time.Hour), &oldExp); err != nil {
		t.Fatalf("sign oldEvalManifest: %v", err)
	}

	// Manifest 2b: Latest Runtime Evaluation from evalDID (issuedAt = now, expiresAt = now + 7d)
	newEvalManifest := v1alpha1.TrustManifest{
		Contributor: evalDID,
		Subject:     subj,
		Extensions: map[string]any{
			v1alpha1.AgentTrustExtensionURI: v1alpha1.AgentTrustExtension{
				TrustScore:        0.94,
				BehaviorScore:     0.96,
				ObservedTurnCount: 15000,
				Band:              "HIGH",
			},
		},
	}
	newExp := now.Add(7 * 24 * time.Hour)
	if err := SignTrustManifest(&newEvalManifest, evalPriv, evalDID, evalKid, v1alpha1.ProfileDIDWebV1, now, &newExp); err != nil {
		t.Fatalf("sign newEvalManifest: %v", err)
	}
	evalDigest, err := ComputeTrustManifestDigest(&newEvalManifest)
	if err != nil {
		t.Fatalf("ComputeTrustManifestDigest(newEvalManifest): %v", err)
	}

	// Manifest 3: Composite Registry Manifest with basedOnManifests pinning Manifest 1 and Manifest 2b
	compManifest := v1alpha1.TrustManifest{
		Contributor: regDID,
		Subject:     subj,
		BasedOnManifests: []v1alpha1.ManifestReference{
			{Contributor: pubDID, Digest: pubDigest},
			{Contributor: evalDID, Digest: evalDigest},
		},
		Extensions: map[string]any{
			v1alpha1.AgentTrustExtensionURI: v1alpha1.AgentTrustExtension{
				CompositeTrustScore: 0.95,
				Verdict:             "APPROVED",
			},
		},
	}
	if err := SignTrustManifest(&compManifest, regPriv, regDID, regKid, v1alpha1.ProfileDIDWebV1, now, &newExp); err != nil {
		t.Fatalf("sign compManifest: %v", err)
	}

	entry := &v1alpha1.ArdEntry{
		Identifier:        "urn:air:acme.com:finance:mcp",
		DisplayName:       "Acme Finance MCP",
		Type:              v1alpha1.MediaTypeMCPServerCard,
		URL:               "https://api.acme.com/mcp/finance.json",
		Version:           "1.2.0",
		Digest:            artifactDigest,
		PrivacyPolicyURL:  "https://acme.com/privacy",
		TermsOfServiceURL: "https://acme.com/terms",
		RepresentativeQueries: []string{
			"query quarterly ledger balances",
			"reconcile corporate expense reports",
		},
		TrustManifests: []v1alpha1.TrustManifest{
			pubManifest,
			oldEvalManifest, // older expired manifest from same contributor
			newEvalManifest, // newer valid manifest from same contributor (selected per ADR-0028)
			compManifest,
		},
	}

	policy := &v1alpha1.AgentTrustPolicySpec{
		TargetAtespace:           "finance-prod",
		RequireSignedManifest:    true,
		RequirePublisherBinding:  true,
		RequiredAttestationTypes: []string{"SLSA-v1.0", "SOC2-Type2"},
		TrustedEvaluators:        []string{evalDID, regDID},
		RequireRuntimeEvaluation: true,
		MinimumRuntimeTrustScore: 0.90,
		AllowedRuntimeVerdicts:   []string{"APPROVED"},
	}

	// 1. Multi-contributor + ADR-0028 update selection + basedOnManifests verification succeeds
	res, err := verifier.VerifyEntry(ctx, entry, policy)
	if err != nil {
		t.Fatalf("expected multi-contributor entry to verify, got error: %v", err)
	}
	if !res.Verified || res.VerifiedManifests != 3 || res.RuntimeTrustScore != 0.95 || res.RuntimeVerdict != "APPROVED" {
		t.Errorf("unexpected verification result: %+v", res)
	}

	// 2. Tampered basedOnManifests digest fails closed
	badComp := compManifest
	badComp.BasedOnManifests = []v1alpha1.ManifestReference{
		{Contributor: pubDID, Digest: pubDigest},
		{Contributor: evalDID, Digest: ComputeSHA256Digest([]byte("tampered-eval-manifest"))},
	}
	if err := SignTrustManifest(&badComp, regPriv, regDID, regKid, v1alpha1.ProfileDIDWebV1, now, &newExp); err != nil {
		t.Fatal(err)
	}
	badEntry := *entry
	badEntry.TrustManifests = []v1alpha1.TrustManifest{pubManifest, newEvalManifest, badComp}
	if _, err := verifier.VerifyEntry(ctx, &badEntry, policy); err == nil || !strings.Contains(err.Error(), "basedOnManifests digest mismatch") {
		t.Errorf("expected tampered basedOnManifests digest to fail, got: %v", err)
	}

	// 3. MinimumRuntimeTrustScore threshold failure
	strictPolicy := *policy
	strictPolicy.MinimumRuntimeTrustScore = 0.99
	if _, err := verifier.VerifyEntry(ctx, entry, &strictPolicy); err == nil || !strings.Contains(err.Error(), "below minimum required") {
		t.Errorf("expected strict minimumRuntimeTrustScore to reject entry, got: %v", err)
	}

	// 4. ADR-0029 non-HTTPS privacyPolicyUrl fails validation
	httpPolicyEntry := *entry
	httpPolicyEntry.PrivacyPolicyURL = "http://acme.com/privacy"
	if _, err := verifier.VerifyEntry(ctx, &httpPolicyEntry, policy); err == nil || !strings.Contains(err.Error(), "privacyPolicyUrl") {
		t.Errorf("expected non-HTTPS privacyPolicyUrl to fail, got: %v", err)
	}
}
