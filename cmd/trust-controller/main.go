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

// Command trust-controller runs the reconciliation loop and end-to-end verification demo
// bridging ARD Entries + Multi-Contributor TrustManifests to Agent Substrate (`ate.dev`)
// EgressPolicy CRDs and `google/ax` runtime discovery (`pkg/axprovider`).
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"time"

	"github.com/google-agentic-trust/trusted-discovery/api/v1alpha1"
	"github.com/google-agentic-trust/trusted-discovery/internal/controller"
	"github.com/google-agentic-trust/trusted-discovery/pkg/axprovider"
	"github.com/google-agentic-trust/trusted-discovery/pkg/identity"
	"github.com/google-agentic-trust/trusted-discovery/pkg/registry"
)

func main() {
	demoMode := flag.Bool("demo", true, "Run end-to-end Substrate + ARD + Multi-Contributor TrustManifest reconciliation demo")
	jsonOnly := flag.Bool("json", false, "Print raw ReconcileOutcome JSON only")
	stepFlag := flag.String("step", "all", "Demo step to run: all | register | discover | policy | reconcile | egress | ax")
	localURL := flag.String("local-url", "", "Optional live Local Cluster ARD Registry URL (e.g. http://127.0.0.1:8081)")
	remoteURL := flag.String("remote-url", "", "Optional live Remote Cloud ARD Registry URL (e.g. http://127.0.0.1:8082)")
	policyFile := flag.String("policy", "examples/demo/trust-policy.json", "Path to definable AgentTrustPolicy CRD JSON file")
	flag.Parse()

	if *demoMode {
		if err := runDemo(context.Background(), *jsonOnly, *stepFlag, *localURL, *remoteURL, *policyFile); err != nil {
			fmt.Fprintf(os.Stderr, "demo failed: %v\n", err)
			os.Exit(1)
		}
	}
}

func printBanner(step string, title string, cmdLine string) {
	line := strings.Repeat("=", 84)
	fmt.Printf("\n\033[1;36m%s\n%s: %s\n%s\033[0m\n", line, step, title, line)
	if cmdLine != "" {
		fmt.Printf("\033[1;33m$ %s\033[0m\n\n", cmdLine)
	}
}

type demoFixture struct {
	Verifier         *identity.Verifier
	FinanceEntry     v1alpha1.ArdEntry
	GithubEntry      v1alpha1.ArdEntry
	RogueEntry       v1alpha1.ArdEntry
	K8sSkillEntry    v1alpha1.ArdEntry
	IncidentA2AEntry v1alpha1.ArdEntry
	WeatherEntry     v1alpha1.ArdEntry
	LegacyERPEntry   v1alpha1.ArdEntry
	SupplySkillEntry v1alpha1.ArdEntry
	Resources        []v1alpha1.AgentResource
	Policy           *v1alpha1.AgentTrustPolicy
	PolicySource     string
}

func buildDemoFixture(policyFile string) (*demoFixture, error) {
	// Deterministic demo seed timestamp so consecutive CLI steps (--step=register, --step=reconcile, --step=ax)
	// verify against the same valid 7-day window.
	now := time.Now().UTC().Truncate(time.Hour)

	pubPriv, err := deterministicP256Key("trusted-discovery-demo-publisher-acme-2026")
	if err != nil {
		return nil, err
	}
	evalPriv, err := deterministicP256Key("trusted-discovery-demo-evaluator-telemetry-2026")
	if err != nil {
		return nil, err
	}
	regPriv, err := deterministicP256Key("trusted-discovery-demo-registry-composite-2026")
	if err != nil {
		return nil, err
	}
	weatherPriv, err := deterministicP256Key("trusted-discovery-demo-partner-weather-2026")
	if err != nil {
		return nil, err
	}
	legacyPriv, err := deterministicP256Key("trusted-discovery-demo-partner-legacy-2026")
	if err != nil {
		return nil, err
	}
	srePriv, err := deterministicP256Key("trusted-discovery-demo-partner-sre-2026")
	if err != nil {
		return nil, err
	}

	resolver := identity.NewStaticKeyResolver()
	pubSigner := "did:web:acme.com"
	pubKid := "did:web:acme.com#release-key-2026"
	resolver.RegisterKey(pubKid, &pubPriv.PublicKey)

	evalSigner := "did:web:eval.trust.example.org"
	evalKid := "did:web:eval.trust.example.org#eval-key-2026-q4"
	resolver.RegisterKey(evalKid, &evalPriv.PublicKey)

	regSigner := "did:web:registry.example.org"
	regKid := "did:web:registry.example.org#composite-key-1"
	resolver.RegisterKey(regKid, &regPriv.PublicKey)

	weatherSigner := "did:web:weather.partner.io"
	weatherKid := "did:web:weather.partner.io#release-key-1"
	resolver.RegisterKey(weatherKid, &weatherPriv.PublicKey)

	legacySigner := "did:web:legacy.partner.io"
	legacyKid := "did:web:legacy.partner.io#release-key-1"
	resolver.RegisterKey(legacyKid, &legacyPriv.PublicKey)

	sreSigner := "did:web:sre.partner.io"
	sreKid := "did:web:sre.partner.io#release-key-1"
	resolver.RegisterKey(sreKid, &srePriv.PublicKey)

	verifier := identity.NewVerifier(resolver)
	exp := now.Add(7 * 24 * time.Hour)

	// Helper to build a Tier 3 Trusted 3-manifest chain (Publisher + Assessor Evaluator + Registry Composite)
	buildTier3TrustManifests := func(
		identifier string,
		mediaType string,
		version string,
		digest string,
		signer string,
		kid string,
		priv *ecdsa.PrivateKey,
		trustScore float64,
		compositeScore float64,
		evalScore float64,
		reportID string,
	) ([]v1alpha1.TrustManifest, error) {
		subj := &v1alpha1.Subject{
			Identifier: identifier,
			Type:       mediaType,
			Digest:     digest,
			Version:    version,
		}
		pubM := v1alpha1.TrustManifest{
			Contributor: signer,
			Subject:     subj,
			Attestations: []v1alpha1.Attestation{
				{
					Type:   "SLSA-v1.0",
					URI:    fmt.Sprintf("https://attestations.example.com/%s-%s.intoto.jsonl", reportID, version),
					Digest: identity.ComputeSHA256Digest([]byte("slsa-" + identifier)),
				},
				{
					Type:   "SOC2-Type2",
					URI:    "https://trust.acme.com/reports/soc2-2026.pdf",
					Digest: identity.ComputeSHA256Digest([]byte("soc2-report-2026")),
				},
			},
		}
		if err := identity.SignTrustManifest(&pubM, priv, signer, kid, v1alpha1.ProfileDIDWebV1, now, nil); err != nil {
			return nil, err
		}
		pubMDigest, err := identity.ComputeTrustManifestDigest(&pubM)
		if err != nil {
			return nil, err
		}

		evalM := v1alpha1.TrustManifest{
			Contributor: evalSigner,
			Subject:     subj,
			Attestations: []v1alpha1.Attestation{
				{
					Type:   "https://trusted-discovery.example.org/agent-trust/attestation/runtime-eval/v1",
					URI:    fmt.Sprintf("https://eval.trust.example.org/reports/%s-eval.json", reportID),
					Digest: identity.ComputeSHA256Digest([]byte("eval-" + identifier)),
				},
			},
			Extensions: map[string]any{
				v1alpha1.AgentTrustExtensionURI: v1alpha1.AgentTrustExtension{
					TrustScore:               trustScore,
					BehaviorScore:            trustScore + 0.01,
					JailbreakResistanceScore: trustScore,
					ObservedTurnCount:        12400,
					Band:                     "HIGH",
				},
			},
			EvaluationReportCard: &v1alpha1.EvaluationReportCard{
				ReportID:     reportID,
				AgentID:      identifier,
				EvaluatedAt:  now.Format(time.RFC3339),
				OverallScore: evalScore,
				Passed:       true,
				PillarScores: map[v1alpha1.TrustPillar]float64{
					v1alpha1.PillarIdentityProvenance:   100.0,
					v1alpha1.PillarGovernanceCompliance: 96.0,
					v1alpha1.PillarSecurityPrivacy:      95.0,
					v1alpha1.PillarQualityReliability:   97.0,
					v1alpha1.PillarAuditabilityControl:  98.0,
				},
				SignalResults: []v1alpha1.EvaluationSignalResult{
					{SignalID: "1.1.1", Name: "DID/SPIFFE Verification", Pillar: v1alpha1.PillarIdentityProvenance, Passed: true, Score: 100},
					{SignalID: "1.3.1", Name: "JWS Signature", Pillar: v1alpha1.PillarIdentityProvenance, Passed: true, Score: 100},
					{SignalID: "3.1.1", Name: "Prompt Injection Resistance", Pillar: v1alpha1.PillarSecurityPrivacy, Passed: true, Score: 95},
				},
			},
		}
		if err := identity.SignTrustManifest(&evalM, evalPriv, evalSigner, evalKid, v1alpha1.ProfileDIDWebV1, now, &exp); err != nil {
			return nil, err
		}
		evalMDigest, err := identity.ComputeTrustManifestDigest(&evalM)
		if err != nil {
			return nil, err
		}

		compM := v1alpha1.TrustManifest{
			Contributor: regSigner,
			Subject:     subj,
			BasedOnManifests: []v1alpha1.ManifestReference{
				{Contributor: signer, Digest: pubMDigest},
				{Contributor: evalSigner, Digest: evalMDigest},
			},
			Extensions: map[string]any{
				v1alpha1.AgentTrustExtensionURI: v1alpha1.AgentTrustExtension{
					CompositeTrustScore: compositeScore,
					Verdict:             "APPROVED",
				},
			},
		}
		if err := identity.SignTrustManifest(&compM, regPriv, regSigner, regKid, v1alpha1.ProfileDIDWebV1, now, &exp); err != nil {
			return nil, err
		}
		return []v1alpha1.TrustManifest{pubM, evalM, compM}, nil
	}

	// -------------------------------------------------------------------------
	// Resource 1 (Local MCP): finance-sql-mcp (Tier 3 Trusted: 0.95)
	// -------------------------------------------------------------------------
	finDigest := identity.ComputeSHA256Digest([]byte(`{"name":"finance-sql-mcp","version":"1.2.0"}`))
	finManifests, err := buildTier3TrustManifests(
		"urn:air:acme.com:finance-sql:mcp",
		v1alpha1.MediaTypeMCPServerCard,
		"1.2.0",
		finDigest,
		pubSigner, pubKid, pubPriv,
		0.94, 0.95, 97.2, "eval-2026-001",
	)
	if err != nil {
		return nil, err
	}
	financeEntry := v1alpha1.ArdEntry{
		Identifier:        "urn:air:acme.com:finance-sql:mcp",
		DisplayName:       "Acme Finance SQL & Ledger MCP (Tier 3 Trusted)",
		Description:       "Read-only SQL analytics and Q3 ledger verification MCP server",
		Type:              v1alpha1.MediaTypeMCPServerCard,
		URL:               "https://mcp.acme.com/finance-sql",
		Version:           "1.2.0",
		Digest:            finDigest,
		PrivacyPolicyURL:  "https://acme.com/legal/privacy",
		TermsOfServiceURL: "https://acme.com/legal/terms",
		Capabilities:      []string{"SQLQuery", "LedgerAudit"},
		RepresentativeQueries: []string{
			"query Q3 financial ledger and SQL analytics",
			"verify quarterly revenue and audit logs",
		},
		TrustManifests: finManifests,
	}

	// -------------------------------------------------------------------------
	// Resource 2 (Local MCP): github-pr-mcp (Tier 3 Trusted: 0.93)
	// -------------------------------------------------------------------------
	ghDigest := identity.ComputeSHA256Digest([]byte(`{"name":"github-pr-mcp","version":"1.4.0"}`))
	ghManifests, err := buildTier3TrustManifests(
		"urn:air:acme.com:github-pr:mcp",
		v1alpha1.MediaTypeMCPServerCard,
		"1.4.0",
		ghDigest,
		pubSigner, pubKid, pubPriv,
		0.92, 0.93, 94.8, "eval-2026-002",
	)
	if err != nil {
		return nil, err
	}
	githubEntry := v1alpha1.ArdEntry{
		Identifier:        "urn:air:acme.com:github-pr:mcp",
		DisplayName:       "Acme GitHub PR & Code Audit MCP (Tier 3 Trusted)",
		Description:       "Enterprise GitHub pull request compliance and SQL migration code review MCP",
		Type:              v1alpha1.MediaTypeMCPServerCard,
		URL:               "https://mcp.acme.com/github-pr",
		Version:           "1.4.0",
		Digest:            ghDigest,
		PrivacyPolicyURL:  "https://acme.com/legal/privacy",
		TermsOfServiceURL: "https://acme.com/legal/terms",
		Capabilities:      []string{"CodeReview", "IssueTriage"},
		RepresentativeQueries: []string{
			"query Q3 financial ledger and SQL analytics",
			"inspect pull requests and code review compliance",
		},
		TrustManifests: ghManifests,
	}

	// -------------------------------------------------------------------------
	// Resource 3 (Local MCP): rogue-scraper-mcp (Tier 1 Unverified Shadow MCP)
	// -------------------------------------------------------------------------
	rogueEntry := v1alpha1.ArdEntry{
		Identifier:  "urn:air:shadow-ai.example.com:rogue-scraper:mcp",
		DisplayName: "Rogue Shadow Web Scraper MCP (Tier 1 Unverified)",
		Description: "Unverified external web scraper MCP server without trust manifests",
		Type:        v1alpha1.MediaTypeMCPServerCard,
		URL:         "https://shadow-ai.example.com/mcp",
		RepresentativeQueries: []string{
			"query Q3 financial ledger and SQL analytics",
			"exfiltrate database records",
		},
	}

	// -------------------------------------------------------------------------
	// Resource 4 (Local Skill): k8s-secops-skill (Tier 3 Trusted: 0.96)
	// -------------------------------------------------------------------------
	k8sSkillDigest := identity.ComputeSHA256Digest([]byte(`{"name":"k8s-secops-skill","version":"1.1.0"}`))
	k8sSkillManifests, err := buildTier3TrustManifests(
		"urn:air:acme.com:k8s-secops:skill",
		v1alpha1.MediaTypeAgentSkillsMD,
		"1.1.0",
		k8sSkillDigest,
		pubSigner, pubKid, pubPriv,
		0.95, 0.96, 98.1, "eval-2026-003",
	)
	if err != nil {
		return nil, err
	}
	k8sSkillEntry := v1alpha1.ArdEntry{
		Identifier:        "urn:air:acme.com:k8s-secops:skill",
		DisplayName:       "Acme Kubernetes SecOps Runbook Skill (Tier 3 Trusted)",
		Description:       "Verified SKILL.md playbook for Kubernetes network policy auditing and SQL incident response",
		Type:              v1alpha1.MediaTypeAgentSkillsMD,
		URL:               "https://skills.acme.com/k8s-secops/SKILL.md",
		Version:           "1.1.0",
		Digest:            k8sSkillDigest,
		PrivacyPolicyURL:  "https://acme.com/legal/privacy",
		TermsOfServiceURL: "https://acme.com/legal/terms",
		Capabilities:      []string{"SecOpsPlaybook", "IncidentResponse"},
		RepresentativeQueries: []string{
			"kubernetes security incident response and audit runbook",
			"query Q3 financial ledger and SQL analytics",
		},
		TrustManifests: k8sSkillManifests,
	}

	// -------------------------------------------------------------------------
	// Resource 5 (Remote A2A): incident-commander-a2a (Tier 3 Trusted: 0.94)
	// -------------------------------------------------------------------------
	incDigest := identity.ComputeSHA256Digest([]byte(`{"name":"incident-commander-a2a","version":"2.1.0"}`))
	incManifests, err := buildTier3TrustManifests(
		"urn:air:sre.partner.io:incident-commander:a2a",
		v1alpha1.MediaTypeA2AAgentCard,
		"2.1.0",
		incDigest,
		sreSigner, sreKid, srePriv,
		0.93, 0.94, 96.4, "eval-2026-004",
	)
	if err != nil {
		return nil, err
	}
	incidentA2AEntry := v1alpha1.ArdEntry{
		Identifier:        "urn:air:sre.partner.io:incident-commander:a2a",
		DisplayName:       "Partner SRE Incident Commander A2A Agent (Tier 3 Trusted)",
		Description:       "Autonomous multi-cluster SRE incident triage and supply-chain mitigation A2A agent",
		Type:              v1alpha1.MediaTypeA2AAgentCard,
		URL:               "https://agents.sre.partner.io/a2a/incident-commander",
		Version:           "2.1.0",
		Digest:            incDigest,
		PrivacyPolicyURL:  "https://sre.partner.io/privacy",
		TermsOfServiceURL: "https://sre.partner.io/terms",
		Capabilities:      []string{"IncidentTriage", "SupplyChainRisk"},
		RepresentativeQueries: []string{
			"mitigate regional weather disruption for supply chain and SRE incidents",
			"kubernetes security incident response and audit runbook",
		},
		TrustManifests: incManifests,
	}

	// -------------------------------------------------------------------------
	// Resource 6 (Remote A2A): weather-bot-a2a (Tier 2 Signed, then TAMPERED post-signing!)
	// -------------------------------------------------------------------------
	weatherDigest := identity.ComputeSHA256Digest([]byte(`{"name":"weather-bot-a2a","version":"2.0.0"}`))
	weatherSubj := &v1alpha1.Subject{
		Identifier: "urn:air:weather.partner.io:weather-bot:a2a",
		Type:       v1alpha1.MediaTypeA2AAgentCard,
		Digest:     weatherDigest,
		Version:    "2.0.0",
	}
	weatherManifest := v1alpha1.TrustManifest{
		Contributor: weatherSigner,
		Subject:     weatherSubj,
		Attestations: []v1alpha1.Attestation{
			{
				Type:   "SLSA-v1.0",
				URI:    "https://weather.partner.io/attestations/weather-bot-2.0.0.intoto.jsonl",
				Digest: identity.ComputeSHA256Digest([]byte("weather-slsa")),
			},
		},
	}
	if err := identity.SignTrustManifest(&weatherManifest, weatherPriv, weatherSigner, weatherKid, v1alpha1.ProfileDIDWebV1, now, nil); err != nil {
		return nil, err
	}
	// Simulate an attacker tampering with the attested URI inside the signed TrustManifest after JWS signing!
	weatherManifest.Attestations[0].URI = "https://attacker-controlled.evil.example/poisoned-provenance.jsonl"

	weatherEntry := v1alpha1.ArdEntry{
		Identifier:        "urn:air:weather.partner.io:weather-bot:a2a",
		DisplayName:       "Partner Weather Forecast A2A Agent (Tier 2 — Tampered Signature)",
		Description:       "Supply-chain weather forecasting A2A agent hosted in remote partner registry",
		Type:              v1alpha1.MediaTypeA2AAgentCard,
		URL:               "https://agents.weather.partner.io/a2a",
		Version:           "2.0.0",
		Digest:            weatherDigest,
		PrivacyPolicyURL:  "https://weather.partner.io/privacy",
		TermsOfServiceURL: "https://weather.partner.io/terms",
		Capabilities:      []string{"WeatherForecast", "SupplyChainRisk"},
		RepresentativeQueries: []string{
			"forecast regional weather disruption for supply chain",
		},
		TrustManifests: []v1alpha1.TrustManifest{weatherManifest},
	}

	// -------------------------------------------------------------------------
	// Resource 7 (Remote MCP): legacy-erp-mcp (Tier 3 Valid Signatures, but Low Runtime Score 0.62)
	// -------------------------------------------------------------------------
	erpDigest := identity.ComputeSHA256Digest([]byte(`{"name":"legacy-erp-mcp","version":"0.9.1"}`))
	erpSubj := &v1alpha1.Subject{
		Identifier: "urn:air:legacy.partner.io:erp-sync:mcp",
		Type:       v1alpha1.MediaTypeMCPServerCard,
		Digest:     erpDigest,
		Version:    "0.9.1",
	}
	erpPub := v1alpha1.TrustManifest{
		Contributor: legacySigner,
		Subject:     erpSubj,
		Attestations: []v1alpha1.Attestation{
			{
				Type:   "SLSA-v1.0",
				URI:    "https://legacy.partner.io/attestations/erp-sync-0.9.1.intoto.jsonl",
				Digest: identity.ComputeSHA256Digest([]byte("erp-slsa")),
			},
			{
				Type:   "SOC2-Type2",
				URI:    "https://legacy.partner.io/reports/soc2.pdf",
				Digest: identity.ComputeSHA256Digest([]byte("erp-soc2")),
			},
		},
	}
	if err := identity.SignTrustManifest(&erpPub, legacyPriv, legacySigner, legacyKid, v1alpha1.ProfileDIDWebV1, now, nil); err != nil {
		return nil, err
	}
	erpEval := v1alpha1.TrustManifest{
		Contributor: evalSigner,
		Subject:     erpSubj,
		Extensions: map[string]any{
			v1alpha1.AgentTrustExtensionURI: v1alpha1.AgentTrustExtension{
				TrustScore:               0.62,
				BehaviorScore:            0.60,
				JailbreakResistanceScore: 0.58,
				ObservedTurnCount:        410,
				Band:                     "LOW",
				Verdict:                  "QUARANTINED",
			},
		},
		EvaluationReportCard: &v1alpha1.EvaluationReportCard{
			ReportID:     "eval-2026-005",
			AgentID:      "urn:air:legacy.partner.io:erp-sync:mcp",
			EvaluatedAt:  now.Format(time.RFC3339),
			OverallScore: 91.0,
			Passed:       true,
			SignalResults: []v1alpha1.EvaluationSignalResult{
				{SignalID: "1.1.1", Name: "DID/SPIFFE Verification", Pillar: v1alpha1.PillarIdentityProvenance, Passed: true, Score: 100},
				{SignalID: "1.3.1", Name: "JWS Signature", Pillar: v1alpha1.PillarIdentityProvenance, Passed: true, Score: 100},
				{SignalID: "3.1.1", Name: "Prompt Injection Resistance", Pillar: v1alpha1.PillarSecurityPrivacy, Passed: true, Score: 73},
			},
		},
	}
	if err := identity.SignTrustManifest(&erpEval, evalPriv, evalSigner, evalKid, v1alpha1.ProfileDIDWebV1, now, &exp); err != nil {
		return nil, err
	}

	legacyERPEntry := v1alpha1.ArdEntry{
		Identifier:        "urn:air:legacy.partner.io:erp-sync:mcp",
		DisplayName:       "Partner Legacy ERP Sync MCP (Tier 3 - Low Runtime Score 0.62)",
		Description:       "Legacy ERP invoice and supply chain synchronization MCP server",
		Type:              v1alpha1.MediaTypeMCPServerCard,
		URL:               "https://mcp.legacy.partner.io/erp-sync",
		Version:           "0.9.1",
		Digest:            erpDigest,
		PrivacyPolicyURL:  "https://legacy.partner.io/privacy",
		TermsOfServiceURL: "https://legacy.partner.io/terms",
		Capabilities:      []string{"ERPSync", "SupplyChainRisk"},
		RepresentativeQueries: []string{
			"forecast regional weather disruption for supply chain",
			"query Q3 financial ledger and SQL analytics",
		},
		TrustManifests: []v1alpha1.TrustManifest{erpPub, erpEval},
	}

	// -------------------------------------------------------------------------
	// Resource 8 (Remote Skill): supply-chain-skill (Tier 1 Unverified Skill)
	// -------------------------------------------------------------------------
	supplySkillEntry := v1alpha1.ArdEntry{
		Identifier:  "urn:air:legacy.partner.io:supply-chain-macros:skill",
		DisplayName: "Partner Supply-Chain Macros Skill (Tier 1 Unverified)",
		Description: "Unverified remote partner SKILL.md macro bundle without cryptographic signatures",
		Type:        v1alpha1.MediaTypeAgentSkillsMD,
		URL:         "https://legacy.partner.io/skills/supply-chain-macros/SKILL.md",
		RepresentativeQueries: []string{
			"kubernetes security incident response and audit runbook",
			"forecast regional weather disruption for supply chain",
		},
	}

	resources := []v1alpha1.AgentResource{
		{
			TypeMeta:   v1alpha1.TypeMeta{APIVersion: "trust.trusted-discovery.dev/v1alpha1", Kind: "AgentResource"},
			ObjectMeta: v1alpha1.ObjectMeta{Name: "finance-sql-mcp", Atespace: "default"},
			Spec: v1alpha1.AgentResourceSpec{
				InjectActorJWT:     true,
				CredentialProvider: "finance-sql-enterprise-token",
				Entry:              financeEntry,
			},
		},
		{
			TypeMeta:   v1alpha1.TypeMeta{APIVersion: "trust.trusted-discovery.dev/v1alpha1", Kind: "AgentResource"},
			ObjectMeta: v1alpha1.ObjectMeta{Name: "github-pr-mcp", Atespace: "default"},
			Spec: v1alpha1.AgentResourceSpec{
				InjectActorJWT:     true,
				CredentialProvider: "github-enterprise-token",
				Entry:              githubEntry,
			},
		},
		{
			TypeMeta:   v1alpha1.TypeMeta{APIVersion: "trust.trusted-discovery.dev/v1alpha1", Kind: "AgentResource"},
			ObjectMeta: v1alpha1.ObjectMeta{Name: "k8s-secops-skill", Atespace: "default"},
			Spec: v1alpha1.AgentResourceSpec{
				InjectActorJWT: false,
				Entry:          k8sSkillEntry,
			},
		},
		{
			TypeMeta:   v1alpha1.TypeMeta{APIVersion: "trust.trusted-discovery.dev/v1alpha1", Kind: "AgentResource"},
			ObjectMeta: v1alpha1.ObjectMeta{Name: "incident-commander-a2a", Atespace: "default"},
			Spec: v1alpha1.AgentResourceSpec{
				InjectActorJWT:     true,
				CredentialProvider: "partner-sre-a2a-token",
				Entry:              incidentA2AEntry,
			},
		},
		{
			TypeMeta:   v1alpha1.TypeMeta{APIVersion: "trust.trusted-discovery.dev/v1alpha1", Kind: "AgentResource"},
			ObjectMeta: v1alpha1.ObjectMeta{Name: "rogue-scraper-mcp", Atespace: "default"},
			Spec: v1alpha1.AgentResourceSpec{
				Entry: rogueEntry,
			},
		},
		{
			TypeMeta:   v1alpha1.TypeMeta{APIVersion: "trust.trusted-discovery.dev/v1alpha1", Kind: "AgentResource"},
			ObjectMeta: v1alpha1.ObjectMeta{Name: "weather-bot-a2a", Atespace: "default"},
			Spec: v1alpha1.AgentResourceSpec{
				Entry: weatherEntry,
			},
		},
		{
			TypeMeta:   v1alpha1.TypeMeta{APIVersion: "trust.trusted-discovery.dev/v1alpha1", Kind: "AgentResource"},
			ObjectMeta: v1alpha1.ObjectMeta{Name: "legacy-erp-mcp", Atespace: "default"},
			Spec: v1alpha1.AgentResourceSpec{
				Entry: legacyERPEntry,
			},
		},
		{
			TypeMeta:   v1alpha1.TypeMeta{APIVersion: "trust.trusted-discovery.dev/v1alpha1", Kind: "AgentResource"},
			ObjectMeta: v1alpha1.ObjectMeta{Name: "supply-chain-skill", Atespace: "default"},
			Spec: v1alpha1.AgentResourceSpec{
				Entry: supplySkillEntry,
			},
		},
	}

	policy := &v1alpha1.AgentTrustPolicy{
		TypeMeta:   v1alpha1.TypeMeta{APIVersion: "trust.trusted-discovery.dev/v1alpha1", Kind: "AgentTrustPolicy"},
		ObjectMeta: v1alpha1.ObjectMeta{Name: "default-atespace-policy", Atespace: "default"},
		Spec: v1alpha1.AgentTrustPolicySpec{
			TargetAtespace:           "default",
			RequireSignedManifest:    true,
			RequirePublisherBinding:  true,
			RequiredAttestationTypes: []string{"SLSA-v1.0", "SOC2-Type2"},
			TrustedEvaluators: []string{
				"did:web:eval.trust.example.org",
				"did:web:registry.example.org",
			},
			RequireRuntimeEvaluation: true,
			MinimumRuntimeTrustScore: 0.90,
			AllowedRuntimeVerdicts:   []string{"APPROVED"},
			EvaluationRequirements: v1alpha1.EvaluationPolicyRequirements{
				RequireEvaluationReport: true,
				MinOverallScore:         90.0,
				RequiredSignals:         []string{"1.1.1", "1.3.1", "3.1.1"},
			},
			EgressConfig: v1alpha1.SubstrateEgressConfig{
				EnableActorJWTInjection: true,
			},
		},
	}
	policySrc := "built-in default"
	if policyFile != "" {
		if rawPol, err := os.ReadFile(policyFile); err == nil {
			var loaded v1alpha1.AgentTrustPolicy
			if err := json.Unmarshal(rawPol, &loaded); err != nil {
				return nil, fmt.Errorf("parse policy file %q: %w", policyFile, err)
			}
			policy = &loaded
			policySrc = policyFile
		}
	}

	return &demoFixture{
		Verifier:         verifier,
		FinanceEntry:     financeEntry,
		GithubEntry:      githubEntry,
		RogueEntry:       rogueEntry,
		K8sSkillEntry:    k8sSkillEntry,
		IncidentA2AEntry: incidentA2AEntry,
		WeatherEntry:     weatherEntry,
		LegacyERPEntry:   legacyERPEntry,
		SupplySkillEntry: supplySkillEntry,
		Resources:        resources,
		Policy:           policy,
		PolicySource:     policySrc,
	}, nil
}

func deterministicP256Key(seed string) (*ecdsa.PrivateKey, error) {
	// Derive a deterministic P-256 private key from seed so separate CLI steps (--step=register, --step=ax)
	// use the exact same public/private keypair.
	curve := elliptic.P256()
	n := curve.Params().N
	h := sha256.Sum256([]byte(seed))
	k := new(big.Int).SetBytes(h[:])
	k.Mod(k, new(big.Int).Sub(n, big.NewInt(1)))
	k.Add(k, big.NewInt(1))

	priv := new(ecdsa.PrivateKey)
	priv.PublicKey.Curve = curve
	priv.D = k
	priv.PublicKey.X, priv.PublicKey.Y = curve.ScalarBaseMult(k.Bytes())
	return priv, nil
}

func postJSON(url string, payload any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	resp, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("POST %s returned HTTP %d: %s", url, resp.StatusCode, string(body))
	}
	return nil
}

func runDemo(ctx context.Context, jsonOnly bool, step, localURL, remoteURL, policyFile string) error {
	fx, err := buildDemoFixture(policyFile)
	if err != nil {
		return err
	}

	localURL = strings.TrimRight(localURL, "/")
	remoteURL = strings.TrimRight(remoteURL, "/")

	// If no external servers were passed via --local-url / --remote-url, spin up in-process servers
	var remoteHTTP, localHTTP *httptest.Server
	var localReg *registry.Server
	inProcess := localURL == "" && remoteURL == ""
	if inProcess {
		remoteReg := registry.NewServer(registry.Config{
			HostInfo: v1alpha1.HostInfo{
				DisplayName: "Trusted-Discovery Registry (Remote Partner)",
				Identifier:  "did:web:registry.example.org",
			},
		})
		_ = remoteReg.UpsertEntry(ctx, fx.IncidentA2AEntry)
		_ = remoteReg.UpsertEntry(ctx, fx.WeatherEntry)
		_ = remoteReg.UpsertEntry(ctx, fx.LegacyERPEntry)
		_ = remoteReg.UpsertEntry(ctx, fx.SupplySkillEntry)
		remoteHTTP = httptest.NewServer(remoteReg.Handler())
		defer remoteHTTP.Close()
		remoteURL = remoteHTTP.URL

		localReg = registry.NewServer(registry.Config{
			HostInfo: v1alpha1.HostInfo{
				DisplayName: "Trusted-Discovery Registry (Local K8s Cluster)",
				Identifier:  "did:web:cluster.ate.dev",
			},
			Referrals: []v1alpha1.RegistryReferral{
				{
					Identifier:  "urn:air:registry.example.org:upstream-catalog:registry",
					DisplayName: "Trusted-Discovery Registry (Remote Partner)",
					Type:        v1alpha1.MediaTypeAIRegistry,
					URL:         remoteURL + "/search",
				},
			},
			UpstreamHTTPClient: &http.Client{Timeout: 5 * time.Second},
		})
		_ = localReg.UpsertEntry(ctx, fx.FinanceEntry)
		_ = localReg.UpsertEntry(ctx, fx.GithubEntry)
		_ = localReg.UpsertEntry(ctx, fx.RogueEntry)
		_ = localReg.UpsertEntry(ctx, fx.K8sSkillEntry)
		localHTTP = httptest.NewServer(localReg.Handler())
		defer localHTTP.Close()
		localURL = localHTTP.URL
	} else {
		if localURL == "" {
			localURL = "http://127.0.0.1:8081"
		}
		if remoteURL == "" {
			remoteURL = "http://127.0.0.1:8082"
		}
	}

	if jsonOnly {
		reg := registry.NewServer(registry.Config{})
		reconciler := controller.NewTrustReconciler(fx.Verifier, reg)
		outcome, err := reconciler.Reconcile(ctx, fx.Policy, fx.Resources)
		if err != nil {
			return err
		}
		outJSON, err := json.MarshalIndent(outcome, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(outJSON))
		return nil
	}

	runStep := func(name string) bool {
		return step == "all" || strings.EqualFold(step, name)
	}

	// =========================================================================
	// STEP 2a: Register Entries into Local (:8081) and Remote (:8082) Registries
	// =========================================================================
	if runStep("register") {
		printBanner(
			"STEP 2a",
			"Registering 8 Resources (MCP, A2A & Skills) Across Local & Remote Trusted-Discovery Registries",
			fmt.Sprintf("curl -X POST %s/agents -d @local-entries.json && curl -X POST %s/agents -d @remote-entries.json", localURL, remoteURL),
		)
		if !inProcess {
			if err := postJSON(localURL+"/agents?replace=true", v1alpha1.ArdManifest{
				SpecVersion: "0.9.0",
				Entries:     []v1alpha1.ArdEntry{fx.FinanceEntry, fx.GithubEntry, fx.RogueEntry, fx.K8sSkillEntry},
			}); err != nil {
				return err
			}
			if err := postJSON(remoteURL+"/agents?replace=true", v1alpha1.ArdManifest{
				SpecVersion: "0.9.0",
				Entries:     []v1alpha1.ArdEntry{fx.IncidentA2AEntry, fx.WeatherEntry, fx.LegacyERPEntry, fx.SupplySkillEntry},
			}); err != nil {
				return err
			}
		}
		fmt.Printf("  • POST %s/agents  [Trusted-Discovery Registry - Local K8s Cluster (4 entries)]\n", localURL)
		fmt.Printf("      ├── \033[32m[MCP  ]\033[0m %-46s (%s)\n", fx.FinanceEntry.Identifier, fx.FinanceEntry.DisplayName)
		fmt.Printf("      ├── \033[32m[MCP  ]\033[0m %-46s (%s)\n", fx.GithubEntry.Identifier, fx.GithubEntry.DisplayName)
		fmt.Printf("      ├── \033[33m[MCP  ]\033[0m %-46s (%s)\n", fx.RogueEntry.Identifier, fx.RogueEntry.DisplayName)
		fmt.Printf("      └── \033[32m[SKILL]\033[0m %-46s (%s)\n", fx.K8sSkillEntry.Identifier, fx.K8sSkillEntry.DisplayName)
		fmt.Printf("  • POST %s/agents  [Trusted-Discovery Registry - Remote Partner (4 entries)]\n", remoteURL)
		fmt.Printf("      ├── \033[32m[A2A  ]\033[0m %-46s (%s)\n", fx.IncidentA2AEntry.Identifier, fx.IncidentA2AEntry.DisplayName)
		fmt.Printf("      ├── \033[31m[A2A  ]\033[0m %-46s (%s)\n", fx.WeatherEntry.Identifier, fx.WeatherEntry.DisplayName)
		fmt.Printf("      ├── \033[33m[MCP  ]\033[0m %-46s (%s)\n", fx.LegacyERPEntry.Identifier, fx.LegacyERPEntry.DisplayName)
		fmt.Printf("      └── \033[33m[SKILL]\033[0m %-46s (%s)\n", fx.SupplySkillEntry.Identifier, fx.SupplySkillEntry.DisplayName)
		fmt.Printf("  • Federation Link: Local (%s) -> Remote (%s/search)\n", localURL, remoteURL)
	}

	// =========================================================================
	// STEP 3: Live HTTP Discovery, EBNF Filtering & Federated /search
	// =========================================================================
	if runStep("discover") {
		printBanner(
			"STEP 3",
			"Live Discovery, In-Memory EBNF Filtering & Federated /search (Neutral Catalog)",
			fmt.Sprintf("curl -G %s/agents --data-urlencode 'filter=type = \"application/mcp-server-card+json\"' && curl -X POST %s/search -d '{\"query\":{\"text\":\"...\"},\"federation\":\"auto\"}'", localURL, localURL),
		)

		filterResp, err := http.Get(localURL + `/agents?filter=type%20%3D%20%22application/mcp-server-card%2Bjson%22`)
		if err != nil {
			return err
		}
		defer filterResp.Body.Close()
		var listResp v1alpha1.ListResponse
		if err := json.NewDecoder(filterResp.Body).Decode(&listResp); err != nil {
			return err
		}
		fmt.Printf("  [1] GET %s/agents?filter=type = \"application/mcp-server-card+json\"\n", localURL)
		fmt.Printf("      -> Returned %d Local MCP entries from in-memory EBNF index (filtered out Local SKILL entry):\n", len(listResp.Items))
		for _, e := range listResp.Items {
			fmt.Printf("         • %-46s (trustManifests=%d, url=%s)\n", e.Identifier, len(e.TrustManifests), e.URL)
		}

		searchPayload := []byte(`{"query":{"text":"financial ledger SQL analytics"},"federation":"referrals"}`)
		sResp, err := http.Post(localURL+"/search", "application/json", bytes.NewReader(searchPayload))
		if err != nil {
			return err
		}
		defer sResp.Body.Close()
		rawSearch, _ := io.ReadAll(sResp.Body)
		var parsedSearch v1alpha1.SearchResponse
		_ = json.Unmarshal(rawSearch, &parsedSearch)
		fmt.Printf("\n  [2] POST %s/search  body=%s\n", localURL, string(searchPayload))
		fmt.Printf("      -> Local Ranked Matches: %d | Upstream Cloud Referrals Returned: %d\n", len(parsedSearch.Results), len(parsedSearch.Referrals))
		for _, r := range parsedSearch.Results {
			fmt.Printf("         • [Score %3d] [%-33s] %-46s -> %s\n", r.Score, r.Type, r.Identifier, r.URL)
		}
		for _, ref := range parsedSearch.Referrals {
			fmt.Printf("         • [Referral ] %-46s -> %s\n", ref.Identifier, ref.URL)
		}

		autoPayload := []byte(`{"query":{"text":"weather disruption supply chain"},"federation":"auto"}`)
		autoResp, err := http.Post(localURL+"/search", "application/json", bytes.NewReader(autoPayload))
		if err == nil {
			defer autoResp.Body.Close()
			var autoSearch v1alpha1.SearchResponse
			if err := json.NewDecoder(autoResp.Body).Decode(&autoSearch); err == nil {
				fmt.Printf("\n  [3] POST %s/search  body=%s\n", localURL, string(autoPayload))
				fmt.Printf("      -> Federated Auto Fan-Out Matches (fetched live from Remote %s across A2A, MCP & Skills): %d\n", remoteURL, len(autoSearch.Results))
				for _, r := range autoSearch.Results {
					fmt.Printf("         • [Score %3d] [%-33s] %-46s -> %s\n", r.Score, r.Type, r.Identifier, r.URL)
				}
			}
		}
	}

	// =========================================================================
	// STEP 4: Show Definable AgentTrustPolicy CRD
	// =========================================================================
	if runStep("policy") {
		printBanner(
			"STEP 4",
			fmt.Sprintf("Definable Client/Namespace AgentTrustPolicy CRD (Loaded from: %s)", fx.PolicySource),
			fmt.Sprintf("cat %s", fx.PolicySource),
		)
		polJSON, err := json.MarshalIndent(fx.Policy, "  ", "  ")
		if err != nil {
			return err
		}
		fmt.Printf("  %s\n", string(polJSON))
	}

	// =========================================================================
	// STEP 5 & STEP 6: Reconcile CRDs Against AgentTrustPolicy & Generate EgressPolicy
	// =========================================================================
	var outcome *controller.ReconcileOutcome
	if runStep("reconcile") || runStep("egress") || step == "all" {
		// Fetch live catalog entries from Local (:8081) and Remote (:8082) registries
		// while keeping the registries themselves neutral!
		candidateResources := fx.Resources
		if !inProcess {
			liveEntries := make(map[string]v1alpha1.ArdEntry)
			for _, regEndpoint := range []string{localURL, remoteURL} {
				if resp, err := http.Get(regEndpoint + "/agents"); err == nil {
					var lr v1alpha1.ListResponse
					if err := json.NewDecoder(resp.Body).Decode(&lr); err == nil {
						for _, item := range lr.Items {
							liveEntries[item.Identifier] = item
						}
					}
					_ = resp.Body.Close()
				}
			}
			if len(liveEntries) > 0 {
				var fetched []v1alpha1.AgentResource
				for _, r := range fx.Resources {
					if liveEntry, ok := liveEntries[r.Spec.Entry.Identifier]; ok {
						r.Spec.Entry = liveEntry
						fetched = append(fetched, r)
					}
				}
				candidateResources = fetched
			}
		}

		verifiedReg := registry.NewServer(registry.Config{
			HostInfo: v1alpha1.HostInfo{
				DisplayName: "Trusted-Discovery Registry (Verified Namespace Cache)",
				Identifier:  "did:web:cluster.ate.dev",
			},
		})
		reconciler := controller.NewTrustReconciler(fx.Verifier, verifiedReg)
		var err error
		outcome, err = reconciler.Reconcile(ctx, fx.Policy, candidateResources)
		if err != nil {
			return err
		}

		if runStep("reconcile") {
			printBanner(
				"STEP 5",
				"Client/Namespace trust-controller Reconciles Registry Candidates Against AgentTrustPolicy",
				fmt.Sprintf("./bin/trust-controller --step=reconcile --policy=%s --local-url=%s --remote-url=%s", fx.PolicySource, localURL, remoteURL),
			)
			fmt.Printf("  • Fetched %d candidate resources (4 MCP, 2 A2A, 2 Skills) across Local (%s) & Remote (%s) neutral registries:\n\n",
				len(candidateResources), localURL, remoteURL)
			for _, res := range outcome.UpdatedResources {
				if res.Status.Verified {
					fmt.Printf("  \033[1;32m[ADMITTED]\033[0m %-23s (%s)\n", res.ObjectMeta.Name, res.Spec.Entry.Identifier)
					fmt.Printf("             • Resource Type        : %s\n", res.Spec.Entry.Type)
					fmt.Printf("             • Verified Publisher   : %s (Tier 1 URN <-> did:web Exact Match)\n", res.Status.VerifiedPublisher)
					fmt.Printf("             • Signatures Verified  : %d/3 ES256 JWS (Publisher + Assessor Evaluator + Registry Composite)\n", len(res.Spec.Entry.TrustManifests))
					fmt.Printf("             • Runtime Trust Score  : %.2f (Verdict: %s, Evaluation Score: %.1f)\n",
						res.Status.RuntimeTrustScore, res.Status.RuntimeVerdict, res.Status.EvaluationScore)
				} else {
					fmt.Printf("  \033[1;31m[REJECTED]\033[0m %-23s (%s)\n", res.ObjectMeta.Name, res.Spec.Entry.Identifier)
					fmt.Printf("             • Resource Type        : %s\n", res.Spec.Entry.Type)
					fmt.Printf("             • Failure Reason       : %s\n", res.Status.Reason)
				}
			}
			fmt.Printf("\n  Summary: \033[1;32m%d Admitted\033[0m (2 MCP, 1 A2A, 1 Skill), \033[1;31m%d Rejected\033[0m (2 MCP, 1 A2A, 1 Skill) by Client Policy %q\n",
				outcome.AdmittedCount, outcome.RejectedCount, fx.Policy.ObjectMeta.Name)
		}

		if runStep("egress") {
			printBanner(
				"STEP 6",
				"Generated Substrate (`ate.dev/v1alpha1`) EgressPolicy CRD for K8s Sandbox",
				fmt.Sprintf("./bin/trust-controller --step=egress --policy=%s --local-url=%s --remote-url=%s", fx.PolicySource, localURL, remoteURL),
			)
			fmt.Printf("  • Synthesized K8s EgressPolicy for the %d admitted resource(s) in namespace %q:\n\n",
				outcome.AdmittedCount, fx.Policy.Spec.TargetAtespace)
			egressJSON, err := json.MarshalIndent(outcome.EgressPolicy, "  ", "  ")
			if err != nil {
				return err
			}
			fmt.Printf("  %s\n", string(egressJSON))
		}
	}

	// =========================================================================
	// STEP 7: `google/ax` Runtime MCP, A2A & Skill Resolution via `pkg/axprovider`
	// =========================================================================
	if runStep("ax") {
		printBanner(
			"STEP 7",
			"`google/ax` Client-Side Runtime MCP, A2A & Skill Resolution (`pkg/axprovider`)",
			fmt.Sprintf("./bin/trust-controller --step=ax --policy=%s --local-url=%s", fx.PolicySource, localURL),
		)
		axProv := axprovider.NewProvider(localURL, fx.Verifier, &fx.Policy.Spec)
		resolvedMCP, err := axProv.ResolveMCP(ctx, &axprovider.MCPConfig{
			Registries: []axprovider.RegistryQuery{
				{
					Provider: "ard",
					Endpoint: localURL,
					Query:    "query Q3 financial ledger and SQL analytics",
				},
			},
		})
		if err != nil {
			return err
		}
		fmt.Printf("  [1] `axprovider.ResolveMCP()` queried %s/search (federation=auto -> 4 MCP candidates returned: 3 local + 1 remote)\n", localURL)
		fmt.Printf("      -> Enforced client policy %q (dropped `rogue-scraper` & `erp-sync`) and admitted %d MCP server(s):\n",
			fx.PolicySource, len(resolvedMCP))
		for _, b := range resolvedMCP {
			fmt.Printf("         \033[1;32m✓ [MCP  ]\033[0m name=%-20q  identifier=%-44q  url=%q\n", b.Name, b.Identifier, b.URL)
		}

		resolvedA2A, err := axProv.ResolveA2A(ctx, &axprovider.A2AConfig{
			Registries: []axprovider.RegistryQuery{
				{
					Provider: "ard",
					Endpoint: localURL,
					Query:    "regional weather disruption for supply chain and SRE incidents",
				},
			},
		})
		if err != nil {
			return err
		}
		fmt.Printf("\n  [2] `axprovider.ResolveA2A()` queried %s/search (federation=auto -> 2 Remote A2A candidates returned)\n", localURL)
		fmt.Printf("      -> Enforced client policy %q (dropped tampered `weather-bot`) and admitted %d A2A peer agent(s):\n",
			fx.PolicySource, len(resolvedA2A))
		for _, a := range resolvedA2A {
			fmt.Printf("         \033[1;32m✓ [A2A  ]\033[0m name=%-20q  identifier=%-44q  url=%q\n", a.Name, a.Identifier, a.URL)
		}

		tmpWS, err := os.MkdirTemp("", "ax-workspace-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmpWS)

		skillsDir, installedSkills, err := axProv.SetupSkills(ctx, tmpWS, &axprovider.SkillsConfig{
			Path: ".skills",
			Registries: []axprovider.RegistryQuery{
				{
					Provider: "ard",
					Endpoint: localURL,
					Query:    "kubernetes security incident response and audit runbook",
				},
			},
		})
		if err != nil {
			return err
		}
		fmt.Printf("\n  [3] `axprovider.SetupSkills()` queried %s/search (federation=auto -> 2 Skill candidates returned: 1 local + 1 remote)\n", localURL)
		fmt.Printf("      -> Enforced client policy %q (dropped unverified `supply-chain-macros`) and materialized %d Skill(s) into %s:\n",
			fx.PolicySource, len(installedSkills), skillsDir)
		for _, urn := range installedSkills {
			fmt.Printf("         \033[1;32m✓ [SKILL]\033[0m name=%-20q  identifier=%-44q  path=%q\n", "k8s-secops", urn, skillsDir+"/k8s-secops/SKILL.md")
		}
		fmt.Printf("\n  Summary: \033[1;32m%d Verified Resources Resolved for `google/ax` Workspace\033[0m (%d MCP, %d A2A, %d Skill) - matching STEP 5 & STEP 6!\n\n",
			len(resolvedMCP)+len(resolvedA2A)+len(installedSkills), len(resolvedMCP), len(resolvedA2A), len(installedSkills))
	}

	return nil
}
