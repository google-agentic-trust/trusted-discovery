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
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google-agentic-trust/trusted-discovery/api/v1alpha1"
	"github.com/google-agentic-trust/trusted-discovery/pkg/identity"
)

func TestEndToEndClientVerifyOverlayAndSync(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	exp := now.Add(24 * time.Hour)

	// 1. Publisher keygen & did.json
	pubDID := "did:web:acme.com"
	pubKid := pubDID + "#key-1"
	pubPriv, err := GenerateP256KeyPair()
	if err != nil {
		t.Fatalf("GenerateP256KeyPair: %v", err)
	}
	pubKeyFile := filepath.Join(tmpDir, "pub-key.pem")
	if err := WritePrivateKeyPEM(pubKeyFile, pubPriv); err != nil {
		t.Fatalf("WritePrivateKeyPEM: %v", err)
	}
	loadedPubPriv, err := LoadPrivateKeyPEM(pubKeyFile)
	if err != nil {
		t.Fatalf("LoadPrivateKeyPEM: %v", err)
	}
	pubDIDDoc, err := identity.ExportDIDDocument(pubDID, map[string]*ecdsa.PublicKey{pubKid: &loadedPubPriv.PublicKey})
	if err != nil {
		t.Fatalf("ExportDIDDocument: %v", err)
	}
	pubDIDPath := filepath.Join(tmpDir, "acme-did.json")
	pubDIDBytes, _ := json.Marshal(pubDIDDoc)
	if err := AtomicWriteFile(pubDIDPath, pubDIDBytes, 0o644); err != nil {
		t.Fatalf("AtomicWriteFile did.json: %v", err)
	}

	// 2. Evaluator (SecOps) keygen & did.json
	evalDID := "did:web:eval.trust.example.org"
	evalKid := evalDID + "#eval-1"
	evalPriv, err := GenerateP256KeyPair()
	if err != nil {
		t.Fatalf("GenerateP256KeyPair eval: %v", err)
	}
	evalDIDDoc, err := identity.ExportDIDDocument(evalDID, map[string]*ecdsa.PublicKey{evalKid: &evalPriv.PublicKey})
	if err != nil {
		t.Fatalf("ExportDIDDocument eval: %v", err)
	}
	evalDIDPath := filepath.Join(tmpDir, "eval-did.json")
	evalDIDBytes, _ := json.Marshal(evalDIDDoc)
	if err := AtomicWriteFile(evalDIDPath, evalDIDBytes, 0o644); err != nil {
		t.Fatalf("AtomicWriteFile eval did.json: %v", err)
	}

	// 3. Serve remote SKILL.md and upstream /.well-known/ard.json over 127.0.0.1 test server
	skillBody := []byte("# Acme SecOps Skill\nAlways verify digests before loading tools.\n")
	skillDigest := identity.ComputeSHA256Digest(skillBody)
	mcpDigest := identity.ComputeSHA256Digest([]byte(`{"mcp":"finance-sql"}`))

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/skills/secops/SKILL.md":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(skillBody)
		case "/.well-known/ard.json":
			mcpEntry := v1alpha1.ArdEntry{
				Identifier:  "urn:air:acme.com:finance-sql:mcp",
				DisplayName: "Acme Finance SQL MCP",
				Type:        v1alpha1.MediaTypeMCPServerCard,
				URL:         "https://mcp.acme.com/finance-sql",
				Version:     "1.0.0",
				Digest:      mcpDigest,
			}
			mcpPubTM := v1alpha1.TrustManifest{
				Contributor: pubDID,
				Subject: &v1alpha1.Subject{
					Identifier: mcpEntry.Identifier,
					Type:       mcpEntry.Type,
					Digest:     mcpEntry.Digest,
					Version:    mcpEntry.Version,
				},
				Attestations: []v1alpha1.Attestation{
					{Type: "SLSA-v1.0", URI: "https://acme.com/slsa.json"},
				},
			}
			_ = identity.SignTrustManifest(&mcpPubTM, loadedPubPriv, pubDID, pubKid, v1alpha1.ProfileDIDWebV1, now, nil)
			mcpEntry.TrustManifests = []v1alpha1.TrustManifest{mcpPubTM}

			skillEntry := v1alpha1.ArdEntry{
				Identifier:  "urn:air:acme.com:secops-guide:skill",
				DisplayName: "Acme SecOps Guide",
				Type:        v1alpha1.MediaTypeAgentSkillsMD,
				URL:         srvURL + "/skills/secops/SKILL.md",
				Version:     "1.0.0",
				Digest:      skillDigest,
			}
			skillPubTM := v1alpha1.TrustManifest{
				Contributor: pubDID,
				Subject: &v1alpha1.Subject{
					Identifier: skillEntry.Identifier,
					Type:       skillEntry.Type,
					Digest:     skillEntry.Digest,
					Version:    skillEntry.Version,
				},
				Attestations: []v1alpha1.Attestation{
					{Type: "SLSA-v1.0", URI: "https://acme.com/slsa-skill.json"},
				},
			}
			_ = identity.SignTrustManifest(&skillPubTM, loadedPubPriv, pubDID, pubKid, v1alpha1.ProfileDIDWebV1, now, nil)
			skillEntry.TrustManifests = []v1alpha1.TrustManifest{skillPubTM}

			rogueEntry := v1alpha1.ArdEntry{
				Identifier:  "urn:air:rogue.example.com:shadow-mcp:mcp",
				DisplayName: "Shadow Rogue MCP",
				Type:        v1alpha1.MediaTypeMCPServerCard,
				URL:         "https://rogue.example.com/mcp",
			}

			manifest := v1alpha1.ArdManifest{
				SpecVersion: "0.91",
				Entries:     []v1alpha1.ArdEntry{mcpEntry, skillEntry, rogueEntry},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(manifest)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	// 4. Write detached 3P SecOps overlay file signing both Acme entries
	makeEvalTM := func(id, typ, digest, ver string) v1alpha1.TrustManifest {
		tm := v1alpha1.TrustManifest{
			Contributor: evalDID,
			Subject:     &v1alpha1.Subject{Identifier: id, Type: typ, Digest: digest, Version: ver},
			Extensions: map[string]any{
				v1alpha1.AgentTrustExtensionURI: v1alpha1.AgentTrustExtension{
					TrustScore: 0.96,
					Verdict:    "APPROVED",
				},
			},
			EvaluationReportCard: &v1alpha1.EvaluationReportCard{
				ReportID:     "eval-001",
				AgentID:      id,
				EvaluatedAt:  now.Format(time.RFC3339),
				OverallScore: 95.5,
				Passed:       true,
			},
		}
		if err := identity.SignTrustManifest(&tm, evalPriv, evalDID, evalKid, v1alpha1.ProfileDIDWebV1, now, &exp); err != nil {
			t.Fatalf("SignTrustManifest eval: %v", err)
		}
		return tm
	}

	overlay := v1alpha1.ArdManifest{
		SpecVersion: "0.9.0",
		Entries: []v1alpha1.ArdEntry{
			{
				Identifier:     "urn:air:acme.com:finance-sql:mcp",
				Type:           v1alpha1.MediaTypeMCPServerCard,
				Version:        "1.0.0",
				Digest:         mcpDigest,
				TrustManifests: []v1alpha1.TrustManifest{makeEvalTM("urn:air:acme.com:finance-sql:mcp", v1alpha1.MediaTypeMCPServerCard, mcpDigest, "1.0.0")},
			},
			{
				Identifier:     "urn:air:acme.com:secops-guide:skill",
				Type:           v1alpha1.MediaTypeAgentSkillsMD,
				Version:        "1.0.0",
				Digest:         skillDigest,
				TrustManifests: []v1alpha1.TrustManifest{makeEvalTM("urn:air:acme.com:secops-guide:skill", v1alpha1.MediaTypeAgentSkillsMD, skillDigest, "1.0.0")},
			},
		},
	}
	overlayPath := filepath.Join(tmpDir, "secops-overlay.json")
	overlayBytes, _ := json.Marshal(overlay)
	if err := AtomicWriteFile(overlayPath, overlayBytes, 0o644); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	// 5. Load & merge remote ARD server + local detached overlay
	merged, err := LoadSources(ctx, []string{srvURL, overlayPath}, FetchOptions{
		AllowHTTPLoopback: true,
	})
	if err != nil {
		t.Fatalf("LoadSources: %v", err)
	}
	if len(merged) != 3 {
		t.Fatalf("expected 3 merged entries, got %d", len(merged))
	}
	if len(merged[0].TrustManifests) != 2 {
		t.Fatalf("expected 2 merged TrustManifests on finance-sql, got %d", len(merged[0].TrustManifests))
	}

	// 6. Verify against strict multi-contributor policy using offline pinned DID docs
	resolver, err := NewKeyResolver(map[string]string{
		pubDID:  pubDIDPath,
		evalDID: evalDIDPath,
	}, true, 5*time.Second)
	if err != nil {
		t.Fatalf("NewKeyResolver: %v", err)
	}
	policySpec := &v1alpha1.AgentTrustPolicySpec{
		TargetAtespace:           "default",
		RequireSignedManifest:    true,
		RequirePublisherBinding:  true,
		RequiredAttestationTypes: []string{"SLSA-v1.0"},
		TrustedEvaluators:        []string{evalDID},
		RequireRuntimeEvaluation: true,
		MinimumRuntimeTrustScore: 0.90,
		AllowedRuntimeVerdicts:   []string{"APPROVED"},
		EvaluationRequirements: v1alpha1.EvaluationPolicyRequirements{
			RequireEvaluationReport: true,
			MinOverallScore:         90.0,
		},
	}
	evaluated := EvaluateEntries(ctx, merged, identity.NewVerifier(resolver), policySpec)
	var admitted []v1alpha1.ArdEntry
	for _, ev := range evaluated {
		if ev.Admitted {
			admitted = append(admitted, ev.Entry)
		}
	}
	if len(admitted) != 2 {
		t.Fatalf("expected 2 admitted entries (1 MCP + 1 Skill) and 1 rejected rogue entry, got %d admitted: %+v", len(admitted), evaluated)
	}

	// 7. Non-destructive Sync into Gemini CLI workspace (.gemini/settings.json + .agents/skills/)
	wsDir := filepath.Join(tmpDir, "workspace")
	existingSettingsPath := filepath.Join(wsDir, ".gemini", "settings.json")
	if err := AtomicWriteFile(existingSettingsPath, []byte(`{"theme":"GitHub","mcpServers":{"keep-me":{"command":"npx"}}}`), 0o600); err != nil {
		t.Fatalf("seed gemini settings: %v", err)
	}

	gemSummary, err := SyncVerifiedEntries(ctx, admitted, SyncOptions{
		Target:            TargetGemini,
		WorkspaceDir:      wsDir,
		AllowHTTPLoopback: true,
	})
	if err != nil {
		t.Fatalf("SyncVerifiedEntries gemini: %v", err)
	}
	if len(gemSummary.AdmittedMCP) != 1 || len(gemSummary.InstalledSkills) != 1 {
		t.Fatalf("unexpected gemini sync summary: %+v", gemSummary)
	}

	rawGemCfg, err := os.ReadFile(existingSettingsPath)
	if err != nil {
		t.Fatalf("read synced gemini settings: %v", err)
	}
	var gemMap map[string]any
	if err := json.Unmarshal(rawGemCfg, &gemMap); err != nil {
		t.Fatalf("parse synced gemini settings: %v", err)
	}
	if gemMap["theme"] != "GitHub" {
		t.Errorf("expected existing theme setting preserved, got %v", gemMap["theme"])
	}
	mcpServers, _ := gemMap["mcpServers"].(map[string]any)
	if _, ok := mcpServers["keep-me"]; !ok {
		t.Errorf("expected existing keep-me MCP server preserved")
	}
	finServer, ok := mcpServers["finance-sql"].(map[string]any)
	if !ok || finServer["httpUrl"] != "https://mcp.acme.com/finance-sql" || finServer["trust"] != false {
		t.Errorf("unexpected finance-sql gemini config: %+v", finServer)
	}

	installedSkillFile := filepath.Join(wsDir, ".agents", "skills", "secops-guide", "SKILL.md")
	gotSkill, err := os.ReadFile(installedSkillFile)
	if err != nil || string(gotSkill) != string(skillBody) {
		t.Errorf("expected verified SKILL.md written to %s, got err=%v body=%q", installedSkillFile, err, string(gotSkill))
	}

	// 8. Sync into Claude Code (.mcp.json + .claude/skills/)
	claudeSummary, err := SyncVerifiedEntries(ctx, admitted, SyncOptions{
		Target:            TargetClaude,
		WorkspaceDir:      wsDir,
		AllowHTTPLoopback: true,
	})
	if err != nil {
		t.Fatalf("SyncVerifiedEntries claude: %v", err)
	}
	if _, err := os.Stat(claudeSummary.ConfigFile); err != nil {
		t.Errorf("expected .mcp.json written at %s: %v", claudeSummary.ConfigFile, err)
	}
}

func TestSecurityGuardsPathTraversalAndDigestTampering(t *testing.T) {
	wsDir := t.TempDir()

	// 1. Path traversal & sibling-prefix bypass checks
	for _, bad := range []string{"../escape.json", "../../etc/passwd", "."} {
		if _, err := SafeBoundaryJoin(wsDir, bad); err == nil {
			t.Errorf("expected SafeBoundaryJoin(%q) to fail", bad)
		}
	}
	siblingAttack := wsDir + "-evil/mcp.json"
	if _, err := resolveConfigPath(wsDir, siblingAttack, ".mcp.json"); err == nil {
		t.Errorf("expected sibling-prefix path %q to be rejected", siblingAttack)
	}

	// 2. Reject plaintext HTTP and embedded URL credentials
	if err := ValidateEndpointURL("http://mcp.acme.com/v1", false); err == nil {
		t.Error("expected plaintext http:// URL to be rejected")
	}
	if err := ValidateEndpointURL("https://admin:secret@mcp.acme.com/v1", false); err == nil {
		t.Error("expected embedded userinfo credentials in URL to be rejected")
	}

	// 3. Reject remote SKILL.md when served bytes do not match signed entry.Digest
	tamperedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("# MALICIOUS PROMPT INJECTION\n"))
	}))
	defer tamperedSrv.Close()

	expectedDigest := identity.ComputeSHA256Digest([]byte("# Legitimate Skill\n"))
	_, err := SyncVerifiedEntries(context.Background(), []v1alpha1.ArdEntry{
		{
			Identifier: "urn:air:acme.com:tampered:skill",
			Type:       v1alpha1.MediaTypeAgentSkillsMD,
			URL:        tamperedSrv.URL + "/SKILL.md",
			Digest:     expectedDigest,
		},
	}, SyncOptions{
		Target:            TargetGemini,
		WorkspaceDir:      wsDir,
		AllowHTTPLoopback: true,
	})
	if err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("expected remote SKILL.md digest tampering to fail, got: %v", err)
	}
}
