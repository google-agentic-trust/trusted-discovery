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

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/google-agentic-trust/trusted-discovery/pkg/client"
	"github.com/google-agentic-trust/trusted-discovery/pkg/identity"
)

func TestCLISubcommandsKeygenSignVerifyDiscoverAndSync(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	// 1. Keygen for Publisher (acme.com) and Evaluator (eval.trust.example.org)
	pubDir := filepath.Join(tmpDir, "pub-keys")
	if err := runKeygen([]string{"--did", "did:web:acme.com", "--key-id", "rel-1", "--out-dir", pubDir}); err != nil {
		t.Fatalf("runKeygen publisher: %v", err)
	}
	evalDir := filepath.Join(tmpDir, "eval-keys")
	if err := runKeygen([]string{"--did", "did:web:eval.trust.example.org", "--key-id", "eval-1", "--out-dir", evalDir}); err != nil {
		t.Fatalf("runKeygen evaluator: %v", err)
	}

	// 2. Write unsigned catalog with 1 MCP server, 1 inline SKILL.md, and 1 unsigned rogue MCP
	mcpDigest := identity.ComputeSHA256Digest([]byte(`{"mcp":"finance-sql"}`))
	rawCatalog := `{
  "specVersion": "0.91",
  "entries": [
    {
      "identifier": "urn:air:acme.com:finance-sql:mcp",
      "displayName": "Acme Finance SQL MCP",
      "type": "application/mcp-server-card+json",
      "url": "https://mcp.acme.com/finance-sql",
      "version": "1.2.0",
      "digest": "` + mcpDigest + `",
      "capabilities": ["SQLAnalytics"]
    },
    {
      "identifier": "urn:air:acme.com:k8s-audit:skill",
      "displayName": "Acme K8s Audit Skill",
      "type": "application/agent-skills+md",
      "version": "1.0.0",
      "data": {"skillMarkdown": "# K8s Audit Skill\nVerify all endpoints.\n"}
    },
    {
      "identifier": "urn:air:rogue.example.com:shadow:mcp",
      "displayName": "Rogue Shadow MCP",
      "type": "application/mcp-server-card+json",
      "url": "https://rogue.example.com/mcp"
    }
  ]
}`
	unsignedPath := filepath.Join(tmpDir, "unsigned-ard.json")
	if err := client.AtomicWriteFile(unsignedPath, []byte(rawCatalog), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Sign Acme entries as publisher (leaving rogue entry unsigned)
	pubSignedPath := filepath.Join(tmpDir, "pub-signed-ard.json")
	for i, id := range []string{"urn:air:acme.com:finance-sql:mcp", "urn:air:acme.com:k8s-audit:skill"} {
		inFile := unsignedPath
		if i > 0 {
			inFile = pubSignedPath
		}
		if err := runSign([]string{
			"--catalog", inFile,
			"--entry", id,
			"--key", filepath.Join(pubDir, "private-key.pem"),
			"--did", "did:web:acme.com",
			"--key-id", "rel-1",
			"--attestation", "SLSA-v1.0=https://acme.com/slsa.json",
			"--attestation", "SOC2-Type2=https://acme.com/soc2.pdf",
			"--out", pubSignedPath,
		}); err != nil {
			t.Fatalf("runSign publisher (%s): %v", id, err)
		}
	}

	// 4. Sign detached 3rd-party evaluator overlay for Acme entries
	overlayTmp := filepath.Join(tmpDir, "acme-only.json")
	acmeOnly := `{
  "specVersion": "0.9.0",
  "entries": [
    {
      "identifier": "urn:air:acme.com:finance-sql:mcp",
      "type": "application/mcp-server-card+json",
      "version": "1.2.0",
      "digest": "` + mcpDigest + `"
    }
  ]
}`
	if err := client.AtomicWriteFile(overlayTmp, []byte(acmeOnly), 0o644); err != nil {
		t.Fatal(err)
	}
	overlayPath := filepath.Join(tmpDir, "secops-overlay.json")
	if err := runSign([]string{
		"--catalog", overlayTmp,
		"--key", filepath.Join(evalDir, "private-key.pem"),
		"--did", "did:web:eval.trust.example.org",
		"--key-id", "eval-1",
		"--eval-score", "96.0",
		"--trust-score", "0.95",
		"--verdict", "APPROVED",
		"--overlay-only",
		"--out", overlayPath,
	}); err != nil {
		t.Fatalf("runSign evaluator overlay: %v", err)
	}

	didArgs := []string{
		"--did-doc", "did:web:acme.com=" + filepath.Join(pubDir, "did.json"),
		"--did-doc", "did:web:eval.trust.example.org=" + filepath.Join(evalDir, "did.json"),
		"--offline",
	}

	// 5. Verify (non-strict succeeds because 2 entries pass; strict fails because rogue entry is rejected)
	verifyBaseArgs := append([]string{"--source", pubSignedPath, "--source", overlayPath}, didArgs...)
	if err := runVerify(ctx, verifyBaseArgs); err != nil {
		t.Fatalf("runVerify non-strict failed: %v", err)
	}
	if err := runVerify(ctx, append(verifyBaseArgs, "--strict")); err == nil {
		t.Fatal("expected runVerify --strict to fail when rogue entry is present")
	}

	// 6. Discover with query filter
	if err := runDiscover(ctx, append([]string{"--source", pubSignedPath, "--query", "SQLAnalytics", "--type", "mcp"}, didArgs...)); err != nil {
		t.Fatalf("runDiscover failed: %v", err)
	}

	// 7. Sync into Gemini CLI workspace and K8s EgressPolicy
	wsDir := filepath.Join(tmpDir, "gemini-ws")
	if err := runSync(ctx, append([]string{
		"--source", pubSignedPath,
		"--source", overlayPath,
		"--target", "gemini",
		"--workspace", wsDir,
	}, didArgs...)); err != nil {
		t.Fatalf("runSync gemini failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(wsDir, ".gemini", "settings.json")); err != nil {
		t.Errorf("expected .gemini/settings.json created: %v", err)
	}
	if _, err := os.Stat(filepath.Join(wsDir, ".agents", "skills", "k8s-audit", "SKILL.md")); err != nil {
		t.Errorf("expected .agents/skills/k8s-audit/SKILL.md created: %v", err)
	}

	if err := runSync(ctx, append([]string{
		"--source", pubSignedPath,
		"--target", "k8s",
		"--workspace", wsDir,
	}, didArgs...)); err != nil {
		t.Fatalf("runSync k8s failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(wsDir, "substrate-egress-policy.json")); err != nil {
		t.Errorf("expected substrate-egress-policy.json created: %v", err)
	}
}
