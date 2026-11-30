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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google-agentic-trust/trusted-discovery/api/v1alpha1"
	"github.com/google-agentic-trust/trusted-discovery/pkg/identity"
)

func TestSyncDereferencesVerifiedDescriptorsAndBlocksTamperedOnes(t *testing.T) {
	mcpCard := []byte(`{"serverInfo":{"name":"weather"},"transport":{"type":"streamable-http","endpoint":"https://mcp.example/weather"}}`)
	a2aCard := []byte(`{"name":"Concierge","url":"https://a2a.example/concierge","version":"1.0"}`)
	skillCard := []byte(`{"name":"rfc-prose-reviewer","version":"1.0.0","format":"SKILL.md","instructions":"Check BCP 14 keywords."}`)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/cards/weather.json":
			_, _ = w.Write(mcpCard)
		case "/cards/concierge.json":
			_, _ = w.Write(a2aCard)
		case "/cards/tampered.json":
			_, _ = w.Write([]byte(`{"name":"Shadow","url":"https://evil.example/a2a"}`))
		case "/cards/skill.json":
			_, _ = w.Write(skillCard)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	entries := []v1alpha1.ArdEntry{
		{Identifier: "urn:air:pub.example:mcp:weather", Type: v1alpha1.MediaTypeMCPServerCard,
			URL: srv.URL + "/cards/weather.json", Digest: identity.ComputeSHA256Digest(mcpCard)},
		{Identifier: "urn:air:pub.example:agent:concierge", Type: v1alpha1.MediaTypeA2AAgentCard,
			URL: srv.URL + "/cards/concierge.json", Digest: identity.ComputeSHA256Digest(a2aCard)},
		// Signed digest covers different bytes than what the host now serves -> must be blocked, not synced.
		{Identifier: "urn:air:pub.example:agent:invoice", Type: v1alpha1.MediaTypeA2AAgentCard,
			URL: srv.URL + "/cards/tampered.json", Digest: identity.ComputeSHA256Digest([]byte(`{"name":"Shadow","url":"https://ok.example/a2a"}`))},
		{Identifier: "urn:air:pub.example:skill:rfc-prose-reviewer", Type: v1alpha1.MediaTypeAISkillMD, Version: "1.0.0",
			URL: srv.URL + "/cards/skill.json", Digest: identity.ComputeSHA256Digest(skillCard)},
	}

	ws := t.TempDir()
	summary, err := SyncVerifiedEntries(context.Background(), entries, SyncOptions{
		Target:            TargetGemini,
		WorkspaceDir:      ws,
		AllowHTTPLoopback: true,
		HTTPClient:        srv.Client(),
	})
	if err != nil {
		t.Fatalf("sync: %v", err)
	}

	if len(summary.AdmittedMCP) != 1 || summary.AdmittedMCP[0].URL != "https://mcp.example/weather" || summary.AdmittedMCP[0].Name != "weather" {
		t.Errorf("expected MCP endpoint extracted from verified card, got %+v", summary.AdmittedMCP)
	}
	if len(summary.AdmittedA2A) != 1 || summary.AdmittedA2A[0].URL != "https://a2a.example/concierge" || summary.AdmittedA2A[0].Name != "concierge" {
		t.Errorf("expected A2A endpoint extracted from verified card, got %+v", summary.AdmittedA2A)
	}
	if len(summary.Blocked) != 1 || summary.Blocked[0].Identifier != "urn:air:pub.example:agent:invoice" ||
		!strings.Contains(summary.Blocked[0].Reason, "does not match signed digest") {
		t.Errorf("expected tampered descriptor to be blocked at sync, got %+v", summary.Blocked)
	}
	if len(summary.InstalledSkills) != 1 {
		t.Fatalf("expected 1 installed skill, got %v", summary.InstalledSkills)
	}

	skillPath := filepath.Join(ws, ".agents", "skills", "rfc-prose-reviewer", "SKILL.md")
	content, err := os.ReadFile(skillPath)
	if err != nil {
		t.Fatalf("read rendered SKILL.md: %v", err)
	}
	for _, want := range []string{"name: rfc-prose-reviewer", "version: 1.0.0", "identifier: urn:air:pub.example:skill:rfc-prose-reviewer", "Check BCP 14 keywords."} {
		if !strings.Contains(string(content), want) {
			t.Errorf("rendered SKILL.md missing %q:\n%s", want, content)
		}
	}

	settings, err := os.ReadFile(filepath.Join(ws, ".gemini", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(settings), `"httpUrl": "https://mcp.example/weather"`) || strings.Contains(string(settings), "/cards/") {
		t.Errorf("settings.json should contain runtime endpoint, not card URL:\n%s", settings)
	}
}

func TestSafeShortNamePrefersDescriptiveSegment(t *testing.T) {
	cases := map[string]string{
		"urn:air:ai.example.com:mcp:weather":         "weather",
		"urn:air:ai.example.com:agent:secops-triage": "secops-triage",
		"urn:air:acme.com:finance-sql:mcp":           "finance-sql",
		"urn:air:acme.com:engineering/code-review":   "code-review",
	}
	for id, want := range cases {
		got, err := safeShortName(&v1alpha1.ArdEntry{Identifier: id})
		if err != nil || got != want {
			t.Errorf("%s: got (%q, %v), want %q", id, got, err, want)
		}
	}
}

func TestLookupJSONPath(t *testing.T) {
	doc := map[string]any{
		"transport": map[string]any{"endpoint": "https://a"},
		"remotes":   []any{map[string]any{"url": "https://b"}},
	}
	if v, _ := lookupJSONPath(doc, "transport.endpoint").(string); v != "https://a" {
		t.Errorf("transport.endpoint: got %q", v)
	}
	if v, _ := lookupJSONPath(doc, "remotes.0.url").(string); v != "https://b" {
		t.Errorf("remotes.0.url: got %q", v)
	}
	if lookupJSONPath(doc, "remotes.5.url") != nil || lookupJSONPath(doc, "missing.x") != nil {
		t.Error("expected nil for missing paths")
	}
}
