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

// Package axprovider implements the registry resolution adapter for `google/ax`
// (`pkg/apis/v1alpha1/ax.proto` & `internal/workspace/setup.go`), wiring the previously
// unimplemented `Workspace.spec.mcp.registries` and `Workspace.spec.skills.registries`
// hooks to the ARD Registry and TrustManifest Policy Verifier.
package axprovider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/google-agentic-trust/trusted-discovery/api/v1alpha1"
	"github.com/google-agentic-trust/trusted-discovery/pkg/identity"
)

const defaultSkillsSubdir = ".skills"

var safeSkillNameRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// RegistryQuery mirrors `google/ax` `RegistryConfig` in `pkg/apis/v1alpha1/ax.proto`.
type RegistryQuery struct {
	Provider string `json:"provider" yaml:"provider"`
	Project  string `json:"project,omitempty" yaml:"project,omitempty"`
	Endpoint string `json:"endpoint,omitempty" yaml:"endpoint,omitempty"`
	Query    string `json:"query" yaml:"query"`
}

// MCPServerBinding mirrors `google/ax` static & resolved MCP server entries.
type MCPServerBinding struct {
	Name       string `json:"name" yaml:"name"`
	URL        string `json:"url" yaml:"url"`
	Identifier string `json:"identifier,omitempty" yaml:"identifier,omitempty"`
}

// MCPConfig mirrors `Workspace.spec.mcp` in `google/ax`.
type MCPConfig struct {
	Servers    []MCPServerBinding `json:"servers,omitempty" yaml:"servers,omitempty"`
	Registries []RegistryQuery    `json:"registries,omitempty" yaml:"registries,omitempty"`
}

// A2AAgentBinding represents a resolved & verified remote A2A peer agent endpoint for an `ax` Workspace.
type A2AAgentBinding struct {
	Name       string `json:"name" yaml:"name"`
	URL        string `json:"url" yaml:"url"`
	Identifier string `json:"identifier,omitempty" yaml:"identifier,omitempty"`
}

// A2AConfig defines remote A2A peer agent discovery queries for an `ax` Workspace.
type A2AConfig struct {
	Agents     []A2AAgentBinding `json:"agents,omitempty" yaml:"agents,omitempty"`
	Registries []RegistryQuery   `json:"registries,omitempty" yaml:"registries,omitempty"`
}

// SkillsConfig mirrors `Workspace.spec.skills` in `google/ax`.
type SkillsConfig struct {
	Path       string          `json:"path,omitempty" yaml:"path,omitempty"`
	Registries []RegistryQuery `json:"registries,omitempty" yaml:"registries,omitempty"`
}

// WorkspaceSetupResult captures the verified MCP servers, A2A agents, and materialized skill paths
// produced for a `google/ax` Workspace.
type WorkspaceSetupResult struct {
	MCPServers    []MCPServerBinding
	A2AAgents     []A2AAgentBinding
	SkillsDir     string
	InstalledURNs []string
}

// Provider resolves `google/ax` MCP, A2A, and Skill registry queries against an ARD Registry
// and verifies each candidate using the TrustManifest Verifier.
type Provider struct {
	DefaultRegistryURL string
	HTTPClient         *http.Client
	Verifier           *identity.Verifier
	TrustPolicy        *v1alpha1.AgentTrustPolicySpec
}

// NewProvider creates a new `google/ax` ARD registry provider.
func NewProvider(defaultRegistryURL string, verifier *identity.Verifier, policy *v1alpha1.AgentTrustPolicySpec) *Provider {
	return &Provider{
		DefaultRegistryURL: strings.TrimRight(defaultRegistryURL, "/"),
		HTTPClient:         &http.Client{Timeout: 10 * time.Second},
		Verifier:           verifier,
		TrustPolicy:        policy,
	}
}

// ResolveMCP combines static `mcp.servers` with dynamically discovered and policy-verified
// MCP servers from `mcp.registries`.
func (p *Provider) ResolveMCP(ctx context.Context, mcpCfg *MCPConfig) ([]MCPServerBinding, error) {
	if mcpCfg == nil {
		return nil, nil
	}
	seen := make(map[string]bool)
	var out []MCPServerBinding
	for _, s := range mcpCfg.Servers {
		seen[s.URL] = true
		out = append(out, s)
	}

	for _, reg := range mcpCfg.Registries {
		if strings.TrimSpace(reg.Query) == "" {
			continue
		}
		items, err := p.searchARD(ctx, reg, []string{v1alpha1.MediaTypeMCPServerCard})
		if err != nil {
			return nil, fmt.Errorf("resolve mcp registry query %q: %w", reg.Query, err)
		}
		for _, item := range items {
			if p.Verifier != nil && p.TrustPolicy != nil {
				if _, err := p.Verifier.VerifyEntry(ctx, &item.ArdEntry, p.TrustPolicy); err != nil {
					continue // Skip unverified candidates (fail-close)
				}
			}
			if item.URL == "" || seen[item.URL] {
				continue
			}
			seen[item.URL] = true
			name := item.ResolveDisplayName()
			if parsed, err := v1alpha1.ParseURN(item.Identifier); err == nil {
				name = parsed.ShortName()
			}
			out = append(out, MCPServerBinding{
				Name:       name,
				URL:        item.URL,
				Identifier: item.Identifier,
			})
		}
	}
	return out, nil
}

// ResolveA2A discovers and policy-verifies remote A2A peer agents (`application/a2a-agent-card+json`)
// from `a2a.registries` against the client/workspace AgentTrustPolicySpec.
func (p *Provider) ResolveA2A(ctx context.Context, a2aCfg *A2AConfig) ([]A2AAgentBinding, error) {
	if a2aCfg == nil {
		return nil, nil
	}
	seen := make(map[string]bool)
	var out []A2AAgentBinding
	for _, a := range a2aCfg.Agents {
		seen[a.URL] = true
		out = append(out, a)
	}

	a2aTypes := []string{
		v1alpha1.MediaTypeA2AAgentCard,
		v1alpha1.MediaTypeAgentCard,
	}

	for _, reg := range a2aCfg.Registries {
		if strings.TrimSpace(reg.Query) == "" {
			continue
		}
		items, err := p.searchARD(ctx, reg, a2aTypes)
		if err != nil {
			return nil, fmt.Errorf("resolve a2a registry query %q: %w", reg.Query, err)
		}
		for _, item := range items {
			if p.Verifier != nil && p.TrustPolicy != nil {
				if _, err := p.Verifier.VerifyEntry(ctx, &item.ArdEntry, p.TrustPolicy); err != nil {
					continue // Skip unverified or tampered A2A agents (fail-close)
				}
			}
			if item.URL == "" || seen[item.URL] {
				continue
			}
			seen[item.URL] = true
			name := item.ResolveDisplayName()
			if parsed, err := v1alpha1.ParseURN(item.Identifier); err == nil {
				name = parsed.ShortName()
			}
			out = append(out, A2AAgentBinding{
				Name:       name,
				URL:        item.URL,
				Identifier: item.Identifier,
			})
		}
	}
	return out, nil
}

// SetupSkills implements the missing `skills.GetRegistries()` logic in `google/ax/internal/workspace/setup.go`,
// querying the ARD Registry, verifying each skill entry against the trust policy, and writing verified skill
// descriptors safely inside the workspace skills directory with strict path-traversal guards.
func (p *Provider) SetupSkills(ctx context.Context, wsPath string, skills *SkillsConfig) (string, []string, error) {
	if skills == nil || (skills.Path == "" && len(skills.Registries) == 0) {
		return "", nil, nil
	}
	absWS, err := filepath.Abs(wsPath)
	if err != nil {
		return "", nil, fmt.Errorf("resolve workspace path: %w", err)
	}
	absWS = filepath.Clean(absWS)

	target := skills.Path
	if target == "" {
		target = filepath.Join(absWS, defaultSkillsSubdir)
	} else if !filepath.IsAbs(target) {
		target = filepath.Join(absWS, target)
	}
	target = filepath.Clean(target)

	// Enforce strict workspace directory boundary with trailing separator check
	wsPrefix := absWS + string(filepath.Separator)
	if target != absWS && !strings.HasPrefix(target, wsPrefix) {
		return "", nil, fmt.Errorf("security error: skills target path %q escapes workspace boundary %q", target, absWS)
	}

	if err := os.MkdirAll(target, 0o750); err != nil {
		return "", nil, err
	}

	skillTypes := []string{
		v1alpha1.MediaTypeAgentSkillsMD,
		v1alpha1.MediaTypeAgentSkillsJSON,
		v1alpha1.MediaTypeAgentSkillsZIP,
	}

	var installed []string
	targetPrefix := target + string(filepath.Separator)

	for _, reg := range skills.Registries {
		if strings.TrimSpace(reg.Query) == "" {
			continue
		}
		items, err := p.searchARD(ctx, reg, skillTypes)
		if err != nil {
			return "", nil, fmt.Errorf("resolve skills registry query %q: %w", reg.Query, err)
		}
		for _, item := range items {
			if p.Verifier != nil && p.TrustPolicy != nil {
				if _, err := p.Verifier.VerifyEntry(ctx, &item.ArdEntry, p.TrustPolicy); err != nil {
					continue // Skip unverified skills (fail-close)
				}
			}
			parsedURN, err := v1alpha1.ParseURN(item.Identifier)
			if err != nil {
				continue
			}
			// Sanitize skill directory name using ShortName and strict allow-list regex
			safeName := filepath.Base(parsedURN.ShortName())
			if !safeSkillNameRegex.MatchString(safeName) {
				continue
			}
			skillDir := filepath.Clean(filepath.Join(target, safeName))
			if !strings.HasPrefix(skillDir, targetPrefix) {
				return "", nil, errors.New("security error: skill directory path traversal blocked")
			}
			if err := os.MkdirAll(skillDir, 0o750); err != nil {
				return "", nil, err
			}
			skillFile := filepath.Clean(filepath.Join(skillDir, "SKILL.md"))
			if !strings.HasPrefix(skillFile, skillDir+string(filepath.Separator)) {
				return "", nil, errors.New("security error: skill file path traversal blocked")
			}
			content := fmt.Sprintf("---\nname: %s\nidentifier: %s\nsource_url: %s\n---\n\n# %s\n\n%s\n",
				safeName, item.Identifier, item.URL, item.ResolveDisplayName(), item.Description)
			if err := os.WriteFile(skillFile, []byte(content), 0o600); err != nil {
				return "", nil, err
			}
			installed = append(installed, item.Identifier)
		}
	}

	return target, installed, nil
}

func (p *Provider) searchARD(ctx context.Context, reg RegistryQuery, mediaTypes []string) ([]v1alpha1.SearchResultItem, error) {
	baseURL := strings.TrimRight(reg.Endpoint, "/")
	if baseURL == "" {
		baseURL = p.DefaultRegistryURL
	}
	if baseURL == "" {
		return nil, errors.New("no ARD registry endpoint configured")
	}

	sReq := v1alpha1.SearchRequest{
		Query: v1alpha1.QueryModel{
			Text: reg.Query,
			Filter: map[string]any{
				"type": mediaTypes,
			},
		},
		Federation: v1alpha1.FederationAuto,
		PageSize:   10,
	}
	body, err := json.Marshal(sReq)
	if err != nil {
		return nil, err
	}
	client := p.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/search", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ARD registry returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1*1024*1024))
	if err != nil {
		return nil, err
	}
	var sResp v1alpha1.SearchResponse
	if err := json.Unmarshal(raw, &sResp); err != nil {
		return nil, err
	}
	return sResp.Results, nil
}
