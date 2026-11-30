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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/google-agentic-trust/trusted-discovery/api/v1alpha1"
	"github.com/google-agentic-trust/trusted-discovery/pkg/axprovider"
	"github.com/google-agentic-trust/trusted-discovery/pkg/identity"
	"github.com/google-agentic-trust/trusted-discovery/pkg/policy"
)

var safeResourceNameRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// Supported client sync targets.
const (
	TargetGemini  = "gemini"
	TargetClaude  = "claude"
	TargetMCPJSON = "mcp-json"
	TargetAX      = "ax"
	TargetK8s     = "k8s"
)

// DefaultClientTrustPolicy returns a fail-closed baseline client policy requiring
// cryptographic JWS signature verification and ARD §4.5.1 publisher authority binding.
func DefaultClientTrustPolicy() *v1alpha1.AgentTrustPolicySpec {
	return &v1alpha1.AgentTrustPolicySpec{
		TargetAtespace:          "default",
		RequireSignedManifest:   true,
		RequirePublisherBinding: true,
	}
}

// LoadPolicySpec loads either an `AgentTrustPolicy` CRD JSON file (with `.spec`) or a raw
// `AgentTrustPolicySpec` JSON file from disk. When `path` is empty, returns `DefaultClientTrustPolicy()`.
func LoadPolicySpec(path string) (*v1alpha1.AgentTrustPolicySpec, error) {
	if strings.TrimSpace(path) == "" {
		return DefaultClientTrustPolicy(), nil
	}
	cleanPath := filepath.Clean(path)
	raw, err := os.ReadFile(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("read policy file %q: %w", cleanPath, err)
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("parse policy JSON %q: %w", cleanPath, err)
	}
	if _, hasSpec := probe["spec"]; hasSpec {
		var crd v1alpha1.AgentTrustPolicy
		if err := json.Unmarshal(raw, &crd); err != nil {
			return nil, fmt.Errorf("parse AgentTrustPolicy %q: %w", cleanPath, err)
		}
		return &crd.Spec, nil
	}
	var spec v1alpha1.AgentTrustPolicySpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		return nil, fmt.Errorf("parse AgentTrustPolicySpec %q: %w", cleanPath, err)
	}
	return &spec, nil
}

// EvaluatedEntry records the client-side verification verdict for a discovered ArdEntry.
type EvaluatedEntry struct {
	Entry    v1alpha1.ArdEntry            `json:"entry"`
	Admitted bool                         `json:"admitted"`
	Result   *identity.VerificationResult `json:"result,omitempty"`
	Reason   string                       `json:"reason,omitempty"`
}

// EvaluateEntries verifies every candidate entry against `policySpec` (fail-closed).
func EvaluateEntries(
	ctx context.Context,
	entries []v1alpha1.ArdEntry,
	verifier *identity.Verifier,
	policySpec *v1alpha1.AgentTrustPolicySpec,
) []EvaluatedEntry {
	if policySpec == nil {
		policySpec = DefaultClientTrustPolicy()
	}
	out := make([]EvaluatedEntry, 0, len(entries))
	for _, entry := range entries {
		eCopy := entry
		res, err := verifier.VerifyEntry(ctx, &eCopy, policySpec)
		if err != nil {
			out = append(out, EvaluatedEntry{
				Entry:    eCopy,
				Admitted: false,
				Reason:   err.Error(),
			})
			continue
		}
		out = append(out, EvaluatedEntry{
			Entry:    eCopy,
			Admitted: true,
			Result:   res,
		})
	}
	return out
}

// SyncOptions configures how verified resources are materialized into a local client workspace.
type SyncOptions struct {
	Target            string
	WorkspaceDir      string
	ConfigPath        string
	DryRun            bool
	AllowHTTPLoopback bool
	HTTPClient        *http.Client
	Atespace          string
}

// SyncSummary reports the verified MCP servers, A2A agents, skills, and config files synced.
type SyncSummary struct {
	Target          string                        `json:"target"`
	ConfigFile      string                        `json:"configFile,omitempty"`
	SkillsDir       string                        `json:"skillsDir,omitempty"`
	AdmittedMCP     []axprovider.MCPServerBinding `json:"admittedMcp,omitempty"`
	AdmittedA2A     []axprovider.A2AAgentBinding  `json:"admittedA2a,omitempty"`
	InstalledSkills []string                      `json:"installedSkills,omitempty"`
	Blocked         []BlockedResource             `json:"blocked,omitempty"`
	RenderedConfig  json.RawMessage               `json:"renderedConfig,omitempty"`
	DryRun          bool                          `json:"dryRun"`
}

// BlockedResource records a policy-admitted entry that was still refused at sync time because its
// hosted descriptor bytes no longer match the signed digest (or its endpoint failed safety checks).
type BlockedResource struct {
	Identifier string `json:"identifier"`
	Reason     string `json:"reason"`
}

// SyncVerifiedEntries connects cryptographically verified MCP servers, A2A agents, and `SKILL.md`
// bundles to the target local agent client (`gemini`, `claude`, `mcp-json`, `ax`, or `k8s`).
func SyncVerifiedEntries(
	ctx context.Context,
	admitted []v1alpha1.ArdEntry,
	opts SyncOptions,
) (*SyncSummary, error) {
	wsDir := strings.TrimSpace(opts.WorkspaceDir)
	if wsDir == "" {
		wsDir = "."
	}
	absWS, err := filepath.Abs(filepath.Clean(wsDir))
	if err != nil {
		return nil, fmt.Errorf("resolve workspace directory: %w", err)
	}

	target := strings.ToLower(strings.TrimSpace(opts.Target))
	if target == "" {
		target = TargetGemini
	}
	switch target {
	case TargetGemini, TargetClaude, TargetMCPJSON, TargetAX, TargetK8s:
	default:
		return nil, fmt.Errorf("unsupported --target %q (expected gemini, claude, mcp-json, ax, or k8s)", opts.Target)
	}

	var mcpBindings []axprovider.MCPServerBinding
	var a2aBindings []axprovider.A2AAgentBinding
	var skillEntries []v1alpha1.ArdEntry
	var blocked []BlockedResource
	seenNames := make(map[string]bool)

	for _, e := range admitted {
		shortName, err := safeShortName(&e)
		if err != nil {
			return nil, err
		}
		switch e.Type {
		case v1alpha1.MediaTypeMCPServerCard:
			if err := ValidateEndpointURL(e.URL, opts.AllowHTTPLoopback); err != nil {
				return nil, fmt.Errorf("rejected unsafe MCP URL on %q: %w", e.Identifier, err)
			}
			endpoint, err := resolveRuntimeEndpoint(ctx, &e, opts, mcpEndpointPaths)
			if err != nil {
				blocked = append(blocked, BlockedResource{Identifier: e.Identifier, Reason: err.Error()})
				continue
			}
			uniqueName := deduplicateName(shortName, e.Identifier, seenNames)
			mcpBindings = append(mcpBindings, axprovider.MCPServerBinding{
				Name:       uniqueName,
				URL:        endpoint,
				Identifier: e.Identifier,
			})
		case v1alpha1.MediaTypeA2AAgentCard, v1alpha1.MediaTypeAgentCard:
			if err := ValidateEndpointURL(e.URL, opts.AllowHTTPLoopback); err != nil {
				return nil, fmt.Errorf("rejected unsafe A2A URL on %q: %w", e.Identifier, err)
			}
			endpoint, err := resolveRuntimeEndpoint(ctx, &e, opts, a2aEndpointPaths)
			if err != nil {
				blocked = append(blocked, BlockedResource{Identifier: e.Identifier, Reason: err.Error()})
				continue
			}
			uniqueName := deduplicateName(shortName, e.Identifier, seenNames)
			a2aBindings = append(a2aBindings, axprovider.A2AAgentBinding{
				Name:       uniqueName,
				URL:        endpoint,
				Identifier: e.Identifier,
			})
		case v1alpha1.MediaTypeAgentSkillsMD, v1alpha1.MediaTypeAgentSkillsJSON, v1alpha1.MediaTypeAISkillMD:
			skillEntries = append(skillEntries, e)
		}
	}

	summary := &SyncSummary{
		Target:      target,
		AdmittedMCP: mcpBindings,
		AdmittedA2A: a2aBindings,
		Blocked:     blocked,
		DryRun:      opts.DryRun,
	}

	switch target {
	case TargetGemini:
		cfgPath, err := resolveConfigPath(absWS, opts.ConfigPath, filepath.Join(".gemini", "settings.json"))
		if err != nil {
			return nil, err
		}
		skillsRoot, err := SafeBoundaryJoin(absWS, ".agents", "skills")
		if err != nil {
			return nil, err
		}
		rendered, err := mergeMCPServersJSONFile(cfgPath, mcpBindings, true, opts.DryRun)
		if err != nil {
			return nil, err
		}
		installed, err := materializeVerifiedSkills(ctx, skillsRoot, skillEntries, opts)
		if err != nil {
			return nil, err
		}
		summary.ConfigFile = cfgPath
		summary.SkillsDir = skillsRoot
		summary.InstalledSkills = installed
		summary.RenderedConfig = rendered
		return summary, nil

	case TargetClaude, TargetMCPJSON:
		cfgPath, err := resolveConfigPath(absWS, opts.ConfigPath, ".mcp.json")
		if err != nil {
			return nil, err
		}
		skillsRel := filepath.Join(".agents", "skills")
		if target == TargetClaude {
			skillsRel = filepath.Join(".claude", "skills")
		}
		skillsRoot, err := SafeBoundaryJoin(absWS, skillsRel)
		if err != nil {
			return nil, err
		}
		rendered, err := mergeMCPServersJSONFile(cfgPath, mcpBindings, false, opts.DryRun)
		if err != nil {
			return nil, err
		}
		installed, err := materializeVerifiedSkills(ctx, skillsRoot, skillEntries, opts)
		if err != nil {
			return nil, err
		}
		summary.ConfigFile = cfgPath
		summary.SkillsDir = skillsRoot
		summary.InstalledSkills = installed
		summary.RenderedConfig = rendered
		return summary, nil

	case TargetAX:
		cfgPath, err := resolveConfigPath(absWS, opts.ConfigPath, "ax-workspace-resources.json")
		if err != nil {
			return nil, err
		}
		skillsRoot, err := SafeBoundaryJoin(absWS, ".skills")
		if err != nil {
			return nil, err
		}
		installed, err := materializeVerifiedSkills(ctx, skillsRoot, skillEntries, opts)
		if err != nil {
			return nil, err
		}
		axDoc := map[string]any{
			"mcp": map[string]any{
				"servers": mcpBindings,
			},
			"a2a": map[string]any{
				"agents": a2aBindings,
			},
			"skills": map[string]any{
				"path":          ".skills",
				"installedUrns": installed,
			},
		}
		rendered, err := json.MarshalIndent(axDoc, "", "  ")
		if err != nil {
			return nil, err
		}
		if !opts.DryRun {
			if err := AtomicWriteFile(cfgPath, append(rendered, '\n'), 0o600); err != nil {
				return nil, err
			}
		}
		summary.ConfigFile = cfgPath
		summary.SkillsDir = skillsRoot
		summary.InstalledSkills = installed
		summary.RenderedConfig = rendered
		return summary, nil

	case TargetK8s:
		cfgPath, err := resolveConfigPath(absWS, opts.ConfigPath, "substrate-egress-policy.json")
		if err != nil {
			return nil, err
		}
		atespace := strings.TrimSpace(opts.Atespace)
		if atespace == "" {
			atespace = "default"
		}
		var rules []v1alpha1.SubstrateEgressRule
		egressCfg := &v1alpha1.SubstrateEgressConfig{EnableActorJWTInjection: true}
		for _, e := range admitted {
			if strings.TrimSpace(e.URL) == "" {
				continue
			}
			resSpec := v1alpha1.AgentResourceSpec{
				InjectActorJWT: true,
				Entry:          e,
			}
			rule, err := policy.BuildEgressRule(&resSpec, egressCfg)
			if err != nil {
				return nil, fmt.Errorf("build egress rule for %q: %w", e.Identifier, err)
			}
			rules = append(rules, *rule)
		}
		egressCRD := policy.BuildSubstrateEgressPolicy("verified-egress-"+atespace, atespace, nil, rules)
		rendered, err := json.MarshalIndent(egressCRD, "", "  ")
		if err != nil {
			return nil, err
		}
		if !opts.DryRun {
			if err := AtomicWriteFile(cfgPath, append(rendered, '\n'), 0o600); err != nil {
				return nil, err
			}
		}
		summary.ConfigFile = cfgPath
		summary.RenderedConfig = rendered
		return summary, nil
	}

	return summary, nil
}

// ValidateEndpointURL enforces strict client connection hygiene on discovered URLs:
// HTTPS-only (unless loopback dev mode is explicitly enabled), no embedded credentials,
// and no control characters.
func ValidateEndpointURL(rawURL string, allowHTTPLoopback bool) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return errors.New("empty endpoint URL")
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return errors.New("URL contains whitespace or control characters")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return err
	}
	if u.User != nil {
		return errors.New("embedded userinfo credentials in URL are prohibited")
	}
	if allowHTTPLoopback && isLoopbackHost(u.Hostname()) && (strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")) {
		return nil
	}
	_, err = identity.ValidateSafeFetchURL(trimmed)
	return err
}

// SafeBoundaryJoin joins `relParts` onto `absBase` and strictly verifies that the resolved
// path stays inside `absBase` (using a trailing separator check to prevent partial-prefix bypasses).
func SafeBoundaryJoin(absBase string, relParts ...string) (string, error) {
	baseClean, err := filepath.Abs(filepath.Clean(absBase))
	if err != nil {
		return "", err
	}
	elems := append([]string{baseClean}, relParts...)
	joined := filepath.Clean(filepath.Join(elems...))
	if joined == baseClean {
		return "", errors.New("target path must not equal workspace root itself")
	}
	prefix := baseClean + string(filepath.Separator)
	if !strings.HasPrefix(joined, prefix) {
		return "", fmt.Errorf("path traversal blocked: %q escapes boundary %q", joined, baseClean)
	}
	return joined, nil
}

func resolveConfigPath(absWS string, explicitConfigPath string, defaultRelPath string) (string, error) {
	if strings.TrimSpace(explicitConfigPath) == "" {
		return SafeBoundaryJoin(absWS, defaultRelPath)
	}
	cleanExplicit := filepath.Clean(explicitConfigPath)
	if filepath.IsAbs(cleanExplicit) {
		baseClean, err := filepath.Abs(filepath.Clean(absWS))
		if err != nil {
			return "", err
		}
		prefix := baseClean + string(filepath.Separator)
		if !strings.HasPrefix(cleanExplicit, prefix) {
			return "", fmt.Errorf("path traversal blocked: %q escapes boundary %q", cleanExplicit, baseClean)
		}
		return cleanExplicit, nil
	}
	return SafeBoundaryJoin(absWS, cleanExplicit)
}

func mergeMCPServersJSONFile(cfgPath string, bindings []axprovider.MCPServerBinding, geminiFormat bool, dryRun bool) (json.RawMessage, error) {
	root := make(map[string]any)
	if raw, err := os.ReadFile(cfgPath); err == nil && len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &root); err != nil {
			return nil, fmt.Errorf("parse existing config %q: %w", cfgPath, err)
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read existing config %q: %w", cfgPath, err)
	}

	mcpServers, ok := root["mcpServers"].(map[string]any)
	if !ok || mcpServers == nil {
		mcpServers = make(map[string]any)
	}

	sort.Slice(bindings, func(i, j int) bool {
		return bindings[i].Name < bindings[j].Name
	})
	for _, b := range bindings {
		if geminiFormat {
			mcpServers[b.Name] = map[string]any{
				"httpUrl": b.URL,
				"trust":   false,
			}
		} else {
			mcpServers[b.Name] = map[string]any{
				"type": "http",
				"url":  b.URL,
			}
		}
	}
	root["mcpServers"] = mcpServers

	rendered, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	if !dryRun {
		if err := AtomicWriteFile(cfgPath, append(rendered, '\n'), 0o600); err != nil {
			return nil, err
		}
	}
	return rendered, nil
}

// Candidate JSON paths (dot-separated) holding the runtime endpoint inside a descriptor card.
var (
	mcpEndpointPaths = []string{"transport.endpoint", "endpoint", "url", "remotes.0.url", "serverUrl"}
	a2aEndpointPaths = []string{"url", "endpoint"}
)

// resolveRuntimeEndpoint dereferences an entry whose `url` points at a JSON descriptor card
// (MCP server card / A2A agent card): the card bytes are fetched, bound to the signed
// `entry.digest` (raw SHA-256 or RFC 8785 JCS SHA-256), and the runtime endpoint is extracted.
// If the card cannot be fetched or carries no endpoint field, the entry URL itself is returned so
// callers keep today's behaviour for entries that already point directly at a runtime endpoint.
func resolveRuntimeEndpoint(ctx context.Context, entry *v1alpha1.ArdEntry, opts SyncOptions, paths []string) (string, error) {
	if strings.TrimSpace(entry.Digest) == "" {
		return entry.URL, nil
	}
	raw, err := fetchSourceBytes(ctx, entry.URL, FetchOptions{
		AllowHTTPLoopback: opts.AllowHTTPLoopback,
		HTTPClient:        opts.HTTPClient,
	})
	if err != nil {
		return entry.URL, nil // not a fetchable descriptor; treat URL as the endpoint
	}
	var card map[string]any
	if json.Unmarshal(raw, &card) != nil {
		return entry.URL, nil // not JSON; treat URL as the endpoint
	}
	if got := identity.ComputeSHA256Digest(raw); got != entry.Digest {
		jcsDigest, jerr := identity.ComputeInlineDataDigest(raw)
		if jerr != nil || jcsDigest != entry.Digest {
			return "", fmt.Errorf("descriptor at %s does not match signed digest %s (got %s)", entry.URL, entry.Digest, got)
		}
	}
	for _, p := range paths {
		if v, ok := lookupJSONPath(card, p).(string); ok && strings.TrimSpace(v) != "" {
			if err := ValidateEndpointURL(v, opts.AllowHTTPLoopback); err != nil {
				return "", fmt.Errorf("rejected unsafe runtime endpoint %q from verified descriptor: %w", v, err)
			}
			return v, nil
		}
	}
	return entry.URL, nil
}

// lookupJSONPath walks a dot-separated path through nested maps and arrays (numeric segments).
func lookupJSONPath(v any, path string) any {
	cur := v
	for _, seg := range strings.Split(path, ".") {
		switch node := cur.(type) {
		case map[string]any:
			cur = node[seg]
		case []any:
			idx := 0
			if _, err := fmt.Sscanf(seg, "%d", &idx); err != nil || idx < 0 || idx >= len(node) {
				return nil
			}
			cur = node[idx]
		default:
			return nil
		}
		if cur == nil {
			return nil
		}
	}
	return cur
}

func materializeVerifiedSkills(
	ctx context.Context,
	skillsRoot string,
	entries []v1alpha1.ArdEntry,
	opts SyncOptions,
) ([]string, error) {
	var installed []string
	for _, entry := range entries {
		shortName, err := safeShortName(&entry)
		if err != nil {
			return nil, err
		}
		content, err := extractVerifiedSkillBytes(ctx, &entry, opts)
		if err != nil {
			return nil, fmt.Errorf("skill %q: %w", entry.Identifier, err)
		}
		targetFile, err := SafeBoundaryJoin(skillsRoot, shortName, "SKILL.md")
		if err != nil {
			return nil, err
		}
		if !opts.DryRun {
			if err := AtomicWriteFile(targetFile, content, 0o644); err != nil {
				return nil, err
			}
		}
		installed = append(installed, entry.Identifier)
	}
	return installed, nil
}

func extractVerifiedSkillBytes(ctx context.Context, entry *v1alpha1.ArdEntry, opts SyncOptions) ([]byte, error) {
	if len(entry.Data) > 0 && string(entry.Data) != "null" {
		if entry.Digest != "" {
			computed, err := identity.ComputeInlineDataDigest(entry.Data)
			if err != nil {
				return nil, err
			}
			if computed != entry.Digest {
				return nil, fmt.Errorf("inline skill data digest %s does not match verified entry.digest %s", computed, entry.Digest)
			}
		}
		var strContent string
		if err := json.Unmarshal(entry.Data, &strContent); err == nil && strContent != "" {
			return []byte(strContent), nil
		}
		var obj map[string]any
		if err := json.Unmarshal(entry.Data, &obj); err == nil {
			for _, k := range []string{"skillMarkdown", "markdown", "content"} {
				if v, ok := obj[k].(string); ok && v != "" {
					return []byte(v), nil
				}
			}
		}
	}

	if strings.TrimSpace(entry.URL) == "" {
		return nil, errors.New("skill entry has neither inline skillMarkdown nor a remote URL")
	}
	if strings.TrimSpace(entry.Digest) == "" {
		return nil, errors.New("refusing to fetch remote SKILL.md without a signed entry.digest")
	}
	raw, err := fetchSourceBytes(ctx, entry.URL, FetchOptions{
		AllowHTTPLoopback: opts.AllowHTTPLoopback,
		HTTPClient:        opts.HTTPClient,
	})
	if err != nil {
		return nil, fmt.Errorf("fetch remote skill %q: %w", entry.URL, err)
	}
	actualDigest := identity.ComputeSHA256Digest(raw)
	if actualDigest != entry.Digest {
		return nil, fmt.Errorf("remote SKILL.md digest mismatch: computed %s, expected signed %s", actualDigest, entry.Digest)
	}
	return renderSkillMarkdown(entry, raw), nil
}

// renderSkillMarkdown converts a digest-verified JSON skill descriptor into a SKILL.md document
// (YAML front matter + instructions). Non-JSON payloads are returned unchanged.
func renderSkillMarkdown(entry *v1alpha1.ArdEntry, raw []byte) []byte {
	var obj map[string]any
	if json.Unmarshal(raw, &obj) != nil {
		return raw
	}
	body := ""
	for _, k := range []string{"skillMarkdown", "markdown", "content", "instructions", "description"} {
		if v, ok := obj[k].(string); ok && strings.TrimSpace(v) != "" {
			body = v
			break
		}
	}
	if body == "" {
		return raw
	}
	name, _ := obj["name"].(string)
	if name == "" {
		name = entry.ResolveDisplayName()
	}
	version, _ := obj["version"].(string)
	if version == "" {
		version = entry.Version
	}
	var b strings.Builder
	b.WriteString("---\n")
	b.WriteString("name: " + strings.ReplaceAll(name, "\n", " ") + "\n")
	if version != "" {
		b.WriteString("version: " + strings.ReplaceAll(version, "\n", " ") + "\n")
	}
	b.WriteString("identifier: " + entry.Identifier + "\n")
	b.WriteString("digest: " + entry.Digest + "\n")
	b.WriteString("---\n\n")
	b.WriteString(strings.TrimSpace(body))
	b.WriteString("\n")
	return []byte(b.String())
}

// genericURNNameTokens are resource-category words some publishers place in the `<name>` slot
// (`urn:air:<publisher>:mcp:weather`). For those identifiers the descriptive `<kind>` slot yields a
// far better local name ("weather") than the category token ("mcp"), and avoids collisions.
var genericURNNameTokens = map[string]bool{
	"mcp": true, "a2a": true, "agent": true, "skill": true, "skills": true, "api": true,
	"tool": true, "tools": true, "plugin": true, "registry": true, "model": true,
}

func safeShortName(entry *v1alpha1.ArdEntry) (string, error) {
	candidate := ""
	if parsed, err := v1alpha1.ParseURN(entry.Identifier); err == nil {
		candidate = parsed.ShortName()
		if parsed.Kind != "" && genericURNNameTokens[strings.ToLower(candidate)] {
			candidate = parsed.Kind
		}
	}
	if candidate == "" {
		candidate = entry.ResolveDisplayName()
	}
	candidate = strings.ReplaceAll(strings.TrimSpace(candidate), "/", "-")
	if !safeResourceNameRegex.MatchString(candidate) {
		return "", fmt.Errorf("unsafe resource short name %q derived from %q", candidate, entry.Identifier)
	}
	return candidate, nil
}

func deduplicateName(shortName string, identifier string, seen map[string]bool) string {
	if !seen[shortName] {
		seen[shortName] = true
		return shortName
	}
	if parsed, err := v1alpha1.ParseURN(identifier); err == nil {
		pubSlug := strings.ReplaceAll(parsed.Publisher, ".", "-")
		combined := pubSlug + "-" + shortName
		if len(combined) > 64 {
			combined = combined[:64]
		}
		if safeResourceNameRegex.MatchString(combined) && !seen[combined] {
			seen[combined] = true
			return combined
		}
	}
	return shortName
}

// AtomicWriteFile writes `data` to `targetPath` via a temporary sibling file and atomic rename.
func AtomicWriteFile(targetPath string, data []byte, perm os.FileMode) error {
	cleanTarget := filepath.Clean(targetPath)
	dir := filepath.Dir(cleanTarget)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create directory %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, cleanTarget); err != nil {
		return fmt.Errorf("rename temp file to %q: %w", cleanTarget, err)
	}
	cleanup = false
	return nil
}
