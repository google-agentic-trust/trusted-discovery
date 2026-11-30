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

// Command trusted-discovery is the client CLI for discovering, signing, verifying,
// and syncing trusted ARD and AI Catalog resources into local coding harnesses
// (Gemini CLI, Claude Code, .mcp.json clients, google/ax) and Kubernetes/Substrate.
package main

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google-agentic-trust/trusted-discovery/api/v1alpha1"
	"github.com/google-agentic-trust/trusted-discovery/pkg/client"
	"github.com/google-agentic-trust/trusted-discovery/pkg/identity"
)

type multiStringFlag []string

func (m *multiStringFlag) String() string {
	return strings.Join(*m, ",")
}

func (m *multiStringFlag) Set(val string) error {
	*m = append(*m, val)
	return nil
}

func main() {
	if len(os.Args) < 2 {
		printUsage(os.Stderr)
		os.Exit(2)
	}
	sub := strings.ToLower(strings.TrimSpace(os.Args[1]))
	if sub == "-h" || sub == "--help" || sub == "help" {
		printUsage(os.Stdout)
		return
	}

	ctx := context.Background()
	var err error
	switch sub {
	case "keygen":
		err = runKeygen(os.Args[2:])
	case "sign":
		err = runSign(os.Args[2:])
	case "verify":
		err = runVerify(ctx, os.Args[2:])
	case "discover":
		err = runDiscover(ctx, os.Args[2:])
	case "sync":
		err = runSync(ctx, os.Args[2:])
	default:
		printUsage(os.Stderr)
		err = fmt.Errorf("unknown subcommand %q", sub)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage(w *os.File) {
	fmt.Fprintf(w, `trusted-discovery: Sign, verify, discover, and sync trusted ARD & AI Catalog resources

Usage:
  trusted-discovery <command> [flags]

Commands:
  keygen    Generate an ECDSA P-256 signing keypair and W3C /.well-known/did.json document
  sign      Sign publisher or 3rd-party evaluator TrustManifests on an ARD / AI Catalog file
  verify    Verify remote or local ARD / AI Catalog sources against an AgentTrustPolicy
  discover  Search and filter verified MCP servers, A2A agents, and skills across sources
  sync      Verify and wire trusted resources into Gemini CLI, Claude Code, .mcp.json, ax, or K8s

Examples:
  # 1. Generate publisher signing keys and /.well-known/did.json
  trusted-discovery keygen --did did:web:acme.com --key-id release-2026 --out-dir ./keys

  # 2. Sign an ARD / AI Catalog document
  trusted-discovery sign --catalog ard.json --key ./keys/private-key.pem --did did:web:acme.com --key-id release-2026 --out ard.signed.json

  # 3. Verify a catalog + detached security evaluator overlay against client policy
  trusted-discovery verify --source https://acme.com/.well-known/ard.json --source ./secops-overlay.json --policy examples/demo/trust-policy.json

  # 4. Sync verified MCP servers and SKILL.md bundles directly into Gemini CLI or Claude Code
  trusted-discovery sync --source https://acme.com/.well-known/ard.json --policy examples/demo/trust-policy.json --target gemini --workspace .
`)
}

func normalizeKeyID(did string, keyID string) string {
	keyID = strings.TrimSpace(keyID)
	if keyID == "" {
		keyID = "key-1"
	}
	if strings.HasPrefix(keyID, did+"#") {
		return keyID
	}
	return did + "#" + strings.TrimPrefix(keyID, "#")
}

func runKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	did := fs.String("did", "", "Signer W3C did:web identifier (e.g., did:web:acme.com)")
	keyID := fs.String("key-id", "key-1", "Key fragment identifier in did.json")
	outDir := fs.String("out-dir", ".", "Output directory for private-key.pem and did.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	signerDID := strings.TrimSpace(*did)
	if signerDID == "" {
		return errors.New("--did is required (e.g., --did did:web:acme.com)")
	}
	didURL, err := identity.DIDWebURL(signerDID)
	if err != nil {
		return err
	}
	fullKid := normalizeKeyID(signerDID, *keyID)

	priv, err := client.GenerateP256KeyPair()
	if err != nil {
		return err
	}
	doc, err := identity.ExportDIDDocument(signerDID, map[string]*ecdsa.PublicKey{
		fullKid: &priv.PublicKey,
	})
	if err != nil {
		return err
	}
	docBytes, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}

	absOut, err := filepath.Abs(filepath.Clean(*outDir))
	if err != nil {
		return err
	}
	keyPath := filepath.Join(absOut, "private-key.pem")
	didPath := filepath.Join(absOut, "did.json")

	if err := client.WritePrivateKeyPEM(keyPath, priv); err != nil {
		return err
	}
	if err := client.AtomicWriteFile(didPath, append(docBytes, '\n'), 0o644); err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "Generated P-256 keypair for %s (%s)\n", signerDID, fullKid)
	fmt.Fprintf(os.Stderr, "  Private key (0600) : %s\n", keyPath)
	fmt.Fprintf(os.Stderr, "  W3C DID Document   : %s\n", didPath)
	fmt.Fprintf(os.Stderr, "  Publish at HTTPS   : %s (or pass --did-doc %s=%s for offline verification)\n", didURL, signerDID, didPath)
	return nil
}

func runSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	catalogPath := fs.String("catalog", "", "Path to input ARD or AI Catalog JSON file")
	keyPath := fs.String("key", "", "Path to ECDSA P-256 PEM private key")
	did := fs.String("did", "", "Signer identity (e.g., did:web:acme.com or did:web:eval.trust.example.org)")
	keyID := fs.String("key-id", "key-1", "Key fragment identifier")
	entryFilter := fs.String("entry", "", "Optional specific urn:air identifier to sign (default: all entries)")
	evalScore := fs.Float64("eval-score", 0, "Optional 5-pillar EvaluationReportCard overall score (0-100)")
	trustScore := fs.Float64("trust-score", 0, "Optional runtime/behavioral trust score (0.0-1.0)")
	verdict := fs.String("verdict", "", "Optional runtime evaluation verdict (e.g., APPROVED)")
	expires := fs.String("expires", "", "Optional signature validity duration (e.g., 168h)")
	overlayOnly := fs.Bool("overlay-only", false, "Emit a detached TrustManifest overlay catalog for 3rd-party/SecOps signing")
	outPath := fs.String("out", "", "Output file path (default: stdout)")
	var attestFlags multiStringFlag
	fs.Var(&attestFlags, "attestation", "Repeatable TYPE=URI attestation claim (e.g., SLSA-v1.0=https://...)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if strings.TrimSpace(*catalogPath) == "" || strings.TrimSpace(*keyPath) == "" || strings.TrimSpace(*did) == "" {
		return errors.New("--catalog, --key, and --did are required")
	}
	signerDID := strings.TrimSpace(*did)
	if _, err := identity.DIDWebURL(signerDID); err != nil {
		return err
	}
	fullKid := normalizeKeyID(signerDID, *keyID)

	priv, err := client.LoadPrivateKeyPEM(*keyPath)
	if err != nil {
		return err
	}

	rawCatalog, err := os.ReadFile(filepath.Clean(*catalogPath))
	if err != nil {
		return fmt.Errorf("read catalog %q: %w", *catalogPath, err)
	}
	var manifest v1alpha1.ArdManifest
	if err := json.Unmarshal(rawCatalog, &manifest); err != nil || len(manifest.Entries) == 0 {
		entries, parseErr := client.ParseCatalogPayload(rawCatalog)
		if parseErr != nil {
			return fmt.Errorf("parse catalog %q: %w", *catalogPath, parseErr)
		}
		manifest = v1alpha1.ArdManifest{
			SpecVersion: "0.9.0",
			Entries:     entries,
		}
	}
	if manifest.SpecVersion == "" {
		manifest.SpecVersion = "0.9.0"
	}

	var attestations []v1alpha1.Attestation
	for _, rawAtt := range attestFlags {
		idx := strings.IndexByte(rawAtt, '=')
		if idx <= 0 || idx == len(rawAtt)-1 {
			return fmt.Errorf("invalid --attestation %q: expected TYPE=URI", rawAtt)
		}
		attestations = append(attestations, v1alpha1.Attestation{
			Type: strings.TrimSpace(rawAtt[:idx]),
			URI:  strings.TrimSpace(rawAtt[idx+1:]),
		})
	}

	now := time.Now().UTC().Truncate(time.Second)
	var expPtr *time.Time
	expStr := strings.TrimSpace(*expires)
	if expStr == "" && (*trustScore > 0 || strings.TrimSpace(*verdict) != "") {
		expStr = "168h"
	}
	if expStr != "" {
		dur, err := time.ParseDuration(expStr)
		if err != nil {
			return fmt.Errorf("invalid --expires duration %q: %w", expStr, err)
		}
		t := now.Add(dur)
		expPtr = &t
	}

	signedEntries := 0
	var overlayEntries []v1alpha1.ArdEntry

	for i := range manifest.Entries {
		e := &manifest.Entries[i]
		if *entryFilter != "" && e.Identifier != strings.TrimSpace(*entryFilter) {
			continue
		}
		if e.Digest == "" && len(e.Data) > 0 && string(e.Data) != "null" {
			d, err := identity.ComputeInlineDataDigest(e.Data)
			if err != nil {
				return fmt.Errorf("compute inline data digest for %q: %w", e.Identifier, err)
			}
			e.Digest = d
		}
		if e.Digest == "" {
			return fmt.Errorf("entry %q must specify digest (sha256:...) or inline data before signing", e.Identifier)
		}

		tm := v1alpha1.TrustManifest{
			Contributor: signerDID,
			Subject: &v1alpha1.Subject{
				Identifier: e.Identifier,
				Type:       e.Type,
				Digest:     e.Digest,
				Version:    e.Version,
			},
			Attestations: attestations,
		}
		if *evalScore > 0 {
			tm.EvaluationReportCard = &v1alpha1.EvaluationReportCard{
				ReportID:     fmt.Sprintf("eval-%d", now.Unix()),
				AgentID:      e.Identifier,
				EvaluatedAt:  now.Format(time.RFC3339),
				OverallScore: *evalScore,
				Passed:       true,
				EvaluatorID:  signerDID,
				SignalResults: []v1alpha1.EvaluationSignalResult{
					{SignalID: "1.1.1", Name: "DID/SPIFFE Verification", Pillar: v1alpha1.PillarIdentityProvenance, Passed: true, Score: *evalScore},
					{SignalID: "1.3.1", Name: "JWS Signature", Pillar: v1alpha1.PillarIdentityProvenance, Passed: true, Score: *evalScore},
					{SignalID: "3.1.1", Name: "Prompt Injection Resistance", Pillar: v1alpha1.PillarSecurityPrivacy, Passed: true, Score: *evalScore},
				},
			}
		}
		if *trustScore > 0 || strings.TrimSpace(*verdict) != "" {
			v := strings.TrimSpace(*verdict)
			if v == "" {
				v = "APPROVED"
			}
			tm.Extensions = map[string]any{
				v1alpha1.AgentTrustExtensionURI: v1alpha1.AgentTrustExtension{
					TrustScore: *trustScore,
					Verdict:    v,
				},
			}
		}

		if err := identity.SignTrustManifest(&tm, priv, signerDID, fullKid, v1alpha1.ProfileDIDWebV1, now, expPtr); err != nil {
			return fmt.Errorf("sign entry %q: %w", e.Identifier, err)
		}

		existing := e.AllTrustManifests()
		e.TrustManifest = nil
		e.TrustManifests = append(existing, tm)
		signedEntries++

		if *overlayOnly {
			overlayEntries = append(overlayEntries, v1alpha1.ArdEntry{
				Identifier:     e.Identifier,
				Type:           e.Type,
				Version:        e.Version,
				Digest:         e.Digest,
				TrustManifests: []v1alpha1.TrustManifest{tm},
			})
		}
	}

	if signedEntries == 0 {
		return errors.New("no matching entries found to sign")
	}

	outManifest := manifest
	if *overlayOnly {
		outManifest = v1alpha1.ArdManifest{
			SpecVersion: "0.9.0",
			Host: &v1alpha1.HostInfo{
				DisplayName: "Detached TrustManifest Overlay (" + signerDID + ")",
				Identifier:  signerDID,
			},
			Entries: overlayEntries,
		}
	}

	encoded, err := json.MarshalIndent(outManifest, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if strings.TrimSpace(*outPath) == "" {
		_, _ = os.Stdout.Write(encoded)
		return nil
	}
	if err := client.AtomicWriteFile(*outPath, encoded, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Signed %d entry(s) as %s -> %s\n", signedEntries, signerDID, *outPath)
	return nil
}

func runVerify(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	var sources multiStringFlag
	var didDocs multiStringFlag
	fs.Var(&sources, "source", "Repeatable catalog file, bare domain, or HTTPS URL")
	fs.Var(&sources, "s", "Shorthand for --source")
	fs.Var(&didDocs, "did-doc", "Repeatable local DID document override (did:web:domain=path/to/did.json)")
	policyPath := fs.String("policy", "", "Optional AgentTrustPolicy JSON path (defaults to publisher-binding + JWS signature check)")
	offline := fs.Bool("offline", false, "Disable network fetches for did:web key resolution")
	allowLoopback := fs.Bool("allow-http-loopback", false, "Allow http://127.0.0.1 or localhost catalog sources for local testing")
	strict := fs.Bool("strict", false, "Exit non-zero if any candidate entry fails policy verification")
	jsonOut := fs.Bool("json", false, "Emit JSON array of EvaluatedEntry verdicts")
	if err := fs.Parse(args); err != nil {
		return err
	}

	entries, evaluated, err := loadAndEvaluate(ctx, sources, didDocs, *policyPath, "", "", *offline, *allowLoopback)
	if err != nil {
		return err
	}

	admitted := 0
	rejected := 0
	for _, ev := range evaluated {
		if ev.Admitted {
			admitted++
		} else {
			rejected++
		}
	}

	if *jsonOut {
		b, err := json.MarshalIndent(evaluated, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
	} else {
		fmt.Printf("Evaluated %d merged resource(s) (%d admitted, %d rejected):\n", len(entries), admitted, rejected)
		for _, ev := range evaluated {
			if ev.Admitted {
				fmt.Printf("  [ADMITTED] %-46s type=%s publisher=%s manifests=%d\n",
					ev.Entry.Identifier, ev.Entry.Type, ev.Result.PublisherDomain, ev.Result.VerifiedManifests)
			} else {
				fmt.Printf("  [REJECTED] %-46s reason=%s\n", ev.Entry.Identifier, ev.Reason)
			}
		}
	}

	if admitted == 0 || (*strict && rejected > 0) {
		return fmt.Errorf("verification policy check failed (%d admitted, %d rejected)", admitted, rejected)
	}
	return nil
}

func runDiscover(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	var sources multiStringFlag
	var didDocs multiStringFlag
	fs.Var(&sources, "source", "Repeatable catalog file, bare domain, or ARD Registry URL")
	fs.Var(&sources, "s", "Shorthand for --source")
	fs.Var(&didDocs, "did-doc", "Repeatable local DID document override (did:web:domain=path/to/did.json)")
	query := fs.String("query", "", "Optional search query text")
	fs.StringVar(query, "q", "", "Shorthand for --query")
	typeFilter := fs.String("type", "", "Optional resource type filter: mcp | a2a | skill | all")
	policyPath := fs.String("policy", "", "Optional AgentTrustPolicy JSON path")
	offline := fs.Bool("offline", false, "Disable network fetches for did:web key resolution")
	allowLoopback := fs.Bool("allow-http-loopback", false, "Allow http://127.0.0.1 or localhost catalog sources")
	includeUnverified := fs.Bool("include-unverified", false, "Include rejected entries in output")
	jsonOut := fs.Bool("json", false, "Emit JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}

	_, evaluated, err := loadAndEvaluate(ctx, sources, didDocs, *policyPath, *query, *typeFilter, *offline, *allowLoopback)
	if err != nil {
		return err
	}

	var filtered []client.EvaluatedEntry
	for _, ev := range evaluated {
		if ev.Admitted || *includeUnverified {
			filtered = append(filtered, ev)
		}
	}

	if *jsonOut {
		b, err := json.MarshalIndent(filtered, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}

	fmt.Printf("Trusted Discovery Results (%d matching verified resource(s)):\n", len(filtered))
	for _, ev := range filtered {
		status := "TRUSTED"
		if !ev.Admitted {
			status = "UNVERIFIED"
		}
		fmt.Printf("  [%s] %-46s (%s) -> %s\n", status, ev.Entry.Identifier, ev.Entry.Type, ev.Entry.URL)
	}
	return nil
}

func runSync(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	var sources multiStringFlag
	var didDocs multiStringFlag
	fs.Var(&sources, "source", "Repeatable catalog file, bare domain, or ARD Registry URL")
	fs.Var(&sources, "s", "Shorthand for --source")
	fs.Var(&didDocs, "did-doc", "Repeatable local DID document override (did:web:domain=path/to/did.json)")
	target := fs.String("target", client.TargetGemini, "Target client harness: gemini | claude | mcp-json | ax | k8s")
	workspaceDir := fs.String("workspace", ".", "Target workspace root directory")
	configPath := fs.String("config", "", "Optional custom config path inside workspace (e.g., .cursor/mcp.json)")
	query := fs.String("query", "", "Optional search query text")
	fs.StringVar(query, "q", "", "Shorthand for --query")
	typeFilter := fs.String("type", "", "Optional resource type filter: mcp | a2a | skill | all")
	policyPath := fs.String("policy", "", "Optional AgentTrustPolicy JSON path")
	offline := fs.Bool("offline", false, "Disable network fetches for did:web key resolution")
	allowLoopback := fs.Bool("allow-http-loopback", false, "Allow http://127.0.0.1 or localhost catalog sources")
	atespace := fs.String("atespace", "default", "Target Substrate atespace when --target=k8s")
	dryRun := fs.Bool("dry-run", false, "Preview generated client configuration without writing files")
	jsonOut := fs.Bool("json", false, "Emit SyncSummary JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	_, evaluated, err := loadAndEvaluate(ctx, sources, didDocs, *policyPath, *query, *typeFilter, *offline, *allowLoopback)
	if err != nil {
		return err
	}

	var admitted []v1alpha1.ArdEntry
	rejectedCount := 0
	for _, ev := range evaluated {
		if ev.Admitted {
			admitted = append(admitted, ev.Entry)
		} else {
			rejectedCount++
		}
	}
	if len(admitted) == 0 {
		return fmt.Errorf("zero resources passed trust policy verification (%d rejected); nothing synced", rejectedCount)
	}

	summary, err := client.SyncVerifiedEntries(ctx, admitted, client.SyncOptions{
		Target:            *target,
		WorkspaceDir:      *workspaceDir,
		ConfigPath:        *configPath,
		DryRun:            *dryRun,
		AllowHTTPLoopback: *allowLoopback,
		Atespace:          *atespace,
	})
	if err != nil {
		return err
	}

	if *jsonOut {
		b, err := json.MarshalIndent(summary, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}

	modeLabel := "Synced"
	if *dryRun {
		modeLabel = "Dry-Run Preview"
	}
	fmt.Printf("%s %d verified resource(s) to target %q (rejected %d by policy, blocked %d at sync):\n",
		modeLabel, len(admitted)-len(summary.Blocked), summary.Target, rejectedCount, len(summary.Blocked))
	if summary.ConfigFile != "" {
		fmt.Printf("  Config File     : %s\n", summary.ConfigFile)
	}
	for _, m := range summary.AdmittedMCP {
		fmt.Printf("  [MCP  ] %-22s -> %s (%s)\n", m.Name, m.URL, m.Identifier)
	}
	for _, a := range summary.AdmittedA2A {
		fmt.Printf("  [A2A  ] %-22s -> %s (%s)\n", a.Name, a.URL, a.Identifier)
	}
	for _, sk := range summary.InstalledSkills {
		fmt.Printf("  [SKILL] %s -> %s\n", sk, summary.SkillsDir)
	}
	for _, b := range summary.Blocked {
		fmt.Printf("  [BLOCK] %-46s reason=%s\n", b.Identifier, b.Reason)
	}
	if *dryRun && len(summary.RenderedConfig) > 0 {
		fmt.Printf("\n%s\n", string(summary.RenderedConfig))
	}
	return nil
}

func loadAndEvaluate(
	ctx context.Context,
	sources []string,
	didDocs []string,
	policyPath string,
	query string,
	typeFilter string,
	offline bool,
	allowLoopback bool,
) ([]v1alpha1.ArdEntry, []client.EvaluatedEntry, error) {
	didMap, err := client.ParseDIDDocFlags(didDocs)
	if err != nil {
		return nil, nil, err
	}
	resolver, err := client.NewKeyResolver(didMap, offline, 10*time.Second)
	if err != nil {
		return nil, nil, err
	}
	policySpec, err := client.LoadPolicySpec(policyPath)
	if err != nil {
		return nil, nil, err
	}
	entries, err := client.LoadSources(ctx, sources, client.FetchOptions{
		AllowHTTPLoopback: allowLoopback,
		Timeout:           10 * time.Second,
		Query:             query,
		TypeFilter:        typeFilter,
	})
	if err != nil {
		return nil, nil, err
	}
	verifier := identity.NewVerifier(resolver)
	evaluated := client.EvaluateEntries(ctx, entries, verifier, policySpec)
	return entries, evaluated, nil
}
