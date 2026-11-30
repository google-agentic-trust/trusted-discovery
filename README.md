# `trusted-discovery`

**Zero-dependency Go CLI, SDK, and reference toolkit for discovering, cryptographically verifying, and syncing MCP servers, A2A agents, and skills across AI clients and runtimes using ARD and AI Catalog.**

`trusted-discovery` (`github.com/google-agentic-trust/trusted-discovery`) lets AI agent clients ([`Gemini CLI`](https://github.com/google-gemini/gemini-cli), Claude Code, any `.mcp.json` client, A2A agents, and Agent Skills harnesses) discover remote `/.well-known/ard.json` and `/.well-known/ai-catalog.json` feeds, verify multi-contributor cryptographic trust and policy locally, and load only verified resources. It also includes optional reference integrations for Kubernetes, [`google/ax`](https://github.com/google/ax), and [`agent-substrate/substrate`](https://github.com/agent-substrate/substrate) (`ate.dev`).

It builds on open discovery and cryptographic trust standards:
1. **[ARD 1.0](https://agenticresourcediscovery.org/spec/) & [AI Catalog](https://ai-catalog.io/spec/):** Two separate, complementary specifications. [AI Catalog](https://ai-catalog.io/spec/) (`v0.9.0`) defines the core catalog entry format, `urn:air` identifiers, and contributor-based `TrustManifest` signing (`/.well-known/ai-catalog.json`, `application/ai-catalog+json`). [ARD 1.0](https://agenticresourcediscovery.org/updates/2026/12/17/ard-10-released/) (released December 17, 2026) defines federated discovery and search (`/.well-known/ard.json`), aligning its entry model with AI Catalog while adding discovery-specific terms such as `representativeQueries` and JSON-LD extensions.
2. **Identity, Canonicalization & Cryptographic Trust:** Domain-anchored `urn:air:<publisher>:<name>[:<kind>]` identifiers with publisher authority binding, RFC 8785 JCS canonicalization, detached ES256 JWS signatures (`did-web-v1`, plus `ard-detached-jws-v1` and SPIFFE/OIDC profiles), and entry release `subject` SHA-256 digest binding.
3. **Federated Discovery & Multi-Contributor Policy:** Reference ARD discovery server (`POST /search`, `POST /explore`, `GET /agents`, and `auto`/`referrals`/`none` federation modes) plus declarative local or cluster policy evaluation over publisher provenance, detached 3rd-party `EvaluationReportCard` overlays, and composite digest chaining (`basedOnManifests[]`).

> **Spec alignment note:** The current Go wire implementation was built against **AI Catalog `v0.9.0`** and **ARD `v0.91`**—serving `application/ai-catalog+json` with `specVersion: "0.9.0"` and accepting both contributor-based `trustManifests[]` and legacy singular `trustManifest`. One notable gap against the final ARD 1.0 spec is `GET /agents`, which currently uses EBNF filtering rather than the ARD 1.0 JSONPath (RFC 9535) filter path profile.

---

## Client CLI Quick Start (`trusted-discovery`)

Build the `trusted-discovery` CLI binary (pure Go standard library, zero external dependencies):

```bash
go build -o bin/trusted-discovery ./cmd/trusted-discovery
```

### 1. Publisher & Security Evaluator Signing (`keygen` & `sign`)

```bash
# Generate an ECDSA P-256 signing keypair and W3C /.well-known/did.json document
./bin/trusted-discovery keygen --did did:web:acme.com --key-id release-2026 --out-dir ./keys

# Sign an ARD / AI Catalog manifest as the artifact publisher
./bin/trusted-discovery sign \
  --catalog ard.json \
  --key ./keys/private-key.pem \
  --did did:web:acme.com \
  --key-id release-2026 \
  --attestation SLSA-v1.0=https://acme.com/attestations/slsa.json \
  --out ard.signed.json

# Emit a detached 3rd-party / SecOps evaluation overlay without modifying the upstream catalog
./bin/trusted-discovery sign \
  --catalog ard.signed.json \
  --key ./secops-keys/private-key.pem \
  --did did:web:eval.trust.example.org \
  --key-id eval-2026 \
  --eval-score 96.5 \
  --trust-score 0.95 \
  --verdict APPROVED \
  --overlay-only \
  --out secops-overlay.json
```

### 2. Verify, Discover & Sync to AI Agent Clients (`verify`, `discover` & `sync`)

```bash
# Verify a remote ARD / AI Catalog feed + detached SecOps overlay against local policy
./bin/trusted-discovery verify \
  --source https://acme.com/.well-known/ard.json \
  --source ./secops-overlay.json \
  --policy examples/demo/trust-policy.json

# Query live ARD registries and filter to policy-verified MCP servers
./bin/trusted-discovery discover \
  --source https://registry.example.org \
  --query "SQL analytics" \
  --type mcp \
  --policy examples/demo/trust-policy.json

# Sync verified MCP servers & digest-checked SKILL.md files into Gemini CLI (.gemini/settings.json + .agents/skills/)
./bin/trusted-discovery sync \
  --source https://acme.com/.well-known/ard.json \
  --source ./secops-overlay.json \
  --policy examples/demo/trust-policy.json \
  --target gemini \
  --workspace .

# Also supports --target claude (.mcp.json + .claude/skills/), --target mcp-json, and optional --target ax / --target k8s
```

---

## Architecture Overview

![Trusted-Discovery High-Level Architecture & Registry Federation](./design/trusted-discovery-high-level-layers.svg)

* **Architecture & Data Model Overview:** See [`design/architecture.md`](./design/architecture.md) (3-layer runtime-agnostic architecture, end-to-end request flow, and ARD & AI Catalog data model).

---

## Core Capabilities

* **Client CLI, Overlay Merge & Harness Sync ([`cmd/trusted-discovery/`](./cmd/trusted-discovery/main.go), [`pkg/client/`](./pkg/client/sync.go)):**
  * Loads local files, bare domains (`/.well-known/ard.json` & `/.well-known/ai-catalog.json`), and live ARD `POST /search` endpoints, merging detached `(identifier, digest)` `TrustManifest` overlays across sources.
  * Evaluates declarative `AgentTrustPolicy` rules locally and syncs admitted MCP servers, A2A agents, and SHA-256 verified `SKILL.md` skills into Gemini CLI, Claude Code, `.mcp.json` clients, `google/ax`, and Kubernetes.
* **Identity, Provenance & Policy Verifier ([`pkg/identity/`](./pkg/identity/verifier.go)):**
  * RFC 8785 JSON Canonicalization Scheme ([`jcs.go`](./pkg/identity/jcs.go)) and detached ES256 JWS verification (`did-web-v1`, `ard-detached-jws-v1`).
  * Publisher authority binding (`urn:air:<publisher>:...` <-> `did:web:<publisher>` / `spiffe://<publisher>/...`) and entry release coverage (`subject` identifier, type, SHA-256 digest, and version matching).
  * SPIFFE/OIDC `actorJwt` verification and SSRF-safe HTTPS fetching ([`safefetch.go`](./pkg/identity/safefetch.go)).
* **Data Models ([`api/v1alpha1/`](./api/v1alpha1/types.go)):**
  * Go types and structural validators for `ArdManifest` / AI Catalog containers, `ArdEntry` records, `TrustManifest`, `Subject`, and `Signature`, plus optional Kubernetes CRD wrappers and an optional reference `EvaluationReportCard` schema defined in [`api/v1alpha1/types.go`](./api/v1alpha1/types.go) (not a normative ARD or AI Catalog field) with 5 example trust pillars: `IDENTITY_AND_PROVENANCE`, `GOVERNANCE_AND_COMPLIANCE`, `SECURITY_AND_PRIVACY`, `QUALITY_AND_RELIABILITY`, and `AUDITABILITY_AND_CONTROL`.
* **Reference ARD & AI Catalog Server ([`cmd/ard-registry/`](./cmd/ard-registry/main.go), [`pkg/registry/`](./pkg/registry/server.go)):**
  * Lightweight headless HTTP server serving `GET /.well-known/ard.json`, `GET /.well-known/ai-catalog.json` (`application/ai-catalog+json`), `POST /search` (`none`, `referrals`, and `auto` federation modes), `POST /explore` faceted aggregation, `GET /agents` filtering, and `GET /healthz`.
* **Optional Runtime Integrations — `google/ax`, Kubernetes & `Substrate` ([`pkg/axprovider/`](./pkg/axprovider/provider.go), [`pkg/policy/`](./pkg/policy/egress.go), [`internal/controller/`](./internal/controller/reconciler.go)):**
  * Adapter for `google/ax` resolving `Workspace.spec.mcp.registries` (`ResolveMCP`), A2A peer agents (`ResolveA2A`), and materializing verified `Workspace.spec.skills.registries` (`SetupSkills`).
  * Optional fail-closed Kubernetes reconciler and CRDs (`trust.trusted-discovery.dev/v1alpha1`) translating verified `AgentResource` entries into `Agent Substrate` `EgressPolicy` CRDs (`ate.dev/v1alpha1`, DNS/port/path allowlist + out-of-process `replaceHeaders` for `ate-idp://actorJwt` & `secret://`).

---

## Repository Structure

```text
.
├── api/v1alpha1/            # ARD & AI Catalog Go types, validation & optional K8s/Substrate CRDs
├── cmd/
│   ├── trusted-discovery/   # Client CLI: keygen, sign, verify, discover, and harness sync (gemini/claude/mcp-json/ax/k8s)
│   ├── ard-registry/        # Reference standalone & federated ARD / AI Catalog HTTP server binary
│   └── trust-controller/    # Optional K8s/Substrate reconciler & self-contained CLI demo
├── pkg/
│   ├── client/              # Multi-source ARD/AI-Catalog loader, overlay merger, keygen & client config sync
│   ├── identity/            # RFC 8785 JCS, detached ES256 JWS, publisher binding, policy & SPIFFE verifier, SSRF SafeFetch
│   ├── registry/            # ARD Discovery API (/.well-known/{ard,ai-catalog}.json, /search, /explore, /agents) & federation
│   ├── axprovider/          # Optional registry provider adapter for google/ax (ResolveMCP, ResolveA2A, SetupSkills)
│   └── policy/              # Optional policy compiler translating verified entries into Substrate EgressPolicy CRDs
├── internal/
│   └── controller/          # Optional fail-closed K8s reconciliation loop admitting verified resources
├── examples/demo/           # Sample declarative AgentTrustPolicy JSON
├── design/                  # Architecture overview & SVG diagrams
└── deploy/                  # Optional Kubernetes CRDs & standalone/federated deployment manifests
```

---

## Build, Test & End-to-End Demo

```bash
# 1. Run static analysis across all packages
make vet

# 2. Build trusted-discovery, ard-registry, and trust-controller binaries
make build

# 3. Run unit tests across all packages
make test

# 4. Run the self-contained CLI end-to-end verification & reconciliation demo
make demo
```

---

## Security

To report a security vulnerability, please follow [`SECURITY.md`](./SECURITY.md) and submit a report through Google's Vulnerability Reward Program at <https://g.co/vulnz>. Please do not open public GitHub issues for security vulnerabilities.

---

## Disclaimer

This is not an officially supported Google product. It is a standalone, vendor-neutral reference implementation of the open Agentic Resource Discovery (ARD) and AI Catalog specifications.
