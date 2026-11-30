# `trusted-discovery` Architecture & Data Model Overview

**Repository:** `github.com/google-agentic-trust/trusted-discovery`  
**Standards:** [Agentic Resource Discovery (`ARD` 1.0)](https://agenticresourcediscovery.org/spec/) ([release notes](https://agenticresourcediscovery.org/updates/2026/12/17/ard-10-released/)) & [`AI Catalog` (`v0.9.0`)](https://ai-catalog.io/spec/).  
**Targets:** Gemini CLI, Claude Code, `.mcp.json` clients, A2A agents, and Agent Skills harnesses — plus optional reference integrations for Kubernetes, [`google/ax`](https://github.com/google/ax), and [`agent-substrate/substrate`](https://github.com/agent-substrate/substrate) (`ate.dev`).

---

## 1. Overview

**`trusted-discovery`** is a **runtime-agnostic discovery, cryptographic trust, and policy layer** for AI Agents (`A2A`), Model Context Protocol (`MCP`) servers, and `Skills`.

Whether an agent runs locally on a developer laptop (Gemini CLI, Claude Code, or any `.mcp.json` client) or inside a managed Kubernetes cluster or sandbox, `trusted-discovery` performs the pre-invocation verification that happens *before* an external tool, agent, or skill is loaded:
- **Discovering** candidate MCP servers, A2A agents, and skills across well-known domain feeds, local files, and federated ARD registries.
- **Verifying** cryptographic publisher provenance, independent behavioral and security evaluations (assessor overlays), and registry digest chaining (composite manifests).
- **Materializing** admitted resources into local agent harness configs (`gemini`, `claude`, `.mcp.json`, SHA-256 checked `SKILL.md` files)—or, optionally, into `google/ax` workspace bindings and Kubernetes / `Agent Substrate` `EgressPolicy` CRDs.

> **Spec alignment note:** AI Catalog (`v0.9.0`) defines the core catalog entry format, `urn:air` identifiers, and `TrustManifest` signing, while ARD 1.0 (December 17, 2026) keeps its entry model aligned with AI Catalog and adds discovery-specific fields (such as `representativeQueries` and JSON-LD `@context` terms). The Go types and HTTP server in this repository were originally built against **AI Catalog `v0.9.0`** and **ARD `v0.91`**, serving `application/ai-catalog+json` (`specVersion: "0.9.0"`) and supporting both `trustManifests[]` and legacy singular `trustManifest`. `GET /agents` currently uses EBNF filtering rather than ARD 1.0's JSONPath (RFC 9535) filter path profile.

### Core Packages

| Component | Package / Code | Responsibility |
| :--- | :--- | :--- |
| **1. Client CLI & Harness Sync** | [`cmd/trusted-discovery/main.go`](../cmd/trusted-discovery/main.go)<br/>[`pkg/client/loader.go`](../pkg/client/loader.go)<br/>[`pkg/client/resolver.go`](../pkg/client/resolver.go)<br/>[`pkg/client/sync.go`](../pkg/client/sync.go) | Standalone CLI and Go SDK (`keygen`, `sign`, `verify`, `discover`, `sync`). Loads well-known feeds, local files, and ARD search endpoints, merges detached `TrustManifest` overlays, evaluates `AgentTrustPolicy` locally, and syncs verified configs to Gemini CLI, Claude Code, `.mcp.json`, `google/ax`, and Kubernetes. |
| **2. Multi-Contributor Trust Verifier** | [`pkg/identity/verifier.go`](../pkg/identity/verifier.go)<br/>[`pkg/identity/jcs.go`](../pkg/identity/jcs.go)<br/>[`pkg/identity/didweb.go`](../pkg/identity/didweb.go)<br/>[`pkg/identity/safefetch.go`](../pkg/identity/safefetch.go) | Enforces the 3-contributor trust model over RFC 8785 JCS canonicalized JSON with SSRF-safe HTTPS fetching:<br/>• **Publisher (Provenance):** Verifies `did:web` / `spiffe://` ES256 JWS (`did-web-v1`, `ard-detached-jws-v1`) and `urn:air:<domain>` publisher authority binding.<br/>• **Assessor (Evaluation):** Verifies independent evaluator JWS attesting to an optional reference 5-pillar `EvaluationReportCard` (defined in `api/v1alpha1/types.go`) and runtime trust scores.<br/>• **Composite (Chaining):** Verifies `basedOnManifests[]` SHA-256 digest links across manifests. |
| **3. Reference ARD + AI Catalog Server** | [`pkg/registry/server.go`](../pkg/registry/server.go)<br/>[`cmd/ard-registry/main.go`](../cmd/ard-registry/main.go)<br/>[`api/v1alpha1/types.go`](../api/v1alpha1/types.go) | Lightweight headless HTTP server implementing `/.well-known/ard.json` and `/.well-known/ai-catalog.json` (`application/ai-catalog+json`), `POST /search`, `POST /explore`, `GET /agents`, `urn:air` validation, and cross-registry federation (`auto`, `referrals`, `none`). |
| **4. Optional: `google/ax` Adapter** | [`pkg/axprovider/provider.go`](../pkg/axprovider/provider.go) | Queries federated ARD registries, enforces client-side `AgentTrustPolicy` verification, and resolves verified `MCPConfig` (`ResolveMCP`), `A2AConfig` (`ResolveA2A`), and `SKILL.md` bundles (`SetupSkills`). |
| **5. Optional: K8s / `Substrate` Reconciler** | [`internal/controller/reconciler.go`](../internal/controller/reconciler.go)<br/>[`pkg/policy/egress.go`](../pkg/policy/egress.go)<br/>[`cmd/trust-controller/main.go`](../cmd/trust-controller/main.go) | Reconciles Kubernetes `AgentResource` CRDs against `AgentTrustPolicy` rules and compiles admitted resources into `ate.dev/v1alpha1` `EgressPolicy` CRDs (`dnsName`, `port`, and out-of-sandbox `replaceHeaders` for `ate-idp://actorJwt` and `secret://`). |

---

## 2. Three-Layer Architecture & Request Lifecycle

### 2.1 Reference Architecture

![Trusted-Discovery 3-Layer Reference Architecture](./trusted-discovery-3-layer-architecture.svg)

### 2.2 End-to-End Request Flow

1. **Publish & Sign (`trustManifests[]`):**
   - A publisher packages an MCP server, A2A agent, or Skill inside an ARD / AI Catalog entry and signs a **Publisher `TrustManifest`** (`did-web-v1` detached ES256 JWS) binding `subject.identifier`, `subject.type`, `subject.version`, and `subject.digest` (`sha256:...`).
   - An independent evaluation or security pipeline optionally signs a detached **Assessor `TrustManifest`** carrying an `EvaluationReportCard` and runtime `trustScore` without altering the publisher's catalog.
   - A catalog or registry can optionally chain both digests via a **Composite `TrustManifest`** (`basedOnManifests[]`).
2. **Discover & Federate (`pkg/client` & `pkg/registry`):**
   - Clients fetch static `/.well-known/ard.json` or `/.well-known/ai-catalog.json` feeds directly from publisher domains, or query a registry's `POST /search` (with `federation: "auto"`, `"referrals"`, or `"none"`).
   - Federated queries merge local and upstream matches while preserving every entry's cryptographic `trustManifests[]` and detached overlays.
3. **Verify & Evaluate Policy (`pkg/identity`):**
   - `trusted-discovery` (via CLI, Go SDK, `pkg/axprovider`, or the optional K8s controller) evaluates each candidate fail-closed against the active `AgentTrustPolicy`:
     - Verifies publisher authority binding (`urn:air:<domain>:...` matches `did:web:<domain>`).
     - Verifies detached JWS signatures over RFC 8785 JCS canonicalized payloads and checks `subject` digest coverage.
     - Enforces allowed publishers, trusted evaluators, required attestation types, and minimum evaluation/runtime trust score thresholds (e.g., `>= 0.90`).
   - Unverified, tampered, or non-compliant entries fail closed and are excluded.
4. **Sync to Client or Compile Runtime Policy (`pkg/client`, `pkg/axprovider`, `pkg/policy`):**
   - **Local agent harnesses (default):** Writes admitted MCP servers and SHA-256 verified `SKILL.md` files into Gemini CLI (`.gemini/settings.json` + `.agents/skills/`), Claude Code (`.mcp.json` + `.claude/skills/`), or generic `.mcp.json` configs.
   - **Optional orchestrator & K8s runtimes:** Resolves `google/ax` workspace bindings or compiles `ate.dev/v1alpha1` `EgressPolicy` rules (verified `dnsName` + `port` allowlists and `replaceHeaders` for `ate-idp://actorJwt` and `secret://`).

---

## 3. Data Model (ARD & AI Catalog)

Rather than maintaining separate schemas per resource type, **AI Catalog** provides the core entry fields, `urn:air` identifiers, and `TrustManifest` signing, while **ARD 1.0** keeps its entry model aligned with AI Catalog and adds discovery-specific extensions such as `representativeQueries` and JSON-LD `@context` terms. In this repository, the combined Go struct is `ArdEntry` (optionally wrapped as an `AgentResource` CRD in Kubernetes) in [`api/v1alpha1/types.go`](../api/v1alpha1/types.go).

![ARD & AI Catalog Data Model & Target Mapping](./trusted-discovery-data-model-relationships.svg)

1. **Core Entry (AI Catalog) — Identity & Typing:**
   - Every entry carries a domain-anchored URN (`identifier`: `urn:air:<publisher>:<name>[:<kind>]`), an optional JSON-LD `@context` / `@id`, a content-addressable `digest` (`sha256:...`), `version`, `publisher`, and a `type` (IANA/ecosystem media type such as `application/mcp-server-card+json`, `application/a2a-agent-card+json`, or `application/agent-skills+md`, or a JSON-LD type IRI).
2. **ARD 1.0 Discovery Extensions:**
   - `url`: The HTTPS invocation endpoint or skill bundle URI.
   - `representativeQueries[]`: Natural-language intent examples enabling search ranking without flooding an LLM's context window with full tool schemas.
   - `capabilities[]`, `tags[]`, `description`: Structured capability tokens and metadata for filtering and faceted discovery.
3. **Polymorphic Protocol Card (`data`) & Trust Chain (`trustManifests[]`):**
   - `data` embeds the resource's native protocol descriptor untouched (`MCPServerCard`, `A2A AgentCard`, `SKILL.md` metadata, or custom JSON-LD payloads).
   - `trustManifests[]` carries one or more contributor-signed `TrustManifest` envelopes (Publisher, Assessor, Composite) with `basedOnManifests[]` digest references verified by [`pkg/identity/verifier.go`](../pkg/identity/verifier.go). (Legacy ARD `v0.91` singular `trustManifest` is also accepted via `AllTrustManifests()`.)
4. **Downstream Target Mapping (Local Harnesses & Optional Runtime Policies):**
   - **Local clients:** [`pkg/client/sync.go`](../pkg/client/sync.go) maps verified entries into `.gemini/settings.json`, `.mcp.json`, and digest-verified local skill directories (`.agents/skills/` or `.claude/skills/`).
   - **Optional K8s / `Substrate` runtimes:** [`pkg/policy/egress.go`](../pkg/policy/egress.go) extracts the verified `entry.url` and optional credential bindings (`credentialProvider`, `injectActorJwt`) to synthesize an `ate.dev/v1alpha1` `EgressPolicy` CRD enforced by `atenet-egress`.
