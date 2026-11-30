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

// Package v1alpha1 defines the core data models and Kubernetes Custom Resource Definitions
// for Agentic Resource Discovery (ARD v0.91), AI Catalog (v0.9.0), multi-contributor trust evaluation,
// and Agent Substrate (ate.dev) EgressPolicy integration.
package v1alpha1

import (
	"bytes"
	"encoding/json"
)

// Standard IANA / Ecosystem Media Types defined in ARD §3.3 and AI Catalog §Catalog Entry.
const (
	MediaTypeMCPServerCard   = "application/mcp-server-card+json"
	MediaTypeA2AAgentCard    = "application/a2a-agent-card+json"
	MediaTypeAgentCard       = "application/agent-card+json"
	MediaTypeAgentSkillsJSON = "application/agent-skills+json"
	MediaTypeAgentSkillsMD   = "application/agent-skills+md"
	MediaTypeAISkillMD       = "application/ai-skill+md" // ARD v0.91 registry alias for a single SKILL.md descriptor
	MediaTypeAgentSkillsZIP  = "application/agent-skills+zip"
	MediaTypeAgentSkillsGZIP = "application/agent-skills+gzip"
	MediaTypeAgentPluginsZIP = "application/agent-plugins+zip"
	MediaTypeAICatalog       = "application/ai-catalog+json"
	MediaTypeAIRegistry      = "application/ai-registry+json"
)

// Standard JWS Protected Header "typ" values from AI Catalog v0.9.0 §Signed Payload and JWS Construction.
const (
	JWSTypeTrustManifest = "ai-catalog-trust-manifest+jws"
	JWSTypeCatalog       = "ai-catalog+jws"
)

// Signer profiles supported for TrustManifest verification.
const (
	ProfileDIDWebV1 = "did-web-v1"
	ProfileSPIFFEV1 = "spiffe-v1"
	// ProfileARDDetachedJWSV1 is the ARD v0.91 §4.5 wire profile where `signature` is a bare
	// compact detached JWS string (`header..signature`) whose signing payload is the RFC 8785
	// JCS canonical form of the trustManifest with the entire `signature` member removed.
	ProfileARDDetachedJWSV1 = "ard-detached-jws-v1"
)

// Federation modes for ARD POST /search (§5.4).
const (
	FederationAuto      = "auto"
	FederationReferrals = "referrals"
	FederationNone      = "none"
)

// TrustPillar enumerates the five foundational trust evaluation pillars.
type TrustPillar string

const (
	PillarIdentityProvenance   TrustPillar = "IDENTITY_AND_PROVENANCE"
	PillarGovernanceCompliance TrustPillar = "GOVERNANCE_AND_COMPLIANCE"
	PillarSecurityPrivacy      TrustPillar = "SECURITY_AND_PRIVACY"
	PillarQualityReliability   TrustPillar = "QUALITY_AND_RELIABILITY"
	PillarAuditabilityControl  TrustPillar = "AUDITABILITY_AND_CONTROL"
)

// ArdManifest represents a manifest served at /.well-known/ard.json or /.well-known/ai-catalog.json.
// Unifies ARD v0.91 ArdManifest and AI Catalog v0.9.0 AICatalog.
type ArdManifest struct {
	SpecVersion          string         `json:"specVersion,omitempty"`
	Host                 *HostInfo      `json:"host,omitempty"`
	Entries              []ArdEntry     `json:"entries"`
	Signature            *Signature     `json:"signature,omitempty"`
	AdditionalSignatures any            `json:"additionalSignatures,omitempty"`
	Extensions           map[string]any `json:"extensions,omitempty"`
}

// HostInfo identifies the operator of an AI Catalog or ARD Manifest.
type HostInfo struct {
	DisplayName      string `json:"displayName"`
	Identifier       string `json:"identifier,omitempty"`
	DocumentationURL string `json:"documentationUrl,omitempty"`
	LogoURL          string `json:"logoUrl,omitempty"`
}

// Publisher identifies the entity publishing an artifact (AI Catalog v0.9.0 §Publisher Object).
type Publisher struct {
	Identifier   string `json:"identifier"`
	DisplayName  string `json:"displayName"`
	IdentityType string `json:"identityType,omitempty"`
}

// ArdEntry represents an ARD v0.91 entry and an AI Catalog v0.9.0 entry.
type ArdEntry struct {
	Context               any             `json:"@context,omitempty"`
	ID                    string          `json:"@id,omitempty"`
	Identifier            string          `json:"identifier"`
	DisplayName           string          `json:"displayName,omitempty"`
	Type                  string          `json:"type"`
	URL                   string          `json:"url,omitempty"`
	Data                  json.RawMessage `json:"data,omitempty"`
	Version               string          `json:"version,omitempty"`
	Description           string          `json:"description,omitempty"`
	Tags                  []string        `json:"tags,omitempty"`
	Capabilities          []string        `json:"capabilities,omitempty"`
	RepresentativeQueries []string        `json:"representativeQueries,omitempty"`
	Publisher             *Publisher      `json:"publisher,omitempty"`
	Digest                string          `json:"digest,omitempty"`
	UpdatedAt             string          `json:"updatedAt,omitempty"`
	PrivacyPolicyURL      string          `json:"privacyPolicyUrl,omitempty"`
	TermsOfServiceURL     string          `json:"termsOfServiceUrl,omitempty"`
	Metadata              map[string]any  `json:"metadata,omitempty"`
	Extensions            map[string]any  `json:"extensions,omitempty"`
	// TrustManifest supports ARD v0.91 singular `trustManifest` field.
	TrustManifest *TrustManifest `json:"trustManifest,omitempty"`
	// TrustManifests supports AI Catalog v0.9.0 (PR #117 / ADR-0028) multi-contributor `trustManifests` array.
	TrustManifests []TrustManifest `json:"trustManifests,omitempty"`
}

// AllTrustManifests returns the combined slice of TrustManifests present on the entry
// (handling both ARD's singular `trustManifest` and AI Catalog's `trustManifests` array).
func (e *ArdEntry) AllTrustManifests() []TrustManifest {
	var out []TrustManifest
	if e.TrustManifest != nil {
		out = append(out, *e.TrustManifest)
	}
	if len(e.TrustManifests) > 0 {
		out = append(out, e.TrustManifests...)
	}
	return out
}

// AgentTrustExtensionURI is the namespace URI for inline runtime & composite trust claims
// in `trustManifest.extensions`.
const AgentTrustExtensionURI = "https://trusted-discovery.example.org/agent-trust/v1"

// AgentTrustExtension represents the inline runtime reputation or composite evaluation claims
// carried under `trustManifest.extensions["https://trusted-discovery.example.org/agent-trust/v1"]`.
type AgentTrustExtension struct {
	TrustScore               float64 `json:"trustScore,omitempty"`
	BehaviorScore            float64 `json:"behaviorScore,omitempty"`
	CompositeTrustScore      float64 `json:"compositeTrustScore,omitempty"`
	JailbreakResistanceScore float64 `json:"jailbreakResistanceScore,omitempty"`
	ObservedTurnCount        int64   `json:"observedTurnCount,omitempty"`
	Band                     string  `json:"band,omitempty"`        // e.g., "HIGH", "MEDIUM", "LOW"
	Verdict                  string  `json:"verdict,omitempty"`     // e.g., "APPROVED", "HEALTHY", "REJECTED", "REVOKED"
	FindingsURI              string  `json:"findingsUri,omitempty"` // e.g., "//registry.example.org/..."
}

// EffectiveScore returns the highest-precedence normalized score ([0.0-1.0]) present in the extension.
func (ext *AgentTrustExtension) EffectiveScore() (float64, bool) {
	if ext == nil {
		return 0, false
	}
	if ext.CompositeTrustScore > 0 {
		return ext.CompositeTrustScore, true
	}
	if ext.TrustScore > 0 {
		return ext.TrustScore, true
	}
	if ext.BehaviorScore > 0 {
		return ext.BehaviorScore, true
	}
	return 0, false
}

// ManifestReference cryptographically binds a composite TrustManifest to a specific upstream
// contributor TrustManifest snapshot via `basedOnManifests`.
type ManifestReference struct {
	Identity    string `json:"identity,omitempty"`
	Contributor string `json:"contributor,omitempty"`
	Digest      string `json:"digest"`
}

// EffectiveIdentity returns Contributor if non-empty, falling back to Identity.
func (mr *ManifestReference) EffectiveIdentity() string {
	if mr.Contributor != "" {
		return mr.Contributor
	}
	return mr.Identity
}

// TrustManifest groups one contributor's or publisher's cryptographic identity, release binding,
// attestations, provenance, evaluation report card, and detached JWS signature.
type TrustManifest struct {
	// Identity is the ARD §4.5 cryptographic identity URI (e.g., "did:web:acme.com" or "spiffe://acme.com/ns/agent").
	Identity     string `json:"identity,omitempty"`
	IdentityType string `json:"identityType,omitempty"`
	// Contributor is the AI Catalog v0.9.0 (PR #117 / ADR-0028) §Contributor Identity URI.
	Contributor          string                `json:"contributor,omitempty"`
	IssuedAt             string                `json:"issuedAt,omitempty"`
	ExpiresAt            string                `json:"expiresAt,omitempty"`
	Subject              *Subject              `json:"subject,omitempty"`
	BasedOnManifests     []ManifestReference   `json:"basedOnManifests,omitempty"`
	Signature            *Signature            `json:"signature,omitempty"`
	AdditionalSignatures any                   `json:"additionalSignatures,omitempty"`
	TrustSchema          *TrustSchema          `json:"trustSchema,omitempty"`
	Attestations         []Attestation         `json:"attestations,omitempty"`
	Provenance           []ProvenanceLink      `json:"provenance,omitempty"`
	EvaluationReportCard *EvaluationReportCard `json:"evaluationReportCard,omitempty"`
	Extensions           map[string]any        `json:"extensions,omitempty"`

	// rawJSON holds the exact wire bytes this manifest was decoded from (nil when constructed in Go).
	// ARD v0.91 verifiers canonicalize over these bytes so publisher-defined extension members that
	// are not modeled above (for example `evaluationSummary`) remain part of the signed payload.
	rawJSON json.RawMessage
}

// trustManifestObject is the plain object encoding used to avoid recursive UnmarshalJSON calls.
type trustManifestObject TrustManifest

// UnmarshalJSON decodes the manifest and retains the original wire bytes (see RawJSON).
func (tm *TrustManifest) UnmarshalJSON(data []byte) error {
	var obj trustManifestObject
	if err := json.Unmarshal(data, &obj); err != nil {
		return err
	}
	*tm = TrustManifest(obj)
	tm.rawJSON = append(json.RawMessage(nil), bytes.TrimSpace(data)...)
	return nil
}

// RawJSON returns the exact JSON bytes this manifest was decoded from, or nil if it was built in Go.
func (tm *TrustManifest) RawJSON() json.RawMessage {
	if tm == nil {
		return nil
	}
	return tm.rawJSON
}

// EffectiveIdentity returns Contributor if non-empty, falling back to Identity.
func (tm *TrustManifest) EffectiveIdentity() string {
	if tm.Contributor != "" {
		return tm.Contributor
	}
	return tm.Identity
}

// EffectiveIssuedAt returns Signature.IssuedAt if non-empty, falling back to top-level IssuedAt.
func (tm *TrustManifest) EffectiveIssuedAt() string {
	if tm.Signature != nil && tm.Signature.IssuedAt != "" {
		return tm.Signature.IssuedAt
	}
	return tm.IssuedAt
}

// EffectiveExpiresAt returns Signature.ExpiresAt if non-empty, falling back to top-level ExpiresAt.
func (tm *TrustManifest) EffectiveExpiresAt() string {
	if tm.Signature != nil && tm.Signature.ExpiresAt != "" {
		return tm.Signature.ExpiresAt
	}
	return tm.ExpiresAt
}

// ParseAgentTrustExtension extracts the typed `AgentTrustExtension` from `tm.Extensions` if present.
func (tm *TrustManifest) ParseAgentTrustExtension() (*AgentTrustExtension, error) {
	if tm == nil || len(tm.Extensions) == 0 {
		return nil, nil
	}
	raw, ok := tm.Extensions[AgentTrustExtensionURI]
	if !ok || raw == nil {
		return nil, nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var ext AgentTrustExtension
	if err := json.Unmarshal(b, &ext); err != nil {
		return nil, err
	}
	return &ext, nil
}

// Subject binds a signed TrustManifest to the exact artifact release (AI Catalog v0.9.0 §Subject Object).
type Subject struct {
	Identifier string `json:"identifier"`
	Type       string `json:"type"`
	Digest     string `json:"digest"`
	Version    string `json:"version,omitempty"`
}

// Signature authenticates a TrustManifest or ArdManifest (AI Catalog v0.9.0 §Signature Object).
//
// Two wire encodings are accepted:
//   - AI Catalog v0.9.0 object form: {"signer","profile","issuedAt","expiresAt","jws"}.
//   - ARD v0.91 string form: a bare compact detached JWS string. This decodes to
//     Profile == ProfileARDDetachedJWSV1 with Signer/IssuedAt left empty; verifiers fall back
//     to the enclosing manifest's identity/contributor and issuedAt/expiresAt.
type Signature struct {
	Signer    string `json:"signer"`
	Profile   string `json:"profile"`
	IssuedAt  string `json:"issuedAt"`
	ExpiresAt string `json:"expiresAt,omitempty"`
	JWS       string `json:"jws"`
}

// signatureObject is the plain object encoding used to avoid recursive (Un)MarshalJSON calls.
type signatureObject Signature

// IsARDDetachedJWS reports whether this signature uses the ARD v0.91 bare detached JWS string profile.
func (s *Signature) IsARDDetachedJWS() bool {
	return s != nil && s.Profile == ProfileARDDetachedJWSV1
}

// UnmarshalJSON accepts either the AI Catalog signature object or an ARD v0.91 compact JWS string.
func (s *Signature) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var jws string
		if err := json.Unmarshal(trimmed, &jws); err != nil {
			return err
		}
		*s = Signature{Profile: ProfileARDDetachedJWSV1, JWS: jws}
		return nil
	}
	var obj signatureObject
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return err
	}
	*s = Signature(obj)
	return nil
}

// MarshalJSON preserves the ARD v0.91 string encoding on round-trip so digests computed over
// re-serialized manifests (basedOnManifests chaining) match the publisher's original bytes.
func (s Signature) MarshalJSON() ([]byte, error) {
	if s.Profile == ProfileARDDetachedJWSV1 && s.Signer == "" && s.IssuedAt == "" && s.ExpiresAt == "" {
		return json.Marshal(s.JWS)
	}
	return json.Marshal(signatureObject(s))
}

// TrustSchema describes the trust framework applied to the artifact.
type TrustSchema struct {
	Identifier          string   `json:"identifier"`
	Version             string   `json:"version"`
	GovernanceURI       string   `json:"governanceUri,omitempty"`
	VerificationMethods []string `json:"verificationMethods,omitempty"`
}

// Attestation represents verifiable proof of a compliance, security, or runtime claim.
type Attestation struct {
	Type        string `json:"type"`
	URI         string `json:"uri"`
	MediaType   string `json:"mediaType,omitempty"`
	Digest      string `json:"digest,omitempty"`
	Size        uint64 `json:"size,omitempty"`
	Description string `json:"description,omitempty"`
}

// ProvenanceLink records lineage information (SLSA / in-toto / source repository).
type ProvenanceLink struct {
	Relation     string `json:"relation"`
	SourceID     string `json:"sourceId"`
	SourceDigest string `json:"sourceDigest,omitempty"`
	RegistryURI  string `json:"registryUri,omitempty"`
	StatementURI string `json:"statementUri,omitempty"`
	SignatureRef string `json:"signatureRef,omitempty"`
}

// EvaluationReportCard represents a verifiable 5-pillar security, governance, and behavioral evaluation report.
type EvaluationReportCard struct {
	ReportID      string                   `json:"reportId"`
	AgentID       string                   `json:"agentId"`
	EvaluatedAt   string                   `json:"evaluatedAt"`
	OverallScore  float64                  `json:"overallScore"` // 0.0 to 100.0
	Passed        bool                     `json:"passed"`
	PillarScores  map[TrustPillar]float64  `json:"pillarScores,omitempty"`
	SignalResults []EvaluationSignalResult `json:"signalResults,omitempty"`
	EvaluatorID   string                   `json:"evaluatorId,omitempty"`
}

// EvaluationSignalResult records the outcome of an individual evaluation signal check (e.g., "1.1.1", "3.1.1").
type EvaluationSignalResult struct {
	SignalID string      `json:"signalId"`
	Name     string      `json:"name"`
	Pillar   TrustPillar `json:"pillar"`
	Passed   bool        `json:"passed"`
	Score    float64     `json:"score"` // 0.0 to 100.0
	Evidence string      `json:"evidence,omitempty"`
}

// --- ARD Search, Explore & List API Schemas (OpenAPI 3.1.0 §5.3) ---

// QueryModel defines the common query object for POST /search and POST /explore.
type QueryModel struct {
	Context any            `json:"@context,omitempty"`
	Text    string         `json:"text,omitempty"`
	Filter  map[string]any `json:"filter,omitempty"`
}

// SearchRequest is the request payload for POST /search.
type SearchRequest struct {
	Query      QueryModel `json:"query"`
	Federation string     `json:"federation,omitempty"` // "auto" (default), "referrals", "none"
	PageSize   int        `json:"pageSize,omitempty"`
	PageToken  string     `json:"pageToken,omitempty"`
}

// SearchResultItem wraps an ArdEntry with relevance score and source registry URI.
type SearchResultItem struct {
	ArdEntry
	Score  int    `json:"score"`
	Source string `json:"source"`
}

// RegistryReferral represents an upstream or peer ARD Registry search endpoint.
type RegistryReferral struct {
	Identifier  string `json:"identifier"`
	DisplayName string `json:"displayName"`
	Type        string `json:"type"`
	URL         string `json:"url"`
}

// SearchResponse is the response payload for POST /search.
type SearchResponse struct {
	Results   []SearchResultItem `json:"results"`
	Referrals []RegistryReferral `json:"referrals,omitempty"`
	PageToken string             `json:"pageToken,omitempty"`
}

// ExploreFacetRequest defines a facet aggregation request in POST /explore.
type ExploreFacetRequest struct {
	Field    string `json:"field"`
	Limit    int    `json:"limit,omitempty"`
	MinCount int    `json:"minCount,omitempty"`
}

// ExploreResultType specifies the aggregation shape for POST /explore.
type ExploreResultType struct {
	Facets []ExploreFacetRequest `json:"facets"`
}

// ExploreRequest is the request payload for POST /explore.
type ExploreRequest struct {
	Query      QueryModel        `json:"query,omitempty"`
	ResultType ExploreResultType `json:"resultType"`
}

// ExploreFacetBucket represents a single bucket count in POST /explore.
type ExploreFacetBucket struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// ExploreFacetResult holds the buckets for a faceted field.
type ExploreFacetResult struct {
	Buckets    []ExploreFacetBucket `json:"buckets"`
	OtherCount int                  `json:"otherCount,omitempty"`
}

// ExploreResponse is the response payload for POST /explore.
type ExploreResponse struct {
	ResultType string                        `json:"resultType"`
	Facets     map[string]ExploreFacetResult `json:"facets"`
}

// ListResponse is the response payload for GET /agents.
type ListResponse struct {
	Items     []ArdEntry `json:"items"`
	Total     int        `json:"total"`
	PageToken string     `json:"pageToken,omitempty"`
}

// APIError is the standard ARD Appendix B error response.
type APIError struct {
	ErrorCode string `json:"errorCode"`
	Message   string `json:"message"`
}

// --- Kubernetes & Agent Substrate (ate.dev) Custom Resource Definitions ---

// TypeMeta describes the API version and Kind of a Kubernetes resource.
type TypeMeta struct {
	APIVersion string `json:"apiVersion" yaml:"apiVersion"`
	Kind       string `json:"kind" yaml:"kind"`
}

// ObjectMeta contains standard Kubernetes object metadata.
type ObjectMeta struct {
	Name        string            `json:"name" yaml:"name"`
	Namespace   string            `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	Atespace    string            `json:"atespace,omitempty" yaml:"atespace,omitempty"`
	Labels      map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty" yaml:"annotations,omitempty"`
}

// AgentResource is the Kubernetes CRD (trust.trusted-discovery.dev/v1alpha1) representing
// an in-cluster or federated ARD Entry.
type AgentResource struct {
	TypeMeta   `json:",inline"`
	ObjectMeta `json:"metadata"`
	Spec       AgentResourceSpec   `json:"spec"`
	Status     AgentResourceStatus `json:"status,omitempty"`
}

// AgentResourceSpec wraps an ArdEntry with optional Substrate credential injection bindings.
type AgentResourceSpec struct {
	Entry              ArdEntry          `json:"entry" yaml:"entry"`
	CredentialProvider string            `json:"credentialProvider,omitempty" yaml:"credentialProvider,omitempty"`
	InjectActorJWT     bool              `json:"injectActorJwt,omitempty" yaml:"injectActorJwt,omitempty"`
	ExtraHeaders       map[string]string `json:"extraHeaders,omitempty" yaml:"extraHeaders,omitempty"`
}

// AgentResourceStatus reports verification and egress reconciliation status.
type AgentResourceStatus struct {
	Phase             string  `json:"phase,omitempty"`
	Verified          bool    `json:"verified"`
	VerifiedPublisher string  `json:"verifiedPublisher,omitempty"`
	EvaluationScore   float64 `json:"evaluationScore,omitempty"`
	RuntimeTrustScore float64 `json:"runtimeTrustScore,omitempty"`
	RuntimeVerdict    string  `json:"runtimeVerdict,omitempty"`
	EgressPolicyName  string  `json:"egressPolicyName,omitempty"`
	Reason            string  `json:"reason,omitempty"`
	LastEvaluatedAt   string  `json:"lastEvaluatedAt,omitempty"`
}

// AgentTrustPolicy is the Kubernetes CRD (trust.trusted-discovery.dev/v1alpha1) defining
// enterprise trust and evaluation verification requirements for an atespace / namespace.
type AgentTrustPolicy struct {
	TypeMeta   `json:",inline"`
	ObjectMeta `json:"metadata"`
	Spec       AgentTrustPolicySpec `json:"spec"`
}

// AgentTrustPolicySpec specifies the required publisher authorities, attestation types,
// evaluation pillar score thresholds, runtime evaluator requirements, and Substrate egress policy parameters.
type AgentTrustPolicySpec struct {
	TargetAtespace           string                       `json:"targetAtespace"`
	RequireSignedManifest    bool                         `json:"requireSignedManifest"`
	RequirePublisherBinding  bool                         `json:"requirePublisherBinding"`
	AllowedPublishers        []string                     `json:"allowedPublishers,omitempty"`
	TrustedEvaluators        []string                     `json:"trustedEvaluators,omitempty"`
	RequireRuntimeEvaluation bool                         `json:"requireRuntimeEvaluation,omitempty"`
	MinimumRuntimeTrustScore float64                      `json:"minimumRuntimeTrustScore,omitempty"`
	AllowedRuntimeVerdicts   []string                     `json:"allowedRuntimeVerdicts,omitempty"`
	RequiredAttestationTypes []string                     `json:"requiredAttestationTypes,omitempty"`
	AllowedSignerProfiles    []string                     `json:"allowedSignerProfiles,omitempty"`
	EvaluationRequirements   EvaluationPolicyRequirements `json:"evaluationRequirements,omitempty"`
	EgressConfig             SubstrateEgressConfig        `json:"egressConfig,omitempty"`
}

// EvaluationPolicyRequirements defines minimum evaluation scores and mandatory signal IDs.
type EvaluationPolicyRequirements struct {
	RequireEvaluationReport bool                    `json:"requireEvaluationReport"`
	MinOverallScore         float64                 `json:"minOverallScore,omitempty"`
	MinPillarScores         map[TrustPillar]float64 `json:"minPillarScores,omitempty"`
	RequiredSignals         []string                `json:"requiredSignals,omitempty"`
}

// SubstrateEgressConfig controls how verified ARD resources are translated into
// Substrate (ate.dev) EgressPolicy CRDs.
type SubstrateEgressConfig struct {
	EnableActorJWTInjection bool   `json:"enableActorJwtInjection"`
	ActorJWTHeaderName      string `json:"actorJwtHeaderName,omitempty"`
	DefaultAllowedPort      int    `json:"defaultAllowedPort,omitempty"`
}

// SubstrateEgressPolicy represents the `ate.dev/v1alpha1` `EgressPolicy` CRD consumed by
// `agent-substrate/substrate` (`cmd/atenet-egress`).
type SubstrateEgressPolicy struct {
	TypeMeta   `json:",inline"`
	ObjectMeta `json:"metadata"`
	Spec       SubstrateEgressPolicySpec `json:"spec"`
}

// SubstrateEgressPolicySpec defines the L4/L7 allow-list rules and out-of-process header
// injections enforced by Substrate's `atenet-egress` proxy.
type SubstrateEgressPolicySpec struct {
	Atespace      string                `json:"atespace"`
	ActorSelector map[string]string     `json:"actorSelector,omitempty"`
	Rules         []SubstrateEgressRule `json:"rules"`
}

// SubstrateEgressRule allowlists a specific destination hostname, port, protocol, and path prefix,
// and configures `replaceHeaders` so secrets and `actorJwt` tokens never enter the sandbox.
type SubstrateEgressRule struct {
	ResourceIdentifier string              `json:"resourceIdentifier"`
	DNSName            string              `json:"dnsName"`
	Port               int                 `json:"port"`
	Protocol           string              `json:"protocol"` // "HTTPS"
	PathPrefix         string              `json:"pathPrefix,omitempty"`
	ReplaceHeaders     []HeaderReplacement `json:"replaceHeaders,omitempty"`
}

// HeaderReplacement instructs Substrate's `atenet-egress` (`atunnel`) to inject or replace
// an HTTP header out-of-process using a named credential or the actor's SPIFFE/actorJwt token.
type HeaderReplacement struct {
	Name        string `json:"name"`
	ValueSource string `json:"valueSource"` // e.g., "ate-idp://actorJwt" or "secret://<provider>"
}
