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

package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google-agentic-trust/trusted-discovery/api/v1alpha1"
)

// KeyResolver resolves an ECDSA P-256 public key for a given signer identity and key ID (kid).
type KeyResolver interface {
	ResolveP256Key(ctx context.Context, signer, kid string) (*ecdsa.PublicKey, error)
}

// Ed25519KeyResolver is an optional extension implemented by resolvers that can also return
// Ed25519 public keys for ARD v0.91 `EdDSA` detached JWS signatures.
type Ed25519KeyResolver interface {
	ResolveEd25519Key(ctx context.Context, signer, kid string) (ed25519.PublicKey, error)
}

// StaticKeyResolver is a thread-safe key store for testing and in-cluster pinned trust bundles.
type StaticKeyResolver struct {
	mu   sync.RWMutex
	keys map[string]*ecdsa.PublicKey // key: kid
}

// NewStaticKeyResolver creates a new StaticKeyResolver.
func NewStaticKeyResolver() *StaticKeyResolver {
	return &StaticKeyResolver{
		keys: make(map[string]*ecdsa.PublicKey),
	}
}

// RegisterKey registers an ECDSA P-256 public key under its exact `kid` (e.g., "did:web:acme.com#key-1").
func (r *StaticKeyResolver) RegisterKey(kid string, pub *ecdsa.PublicKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys[kid] = pub
}

// ResolveP256Key looks up a registered P-256 public key by kid and verifies its signer prefix.
func (r *StaticKeyResolver) ResolveP256Key(_ context.Context, signer, kid string) (*ecdsa.PublicKey, error) {
	if !strings.HasPrefix(kid, signer+"#") {
		return nil, fmt.Errorf("kid %q does not belong to signer %q", kid, signer)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	pub, ok := r.keys[kid]
	if !ok || pub == nil {
		return nil, fmt.Errorf("key %q not found or not authorized under assertionMethod for %q", kid, signer)
	}
	if pub.Curve != elliptic.P256() {
		return nil, fmt.Errorf("key %q is not a P-256 curve key", kid)
	}
	return pub, nil
}

// jwsProtectedHeader represents the protected header of a detached JWS.
type jwsProtectedHeader struct {
	Alg  string   `json:"alg"`
	Typ  string   `json:"typ"`
	Kid  string   `json:"kid"`
	Crit []string `json:"crit,omitempty"`
}

// SignTrustManifest signs a TrustManifest using ECDSA P-256 (ES256) and populates `tm.Signature`
// with a detached compact JWS (`encodedHeader..encodedSig`) per AI Catalog v0.9.0 §Signature Object.
func SignTrustManifest(
	tm *v1alpha1.TrustManifest,
	priv *ecdsa.PrivateKey,
	signer string,
	kid string,
	profile string,
	issuedAt time.Time,
	expiresAt *time.Time,
) error {
	if tm == nil {
		return errors.New("trustManifest is nil")
	}
	if priv == nil || priv.Curve != elliptic.P256() {
		return errors.New("ES256 requires a valid P-256 private key")
	}
	if !strings.HasPrefix(kid, signer+"#") || len(kid) <= len(signer)+1 {
		return fmt.Errorf("kid %q must be %q followed by a non-empty #fragment", kid, signer)
	}
	if profile == "" {
		profile = v1alpha1.ProfileDIDWebV1
	}

	sigObj := &v1alpha1.Signature{
		Signer:   signer,
		Profile:  profile,
		IssuedAt: issuedAt.UTC().Format(time.RFC3339),
	}
	if expiresAt != nil {
		sigObj.ExpiresAt = expiresAt.UTC().Format(time.RFC3339)
	}
	tm.Signature = sigObj

	payloadBytes, err := CanonicalizeTrustManifestPayload(tm)
	if err != nil {
		return fmt.Errorf("canonicalize trustManifest payload: %w", err)
	}

	header := jwsProtectedHeader{
		Alg: "ES256",
		Typ: v1alpha1.JWSTypeTrustManifest,
		Kid: kid,
	}
	headerBytes, err := CanonicalizeJSON(header)
	if err != nil {
		return err
	}

	encodedHeader := base64.RawURLEncoding.EncodeToString(headerBytes)
	encodedPayload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signingInput := encodedHeader + "." + encodedPayload

	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return fmt.Errorf("ecdsa sign: %w", err)
	}

	rawSig := make([]byte, 64)
	r.FillBytes(rawSig[:32])
	s.FillBytes(rawSig[32:])
	encodedSig := base64.RawURLEncoding.EncodeToString(rawSig)

	// Detached JWS omits the middle payload segment (`header..signature`).
	tm.Signature.JWS = encodedHeader + ".." + encodedSig
	return nil
}

// VerifyPublisherAuthorityBinding enforces ARD §4.5.1 and AI Catalog v0.9.0 §The did:web Publisher Profile:
// the cryptographic trust domain in `identityURI` (either `did:web:<domain>` or `spiffe://<domain>/...`)
// must exactly match the `<publisher>` domain in `urn:air:<publisher>:...`.
func VerifyPublisherAuthorityBinding(entryIdentifier string, identityURI string) (string, error) {
	parsedURN, err := v1alpha1.ParseURN(entryIdentifier)
	if err != nil {
		return "", err
	}
	expectedDomain := parsedURN.Publisher

	switch {
	case strings.HasPrefix(identityURI, "did:web:"):
		didDomain := strings.TrimPrefix(identityURI, "did:web:")
		// Root did:web DIDs must not contain path colons, ports, or uppercase characters.
		if strings.Contains(didDomain, ":") || didDomain != strings.ToLower(didDomain) {
			return "", fmt.Errorf("invalid root did:web identifier %q: must be lowercase root domain with no path or port", identityURI)
		}
		if didDomain != expectedDomain {
			return "", fmt.Errorf("publisher authority mismatch (ARD §4.5.1): entry publisher is %q but signer is %q", expectedDomain, identityURI)
		}
		return expectedDomain, nil

	case strings.HasPrefix(identityURI, "spiffe://"):
		u, err := url.Parse(identityURI)
		if err != nil || u.Host == "" {
			return "", fmt.Errorf("invalid SPIFFE ID %q", identityURI)
		}
		spiffeDomain := strings.ToLower(u.Host)
		if spiffeDomain != expectedDomain {
			return "", fmt.Errorf("publisher authority mismatch (ARD §4.5.1): entry publisher is %q but SPIFFE trust domain is %q", expectedDomain, spiffeDomain)
		}
		return expectedDomain, nil

	default:
		return "", fmt.Errorf("unsupported identity scheme in %q: expected did:web:<domain> or spiffe://<domain>/...", identityURI)
	}
}

// VerificationResult summarizes the cryptographic, build-time provenance, evaluation report, and
// runtime behavioral trust evaluation of an ArdEntry.
type VerificationResult struct {
	Verified          bool
	PublisherDomain   string
	AuthenticatedBy   string
	EvaluatedBy       []string
	EvaluationScore   float64
	RuntimeTrustScore float64
	RuntimeVerdict    string
	VerifiedManifests int
	Warnings          []string
}

// Verifier validates ARD entries, AI Catalog v0.9.0 TrustManifests, evaluation report cards,
// and Substrate (ate.dev) SPIFFE/actorJwt tokens.
type Verifier struct {
	KeyResolver KeyResolver
	Now         func() time.Time
	ClockSkew   time.Duration
}

// NewVerifier constructs a Verifier with sensible defaults.
func NewVerifier(resolver KeyResolver) *Verifier {
	return &Verifier{
		KeyResolver: resolver,
		Now:         time.Now,
		ClockSkew:   2 * time.Minute,
	}
}

// VerifyTrustManifestSignature verifies a single TrustManifest's detached JWS signature and
// entry release binding per AI Catalog v0.9.0 §Verification Procedures.
func (v *Verifier) VerifyTrustManifestSignature(
	ctx context.Context,
	entry *v1alpha1.ArdEntry,
	tm *v1alpha1.TrustManifest,
) error {
	if err := v1alpha1.ValidateTrustManifestStructure(tm); err != nil {
		return err
	}
	if tm.Signature == nil {
		return errors.New("trustManifest is unsigned")
	}
	sig := tm.Signature
	effID := tm.EffectiveIdentity()
	ardProfile := sig.IsARDDetachedJWS()
	// ARD v0.91 string signatures carry no signer/timestamps of their own; resolve them from
	// the enclosing manifest so the remaining checks are identical across both wire profiles.
	signer := sig.Signer
	if ardProfile && signer == "" {
		signer = effID
	}
	if signer != effID {
		return fmt.Errorf("signature.signer %q must equal manifest identity/contributor %q", signer, effID)
	}
	if !ardProfile && sig.Profile != v1alpha1.ProfileDIDWebV1 && sig.Profile != v1alpha1.ProfileSPIFFEV1 {
		return fmt.Errorf("unsupported signature profile %q", sig.Profile)
	}

	// Validate timestamps (issuedAt and optional expiresAt)
	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}
	skew := v.ClockSkew
	if skew == 0 {
		skew = 2 * time.Minute
	}
	issuedAtStr := tm.EffectiveIssuedAt()
	expiresAtStr := tm.EffectiveExpiresAt()
	if issuedAtStr == "" && !ardProfile {
		return errors.New("signature.issuedAt is required")
	}
	var issuedAt time.Time
	if issuedAtStr != "" {
		var err error
		issuedAt, err = time.Parse(time.RFC3339, issuedAtStr)
		if err != nil {
			return fmt.Errorf("invalid signature.issuedAt %q: %w", issuedAtStr, err)
		}
		if now.Add(skew).Before(issuedAt) {
			return fmt.Errorf("signature issuedAt %s is in the future", issuedAtStr)
		}
	}
	if expiresAtStr != "" {
		expiresAt, err := time.Parse(time.RFC3339, expiresAtStr)
		if err != nil {
			return fmt.Errorf("invalid signature.expiresAt %q: %w", expiresAtStr, err)
		}
		if !issuedAt.IsZero() && !expiresAt.After(issuedAt) {
			return errors.New("signature.expiresAt must be after signature.issuedAt")
		}
		if !now.Add(-skew).Before(expiresAt) {
			return fmt.Errorf("signature expired at %s", expiresAtStr)
		}
	}

	// Enforce Entry Release Coverage (AI Catalog v0.9.0 §Entry Release Coverage)
	if tm.Subject == nil {
		return errors.New("signed trustManifest is missing subject")
	}
	if entry != nil {
		if entry.Digest == "" {
			return errors.New("entry carrying a signed trustManifest must specify entry.digest")
		}
		if tm.Subject.Identifier != entry.Identifier {
			return fmt.Errorf("subject.identifier %q does not match entry.identifier %q", tm.Subject.Identifier, entry.Identifier)
		}
		if tm.Subject.Type != entry.Type {
			return fmt.Errorf("subject.type %q does not match entry.type %q", tm.Subject.Type, entry.Type)
		}
		if tm.Subject.Digest != entry.Digest {
			return fmt.Errorf("subject.digest %q does not match entry.digest %q", tm.Subject.Digest, entry.Digest)
		}
		if tm.Subject.Version != entry.Version {
			return fmt.Errorf("subject.version %q does not match entry.version %q (version relabeling rejected)", tm.Subject.Version, entry.Version)
		}
		// If inline data is present, verify its JCS SHA-256 digest matches entry.Digest
		if len(entry.Data) > 0 && string(entry.Data) != "null" {
			computed, err := ComputeInlineDataDigest(entry.Data)
			if err != nil {
				return fmt.Errorf("compute inline data digest: %w", err)
			}
			if computed != entry.Digest {
				return fmt.Errorf("inline artifact digest mismatch: computed %s, expected %s", computed, entry.Digest)
			}
		}
	}

	// Parse detached compact JWS (`encodedHeader..encodedSig`)
	parts := strings.Split(sig.JWS, ".")
	if len(parts) != 3 || parts[1] != "" {
		return errors.New("invalid detached JWS format: expected encodedProtectedHeader..encodedSignature")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("decode JWS protected header: %w", err)
	}

	// Inspect raw header map first to reject prohibited key-injection headers (jku, jwk, x5u, x5c, b64)
	var rawHeader map[string]any
	if err := json.Unmarshal(headerBytes, &rawHeader); err != nil {
		return fmt.Errorf("unmarshal JWS protected header: %w", err)
	}
	for _, forbidden := range []string{"jku", "jwk", "x5u", "x5c", "b64"} {
		if _, exists := rawHeader[forbidden]; exists {
			return fmt.Errorf("forbidden JWS header parameter %q present", forbidden)
		}
	}

	var header jwsProtectedHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return fmt.Errorf("parse JWS header: %w", err)
	}
	// Allowlisted algorithms only (rejects alg: none, HS*, RS*, etc.). AI Catalog v0.9.0 mandates
	// ES256; the ARD v0.91 string profile additionally permits EdDSA (Ed25519).
	switch {
	case header.Alg == "ES256":
	case header.Alg == "EdDSA" && ardProfile:
	case ardProfile:
		return fmt.Errorf("rejected JWS alg %q: only ES256 or EdDSA is permitted for ARD detached JWS", header.Alg)
	default:
		return fmt.Errorf("rejected JWS alg %q: only ES256 is permitted", header.Alg)
	}
	// AI Catalog requires typ; ARD v0.91 headers carry only {alg, kid} (typ optional if present).
	if header.Typ != v1alpha1.JWSTypeTrustManifest && !(ardProfile && header.Typ == "") {
		return fmt.Errorf("rejected JWS typ %q: expected %q", header.Typ, v1alpha1.JWSTypeTrustManifest)
	}
	if len(header.Crit) > 0 {
		return fmt.Errorf("unsupported critical JWS header parameters: %v", header.Crit)
	}
	// Verify kid is exact signer + "#" + non-empty fragment with no path/query
	if !strings.HasPrefix(header.Kid, signer+"#") {
		return fmt.Errorf("JWS kid %q must start with signer %q followed by '#'", header.Kid, signer)
	}
	fragment := strings.TrimPrefix(header.Kid, signer+"#")
	if fragment == "" || strings.ContainsAny(fragment, "/?#") {
		return fmt.Errorf("invalid JWS kid fragment in %q", header.Kid)
	}

	if v.KeyResolver == nil {
		return errors.New("no KeyResolver configured on Verifier")
	}

	payloadBytes, err := CanonicalizeTrustManifestPayload(tm)
	if err != nil {
		return fmt.Errorf("canonicalize payload for verification: %w", err)
	}
	encodedPayload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signingInput := []byte(parts[0] + "." + encodedPayload)

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("decode JWS signature bytes: %w", err)
	}
	if len(sigBytes) != 64 {
		return fmt.Errorf("invalid %s signature length %d (expected 64 bytes)", header.Alg, len(sigBytes))
	}

	if header.Alg == "EdDSA" {
		edResolver, ok := v.KeyResolver.(Ed25519KeyResolver)
		if !ok {
			return errors.New("configured KeyResolver cannot resolve Ed25519 keys for EdDSA signatures")
		}
		edKey, err := edResolver.ResolveEd25519Key(ctx, signer, header.Kid)
		if err != nil {
			return fmt.Errorf("resolve signer key: %w", err)
		}
		if !ed25519.Verify(edKey, signingInput, sigBytes) {
			return errors.New("EdDSA JWS cryptographic signature verification failed")
		}
		return nil
	}

	pubKey, err := v.KeyResolver.ResolveP256Key(ctx, signer, header.Kid)
	if err != nil {
		return fmt.Errorf("resolve signer key: %w", err)
	}
	r := new(big.Int).SetBytes(sigBytes[:32])
	s := new(big.Int).SetBytes(sigBytes[32:])
	digest := sha256.Sum256(signingInput)
	if !ecdsa.Verify(pubKey, digest[:], r, s) {
		return errors.New("ES256 JWS cryptographic signature verification failed")
	}
	return nil
}

// selectLatestManifestsByContributor implements AI Catalog ADR-0028 §Publish and select updates:
// when an entry carries multiple manifests from the same contributor identity for the same release,
// the verifier selects the contributor's most recent manifest by comparing `signature.issuedAt` timestamps.
func selectLatestManifestsByContributor(manifests []v1alpha1.TrustManifest) []v1alpha1.TrustManifest {
	if len(manifests) <= 1 {
		return manifests
	}
	selected := make([]v1alpha1.TrustManifest, 0, len(manifests))
	indexByContributor := make(map[string]int, len(manifests))

	for _, tm := range manifests {
		id := tm.EffectiveIdentity()
		if id == "" {
			selected = append(selected, tm)
			continue
		}
		prevIdx, exists := indexByContributor[id]
		if !exists {
			indexByContributor[id] = len(selected)
			selected = append(selected, tm)
			continue
		}
		// Compare issuedAt timestamps if both have signatures
		prevTM := selected[prevIdx]
		if tm.Signature != nil && prevTM.Signature != nil {
			newTime, err1 := time.Parse(time.RFC3339, tm.EffectiveIssuedAt())
			oldTime, err2 := time.Parse(time.RFC3339, prevTM.EffectiveIssuedAt())
			if err1 == nil && err2 == nil && newTime.After(oldTime) {
				selected[prevIdx] = tm
			}
		} else if tm.Signature != nil && prevTM.Signature == nil {
			selected[prevIdx] = tm
		}
	}
	return selected
}

func isTrustedEvaluator(contributor string, trustedList []string) bool {
	if len(trustedList) == 0 {
		return true
	}
	for _, t := range trustedList {
		if strings.EqualFold(t, contributor) {
			return true
		}
	}
	return false
}

// VerifyEntry validates an ArdEntry against ARD §4.2/§4.5, AI Catalog v0.9.0 Layer 2 (ADR-0028/ADR-0029),
// and an AgentTrustPolicySpec (including build-time provenance, evaluation thresholds, runtime trust extensions,
// and composite `basedOnManifests` digest chaining).
func (v *Verifier) VerifyEntry(
	ctx context.Context,
	entry *v1alpha1.ArdEntry,
	policy *v1alpha1.AgentTrustPolicySpec,
) (*VerificationResult, error) {
	warnings, err := v1alpha1.ValidateArdEntry(entry)
	if err != nil {
		return nil, err
	}
	parsedURN, err := v1alpha1.ParseURN(entry.Identifier)
	if err != nil {
		return nil, err
	}

	res := &VerificationResult{
		PublisherDomain: parsedURN.Publisher,
		Warnings:        warnings,
	}

	if policy != nil && len(policy.AllowedPublishers) > 0 {
		allowed := false
		for _, p := range policy.AllowedPublishers {
			if strings.EqualFold(p, parsedURN.Publisher) {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, fmt.Errorf("publisher %q is not in policy allowedPublishers %v", parsedURN.Publisher, policy.AllowedPublishers)
		}
	}

	manifests := selectLatestManifestsByContributor(entry.AllTrustManifests())
	if len(manifests) == 0 {
		if policy != nil && (policy.RequireSignedManifest ||
			policy.RequirePublisherBinding ||
			policy.EvaluationRequirements.RequireEvaluationReport ||
			policy.RequireRuntimeEvaluation ||
			policy.MinimumRuntimeTrustScore > 0 ||
			len(policy.AllowedRuntimeVerdicts) > 0) {
			return nil, fmt.Errorf("entry %q has no trustManifest, but policy requires cryptographic trust verification", entry.Identifier)
		}
		res.Verified = true
		return res, nil
	}

	var (
		publisherBound          bool
		signedCount             int
		attestTypes             = make(map[string]bool)
		bestEvalCard            *v1alpha1.EvaluationReportCard
		verifiedManifestDigests = make(map[string]string, len(manifests))
		hasRuntimeExt           bool
		hasRuntimeExpiresAt     bool
	)

	// Pass 1: Verify cryptographic signatures, publisher binding (Step 2), and contributor profiles (Step 3)
	for i := range manifests {
		tm := &manifests[i]
		effID := tm.EffectiveIdentity()
		_, bindErr := VerifyPublisherAuthorityBinding(entry.Identifier, effID)
		isPublisher := bindErr == nil

		if isPublisher {
			if tm.Signature != nil {
				if err := v.VerifyTrustManifestSignature(ctx, entry, tm); err != nil {
					return nil, fmt.Errorf("publisher trustManifest[%d] signature verification failed: %w", i, err)
				}
				mDigest, err := ComputeTrustManifestDigest(tm)
				if err != nil {
					return nil, fmt.Errorf("compute publisher trustManifest[%d] digest: %w", i, err)
				}
				verifiedManifestDigests[effID] = mDigest
				signedCount++
				publisherBound = true
				res.AuthenticatedBy = tm.Signature.Signer
			} else if policy == nil || !policy.RequireSignedManifest {
				publisherBound = true
				res.AuthenticatedBy = effID
			}
		} else if tm.Signature != nil {
			// Independent third-party contributor/evaluator manifest (AI Catalog v0.9.0 did:web Signer Profile)
			if err := v.VerifyTrustManifestSignature(ctx, entry, tm); err != nil {
				return nil, fmt.Errorf("contributor trustManifest[%d] (%s) signature verification failed: %w", i, effID, err)
			}
			mDigest, err := ComputeTrustManifestDigest(tm)
			if err != nil {
				return nil, fmt.Errorf("compute contributor trustManifest[%d] digest: %w", i, err)
			}
			verifiedManifestDigests[effID] = mDigest
			signedCount++
			res.EvaluatedBy = append(res.EvaluatedBy, effID)
		} else if policy != nil && (policy.RequirePublisherBinding || policy.RequireSignedManifest) {
			return nil, bindErr
		}

		var trustedEvaluators []string
		if policy != nil {
			trustedEvaluators = policy.TrustedEvaluators
		}
		evaluatorTrusted := isTrustedEvaluator(effID, trustedEvaluators)

		// Publisher or trusted evaluators can contribute attestations and evaluation report cards
		if isPublisher || evaluatorTrusted {
			for _, att := range tm.Attestations {
				attestTypes[att.Type] = true
			}
			if tm.EvaluationReportCard != nil {
				bestEvalCard = tm.EvaluationReportCard
				res.EvaluationScore = tm.EvaluationReportCard.OverallScore
			}
		}

		// Extract runtime/composite evaluation from https://trusted-discovery.example.org/agent-trust/v1
		if evaluatorTrusted {
			ext, err := tm.ParseAgentTrustExtension()
			if err != nil {
				return nil, fmt.Errorf("trustManifest[%d] (%s): %w", i, effID, err)
			}
			if ext != nil {
				hasRuntimeExt = true
				if tm.Signature != nil && tm.Signature.ExpiresAt != "" {
					hasRuntimeExpiresAt = true
				}
				if score, ok := ext.EffectiveScore(); ok {
					res.RuntimeTrustScore = score
				}
				if ext.Verdict != "" {
					res.RuntimeVerdict = ext.Verdict
				}
			}
		}
	}

	// Pass 2: Verify composite `basedOnManifests` cryptographic digest links
	for i := range manifests {
		tm := &manifests[i]
		for _, ref := range tm.BasedOnManifests {
			refID := ref.EffectiveIdentity()
			actualDigest, ok := verifiedManifestDigests[refID]
			if !ok {
				return nil, fmt.Errorf("composite trustManifest[%d] (%s) references basedOnManifests contributor %q which is not present or not verified in entry.trustManifests", i, tm.EffectiveIdentity(), refID)
			}
			if actualDigest != ref.Digest {
				return nil, fmt.Errorf("composite trustManifest[%d] (%s) basedOnManifests digest mismatch for contributor %q: expected %s, computed %s", i, tm.EffectiveIdentity(), refID, ref.Digest, actualDigest)
			}
		}
	}

	if policy != nil {
		if policy.RequireSignedManifest && signedCount == 0 {
			return nil, fmt.Errorf("policy requires a verified signed trustManifest on entry %q", entry.Identifier)
		}
		if policy.RequirePublisherBinding && !publisherBound {
			return nil, fmt.Errorf("entry %q lacks a publisher-authorized trustManifest matching %q (ARD §4.5.1)", entry.Identifier, parsedURN.Publisher)
		}
		for _, reqAtt := range policy.RequiredAttestationTypes {
			if !attestTypes[reqAtt] {
				return nil, fmt.Errorf("entry %q is missing required attestation type %q", entry.Identifier, reqAtt)
			}
		}
		if err := EvaluateReportPolicy(bestEvalCard, &policy.EvaluationRequirements); err != nil {
			return nil, fmt.Errorf("evaluation report verification failed for %q: %w", entry.Identifier, err)
		}
		if policy.RequireRuntimeEvaluation {
			if !hasRuntimeExt {
				return nil, fmt.Errorf("entry %q is missing required runtime trust evaluation (%s)", entry.Identifier, v1alpha1.AgentTrustExtensionURI)
			}
			if !hasRuntimeExpiresAt {
				return nil, fmt.Errorf("entry %q runtime trust evaluation must specify signature.expiresAt for temporal decay enforcement", entry.Identifier)
			}
		}
		if policy.MinimumRuntimeTrustScore > 0 {
			if !hasRuntimeExt {
				return nil, fmt.Errorf("entry %q is missing runtime trust score (minimum required: %.2f)", entry.Identifier, policy.MinimumRuntimeTrustScore)
			}
			if res.RuntimeTrustScore < policy.MinimumRuntimeTrustScore {
				return nil, fmt.Errorf("entry %q runtime trust score %.2f is below minimum required %.2f", entry.Identifier, res.RuntimeTrustScore, policy.MinimumRuntimeTrustScore)
			}
		}
		if len(policy.AllowedRuntimeVerdicts) > 0 {
			if res.RuntimeVerdict == "" {
				return nil, fmt.Errorf("entry %q is missing runtime verdict (allowed: %v)", entry.Identifier, policy.AllowedRuntimeVerdicts)
			}
			verdictAllowed := false
			for _, allowedV := range policy.AllowedRuntimeVerdicts {
				if strings.EqualFold(allowedV, res.RuntimeVerdict) {
					verdictAllowed = true
					break
				}
			}
			if !verdictAllowed {
				return nil, fmt.Errorf("entry %q runtime verdict %q is not in allowedRuntimeVerdicts %v", entry.Identifier, res.RuntimeVerdict, policy.AllowedRuntimeVerdicts)
			}
		}
	}

	res.Verified = true
	res.VerifiedManifests = signedCount
	return res, nil
}

// EvaluateReportPolicy checks an EvaluationReportCard against EvaluationPolicyRequirements.
func EvaluateReportPolicy(card *v1alpha1.EvaluationReportCard, req *v1alpha1.EvaluationPolicyRequirements) error {
	if req == nil {
		return nil
	}
	hasConstraints := req.RequireEvaluationReport || req.MinOverallScore > 0 || len(req.MinPillarScores) > 0 || len(req.RequiredSignals) > 0
	if !hasConstraints {
		return nil
	}
	if card == nil {
		return errors.New("missing EvaluationReportCard required by policy")
	}
	if !card.Passed {
		return fmt.Errorf("evaluation report card %q marked passed=false", card.ReportID)
	}
	if card.OverallScore < req.MinOverallScore {
		return fmt.Errorf("evaluation overallScore %.1f is below minimum required %.1f", card.OverallScore, req.MinOverallScore)
	}
	for pillar, minScore := range req.MinPillarScores {
		actual, ok := card.PillarScores[pillar]
		if !ok {
			return fmt.Errorf("evaluation report card is missing score for pillar %s", pillar)
		}
		if actual < minScore {
			return fmt.Errorf("evaluation pillar %s score %.1f is below minimum required %.1f", pillar, actual, minScore)
		}
	}
	if len(req.RequiredSignals) > 0 {
		passedSignals := make(map[string]bool, len(card.SignalResults))
		for _, sig := range card.SignalResults {
			if sig.Passed {
				passedSignals[sig.SignalID] = true
			}
		}
		for _, reqSig := range req.RequiredSignals {
			if !passedSignals[reqSig] {
				return fmt.Errorf("required evaluation signal %q did not pass", reqSig)
			}
		}
	}
	return nil
}

// --- Substrate (ate.dev) `ate-idp-server` SPIFFE & `actorJwt` Identity Verification ---

// ActorJWTClaims represents the JWT claims minted by Substrate's `ate-idp-server` for an Actor.
type ActorJWTClaims struct {
	Issuer    string `json:"iss"`
	Subject   string `json:"sub"` // SPIFFE ID: spiffe://<trust-domain>/<atespace>/<actor-id>
	Audience  string `json:"aud"`
	Atespace  string `json:"atespace"`
	ActorID   string `json:"actor_id"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

// MintActorJWT signs a short-lived ES256 `actorJwt` representing a Substrate sandboxed Actor.
func MintActorJWT(priv *ecdsa.PrivateKey, kid string, claims ActorJWTClaims) (string, error) {
	if priv == nil || priv.Curve != elliptic.P256() {
		return "", errors.New("ES256 requires a P-256 private key")
	}
	header := map[string]string{
		"alg": "ES256",
		"typ": "JWT",
		"kid": kid,
	}
	hBytes, err := CanonicalizeJSON(header)
	if err != nil {
		return "", err
	}
	cBytes, err := CanonicalizeJSON(claims)
	if err != nil {
		return "", err
	}
	encH := base64.RawURLEncoding.EncodeToString(hBytes)
	encC := base64.RawURLEncoding.EncodeToString(cBytes)
	signingInput := encH + "." + encC
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyActorJWT verifies a Substrate `actorJwt` using a hardcoded ES256 algorithm check,
// validates expiration (`exp`) and SPIFFE ID format (`spiffe://<trust-domain>/<atespace>/<actor>`).
func VerifyActorJWT(token string, pub *ecdsa.PublicKey, expectedTrustDomain string, now time.Time) (*ActorJWTClaims, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return nil, errors.New("invalid P-256 verification key")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed JWT: expected 3 segments")
	}
	hBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode JWT header: %w", err)
	}
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(hBytes, &header); err != nil {
		return nil, fmt.Errorf("unmarshal JWT header: %w", err)
	}
	// Reject 'none' or any non-ES256 algorithm
	if header.Alg != "ES256" {
		return nil, fmt.Errorf("rejected JWT alg %q: only ES256 is permitted", header.Alg)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != 64 {
		return nil, errors.New("invalid ES256 JWT signature encoding")
	}
	r := new(big.Int).SetBytes(sigBytes[:32])
	s := new(big.Int).SetBytes(sigBytes[32:])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return nil, errors.New("actorJwt ES256 signature verification failed")
	}

	cBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode JWT claims: %w", err)
	}
	var claims ActorJWTClaims
	if err := json.Unmarshal(cBytes, &claims); err != nil {
		return nil, fmt.Errorf("unmarshal JWT claims: %w", err)
	}
	if claims.ExpiresAt <= 0 || now.Unix() >= claims.ExpiresAt {
		return nil, errors.New("actorJwt has expired or is missing exp claim")
	}
	expectedPrefix := "spiffe://" + strings.ToLower(expectedTrustDomain) + "/"
	if !strings.HasPrefix(claims.Subject, expectedPrefix) {
		return nil, fmt.Errorf("actorJwt subject %q does not match expected SPIFFE trust domain %q", claims.Subject, expectedTrustDomain)
	}
	return &claims, nil
}
