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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google-agentic-trust/trusted-discovery/api/v1alpha1"
)

// PublicKeyJWK represents a JSON Web Key (RFC 7517) for an ECDSA P-256 (`kty: EC`) or
// Ed25519 (`kty: OKP`, RFC 8037) public key.
type PublicKeyJWK struct {
	Kty string `json:"kty"`           // "EC" or "OKP"
	Crv string `json:"crv"`           // "P-256" or "Ed25519"
	Alg string `json:"alg,omitempty"` // "ES256" or "EdDSA"
	Use string `json:"use,omitempty"` // "sig"
	Kid string `json:"kid,omitempty"`
	X   string `json:"x"`
	Y   string `json:"y,omitempty"`
}

// DecodeEd25519PublicKeyJWK parses and validates an Ed25519 public key from an RFC 8037 OKP JWK.
func DecodeEd25519PublicKeyJWK(jwk *PublicKeyJWK) (ed25519.PublicKey, error) {
	if jwk == nil {
		return nil, errors.New("publicKeyJwk is nil")
	}
	if jwk.Kty != "OKP" || jwk.Crv != "Ed25519" {
		return nil, fmt.Errorf("unsupported JWK key type kty=%q crv=%q (expected OKP Ed25519)", jwk.Kty, jwk.Crv)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil || len(xBytes) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 JWK x value")
	}
	return ed25519.PublicKey(xBytes), nil
}

// DIDVerificationMethod represents a verification method entry in a W3C DID Document.
type DIDVerificationMethod struct {
	ID           string        `json:"id"`
	Type         string        `json:"type"` // "JsonWebKey2020" or "JsonWebKey"
	Controller   string        `json:"controller"`
	PublicKeyJWK *PublicKeyJWK `json:"publicKeyJwk,omitempty"`
}

// DIDDocument represents a W3C Decentralized Identifier (DID) v1.0 Document served at `/.well-known/did.json`.
type DIDDocument struct {
	Context            []string                `json:"@context"`
	ID                 string                  `json:"id"`
	VerificationMethod []DIDVerificationMethod `json:"verificationMethod,omitempty"`
	AssertionMethod    []any                   `json:"assertionMethod,omitempty"`
}

// EncodeP256PublicKeyJWK converts an ECDSA P-256 public key into a RFC 7517 PublicKeyJWK.
func EncodeP256PublicKeyJWK(kid string, pub *ecdsa.PublicKey) (*PublicKeyJWK, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return nil, errors.New("public key must be a valid P-256 ECDSA key")
	}
	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	pub.X.FillBytes(xBytes)
	pub.Y.FillBytes(yBytes)
	return &PublicKeyJWK{
		Kty: "EC",
		Crv: "P-256",
		Alg: "ES256",
		Use: "sig",
		Kid: kid,
		X:   base64.RawURLEncoding.EncodeToString(xBytes),
		Y:   base64.RawURLEncoding.EncodeToString(yBytes),
	}, nil
}

// DecodeP256PublicKeyJWK parses and validates an ECDSA P-256 public key from a PublicKeyJWK.
func DecodeP256PublicKeyJWK(jwk *PublicKeyJWK) (*ecdsa.PublicKey, error) {
	if jwk == nil {
		return nil, errors.New("publicKeyJwk is nil")
	}
	if jwk.Kty != "EC" || jwk.Crv != "P-256" {
		return nil, fmt.Errorf("unsupported JWK key type kty=%q crv=%q (expected EC P-256)", jwk.Kty, jwk.Crv)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil || len(xBytes) != 32 {
		return nil, errors.New("invalid P-256 JWK x coordinate")
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil || len(yBytes) != 32 {
		return nil, errors.New("invalid P-256 JWK y coordinate")
	}
	curve := elliptic.P256()
	x := new(big.Int).SetBytes(xBytes)
	y := new(big.Int).SetBytes(yBytes)
	if !curve.IsOnCurve(x, y) {
		return nil, errors.New("JWK (x, y) point is not on the P-256 curve")
	}
	return &ecdsa.PublicKey{
		Curve: curve,
		X:     x,
		Y:     y,
	}, nil
}

// ExportDIDDocument constructs a W3C DID v1.0 Document for `did` containing all provided
// `kid -> *ecdsa.PublicKey` mappings authorized under `assertionMethod`.
func ExportDIDDocument(did string, keys map[string]*ecdsa.PublicKey) (*DIDDocument, error) {
	if !strings.HasPrefix(did, "did:web:") {
		return nil, fmt.Errorf("DID %q must start with did:web:", did)
	}
	kids := make([]string, 0, len(keys))
	for k := range keys {
		kids = append(kids, k)
	}
	sort.Strings(kids)

	doc := &DIDDocument{
		Context: []string{
			"https://www.w3.org/ns/did/v1",
			"https://w3id.org/security/suites/jws-2020/v1",
		},
		ID: did,
	}
	for _, kid := range kids {
		pub := keys[kid]
		jwk, err := EncodeP256PublicKeyJWK(kid, pub)
		if err != nil {
			return nil, err
		}
		controller := did
		if idx := strings.IndexByte(kid, '#'); idx > 0 {
			controller = kid[:idx]
		}
		doc.VerificationMethod = append(doc.VerificationMethod, DIDVerificationMethod{
			ID:           kid,
			Type:         "JsonWebKey2020",
			Controller:   controller,
			PublicKeyJWK: jwk,
		})
		doc.AssertionMethod = append(doc.AssertionMethod, kid)
	}
	return doc, nil
}

// didWebPathSegment restricts optional did:web path segments to a conservative, unreserved set.
var didWebPathSegment = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// DIDWebURL converts a `did:web` identifier into its authoritative HTTPS DID document URL per
// W3C did:web §3.2 (Read) and AI Catalog v0.9.0 §The did:web Signer Profile:
//
//   - `did:web:<domain>`            -> `https://<domain>/.well-known/did.json`
//   - `did:web:<domain>:<p1>:<p2>`  -> `https://<domain>/<p1>/<p2>/did.json`
//
// Percent-encoded ports (`%3A`) and any uppercase, empty, or non-unreserved segments are rejected
// so resolution can never be redirected to a non-default port or path-traversal target.
func DIDWebURL(signerDID string) (string, error) {
	if !strings.HasPrefix(signerDID, "did:web:") {
		return "", fmt.Errorf("signer %q is not a did:web identifier", signerDID)
	}
	rest := strings.TrimPrefix(signerDID, "did:web:")
	if rest == "" || rest != strings.ToLower(rest) || strings.Contains(rest, "%") || strings.Contains(rest, "/") {
		return "", fmt.Errorf("invalid did:web identifier %q: must be lowercase with no percent-encoding, port, or '/'", signerDID)
	}
	segments := strings.Split(rest, ":")
	domain := segments[0]
	if err := v1alpha1.ValidatePublisherDomain(domain); err != nil {
		return "", fmt.Errorf("invalid domain in %q: %w", signerDID, err)
	}
	if len(segments) == 1 {
		return "https://" + domain + "/.well-known/did.json", nil
	}
	for _, seg := range segments[1:] {
		if !didWebPathSegment.MatchString(seg) || seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid did:web path segment %q in %q", seg, signerDID)
		}
	}
	return "https://" + domain + "/" + strings.Join(segments[1:], "/") + "/did.json", nil
}

type cachedDIDDoc struct {
	doc       *DIDDocument
	expiresAt time.Time
}

// DIDWebKeyResolver resolves `did:web:<domain>#<key-id>` keys over HTTPS (`/.well-known/did.json`)
// with SSRF protection, `assertionMethod` authorization checks, and in-memory TTL caching.
type DIDWebKeyResolver struct {
	FetchFunc func(ctx context.Context, rawURL string) ([]byte, error)
	CacheTTL  time.Duration
	Now       func() time.Time

	mu    sync.RWMutex
	cache map[string]cachedDIDDoc
}

// NewDIDWebKeyResolver creates a DIDWebKeyResolver using SSRF-safe HTTPS fetching (`SafeFetchBytes`).
func NewDIDWebKeyResolver(timeout time.Duration, cacheTTL time.Duration) *DIDWebKeyResolver {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if cacheTTL <= 0 {
		cacheTTL = 5 * time.Minute
	}
	safeClient := NewSafeHTTPClient(timeout)
	return &DIDWebKeyResolver{
		FetchFunc: func(ctx context.Context, rawURL string) ([]byte, error) {
			return SafeFetchBytes(ctx, safeClient, rawURL, DefaultMaxFetchBytes)
		},
		CacheTTL: cacheTTL,
		Now:      time.Now,
		cache:    make(map[string]cachedDIDDoc),
	}
}

// ResolveP256Key resolves and validates the ECDSA P-256 public key for `(signer, kid)` from the
// signer's `/.well-known/did.json` document, enforcing AI Catalog v0.9.0 `assertionMethod` rules.
func (r *DIDWebKeyResolver) ResolveP256Key(ctx context.Context, signer, kid string) (*ecdsa.PublicKey, error) {
	if !strings.HasPrefix(kid, signer+"#") || len(kid) <= len(signer)+1 {
		return nil, fmt.Errorf("kid %q does not belong to signer %q", kid, signer)
	}
	didURL, err := DIDWebURL(signer)
	if err != nil {
		return nil, err
	}

	doc, err := r.getDIDDocument(ctx, signer, didURL)
	if err != nil {
		return nil, err
	}
	return ExtractAuthorizedP256Key(doc, signer, kid)
}

func (r *DIDWebKeyResolver) getDIDDocument(ctx context.Context, signer, didURL string) (*DIDDocument, error) {
	now := time.Now()
	if r.Now != nil {
		now = r.Now()
	}

	r.mu.RLock()
	cached, ok := r.cache[signer]
	r.mu.RUnlock()
	if ok && now.Before(cached.expiresAt) {
		return cached.doc, nil
	}

	if r.FetchFunc == nil {
		return nil, errors.New("DIDWebKeyResolver FetchFunc is not configured")
	}
	rawBytes, err := r.FetchFunc(ctx, didURL)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", didURL, err)
	}
	var doc DIDDocument
	if err := json.Unmarshal(rawBytes, &doc); err != nil {
		return nil, fmt.Errorf("parse DID document from %s: %w", didURL, err)
	}
	if doc.ID != signer {
		return nil, fmt.Errorf("DID document id %q does not match expected signer %q", doc.ID, signer)
	}

	ttl := r.CacheTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	r.mu.Lock()
	r.cache[signer] = cachedDIDDoc{
		doc:       &doc,
		expiresAt: now.Add(ttl),
	}
	r.mu.Unlock()
	return &doc, nil
}

// ExtractAuthorizedP256Key verifies that `kid` is authorized under `doc.AssertionMethod` and
// returns its decoded ECDSA P-256 public key.
func ExtractAuthorizedP256Key(doc *DIDDocument, signer, kid string) (*ecdsa.PublicKey, error) {
	jwk, err := extractAuthorizedJWK(doc, signer, kid)
	if err != nil {
		return nil, err
	}
	return DecodeP256PublicKeyJWK(jwk)
}

// ExtractAuthorizedEd25519Key verifies that `kid` is authorized under `doc.AssertionMethod` and
// returns its decoded Ed25519 public key.
func ExtractAuthorizedEd25519Key(doc *DIDDocument, signer, kid string) (ed25519.PublicKey, error) {
	jwk, err := extractAuthorizedJWK(doc, signer, kid)
	if err != nil {
		return nil, err
	}
	return DecodeEd25519PublicKeyJWK(jwk)
}

// extractAuthorizedJWK locates the `assertionMethod`-authorized verification method for `kid`.
func extractAuthorizedJWK(doc *DIDDocument, signer, kid string) (*PublicKeyJWK, error) {
	if doc == nil {
		return nil, errors.New("DID document is nil")
	}
	if doc.ID != signer {
		return nil, fmt.Errorf("DID document id %q does not match signer %q", doc.ID, signer)
	}

	fragment := strings.TrimPrefix(kid, signer) // e.g., "#key-1"
	authorized := false

	// Check assertionMethod for either a string reference ("did:web:acme.com#key-1" or "#key-1")
	// or an inline verification method object.
	for _, entry := range doc.AssertionMethod {
		switch v := entry.(type) {
		case string:
			if v == kid || v == fragment {
				authorized = true
			}
		case map[string]any:
			idVal, _ := v["id"].(string)
			if idVal == kid || idVal == fragment {
				rawVM, err := json.Marshal(v)
				if err == nil {
					var vm DIDVerificationMethod
					if json.Unmarshal(rawVM, &vm) == nil && vm.PublicKeyJWK != nil {
						if vm.Controller != "" && vm.Controller != signer {
							return nil, fmt.Errorf("verificationMethod %q controller %q does not match signer %q", kid, vm.Controller, signer)
						}
						return vm.PublicKeyJWK, nil
					}
				}
			}
		}
	}

	if !authorized {
		return nil, fmt.Errorf("key %q is not authorized under assertionMethod in DID document for %q", kid, signer)
	}

	for _, vm := range doc.VerificationMethod {
		if vm.ID == kid || vm.ID == fragment {
			if vm.Controller != "" && vm.Controller != signer {
				return nil, fmt.Errorf("verificationMethod %q controller %q does not match signer %q", kid, vm.Controller, signer)
			}
			if vm.PublicKeyJWK == nil {
				return nil, fmt.Errorf("verificationMethod %q has no publicKeyJwk", kid)
			}
			return vm.PublicKeyJWK, nil
		}
	}
	return nil, fmt.Errorf("key %q referenced in assertionMethod not found in verificationMethod of %q", kid, signer)
}

// ResolveEd25519Key resolves and validates the Ed25519 public key for `(signer, kid)` from the
// signer's `/.well-known/did.json` document (ARD v0.91 `EdDSA` JWS profile).
func (r *DIDWebKeyResolver) ResolveEd25519Key(ctx context.Context, signer, kid string) (ed25519.PublicKey, error) {
	if !strings.HasPrefix(kid, signer+"#") || len(kid) <= len(signer)+1 {
		return nil, fmt.Errorf("kid %q does not belong to signer %q", kid, signer)
	}
	didURL, err := DIDWebURL(signer)
	if err != nil {
		return nil, err
	}
	doc, err := r.getDIDDocument(ctx, signer, didURL)
	if err != nil {
		return nil, err
	}
	return ExtractAuthorizedEd25519Key(doc, signer, kid)
}

// FallbackKeyResolver chains multiple KeyResolvers in order (e.g., StaticKeyResolver followed by DIDWebKeyResolver).
type FallbackKeyResolver struct {
	Resolvers []KeyResolver
}

// ResolveP256Key attempts each configured KeyResolver in order.
func (f *FallbackKeyResolver) ResolveP256Key(ctx context.Context, signer, kid string) (*ecdsa.PublicKey, error) {
	var lastErr error
	for _, res := range f.Resolvers {
		if res == nil {
			continue
		}
		pub, err := res.ResolveP256Key(ctx, signer, kid)
		if err == nil && pub != nil {
			return pub, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("no KeyResolver available for %q", kid)
}

// ResolveEd25519Key attempts each configured resolver that implements Ed25519KeyResolver in order.
func (f *FallbackKeyResolver) ResolveEd25519Key(ctx context.Context, signer, kid string) (ed25519.PublicKey, error) {
	var lastErr error
	for _, res := range f.Resolvers {
		edRes, ok := res.(Ed25519KeyResolver)
		if !ok {
			continue
		}
		pub, err := edRes.ResolveEd25519Key(ctx, signer, kid)
		if err == nil && len(pub) == ed25519.PublicKeySize {
			return pub, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("no Ed25519-capable KeyResolver available for %q", kid)
}
