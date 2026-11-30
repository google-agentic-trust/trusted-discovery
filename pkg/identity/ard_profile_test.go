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
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google-agentic-trust/trusted-discovery/api/v1alpha1"
)

// ardStringSigner reproduces the ARD v0.91 publisher flow: JCS(manifest without `signature`)
// signed as a detached compact JWS whose header carries only {alg, kid}.
func ardStringSigner(t *testing.T, unsigned map[string]any, alg, kid string, sign func([]byte) []byte) string {
	t.Helper()
	payload, err := CanonicalizeJSON(unsigned)
	if err != nil {
		t.Fatalf("canonicalize: %v", err)
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"alg":%q,"kid":%q}`, alg, kid)))
	signingInput := header + "." + base64.RawURLEncoding.EncodeToString(payload)
	return header + ".." + base64.RawURLEncoding.EncodeToString(sign([]byte(signingInput)))
}

func es256Sign(t *testing.T, priv *ecdsa.PrivateKey) func([]byte) []byte {
	return func(input []byte) []byte {
		d := sha256.Sum256(input)
		r, s, err := ecdsa.Sign(rand.Reader, priv, d[:])
		if err != nil {
			t.Fatalf("ecdsa sign: %v", err)
		}
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out
	}
}

type ed25519StaticResolver struct {
	*StaticKeyResolver
	ed map[string]ed25519.PublicKey
}

func (r *ed25519StaticResolver) ResolveEd25519Key(_ context.Context, signer, kid string) (ed25519.PublicKey, error) {
	if !strings.HasPrefix(kid, signer+"#") {
		return nil, fmt.Errorf("kid %q does not belong to %q", kid, signer)
	}
	pub, ok := r.ed[kid]
	if !ok {
		return nil, fmt.Errorf("unknown kid %q", kid)
	}
	return pub, nil
}

func TestSignatureStringAndObjectWireForms(t *testing.T) {
	var strSig v1alpha1.Signature
	if err := json.Unmarshal([]byte(`"abc..def"`), &strSig); err != nil {
		t.Fatalf("unmarshal string signature: %v", err)
	}
	if !strSig.IsARDDetachedJWS() || strSig.JWS != "abc..def" {
		t.Fatalf("unexpected decoded string signature: %+v", strSig)
	}
	round, _ := json.Marshal(strSig)
	if string(round) != `"abc..def"` {
		t.Errorf("ARD string signature must round-trip as a string, got %s", round)
	}

	var objSig v1alpha1.Signature
	if err := json.Unmarshal([]byte(`{"signer":"did:web:a.com","profile":"did-web-v1","issuedAt":"2026-01-01T00:00:00Z","jws":"x..y"}`), &objSig); err != nil {
		t.Fatalf("unmarshal object signature: %v", err)
	}
	if objSig.IsARDDetachedJWS() || objSig.Signer != "did:web:a.com" {
		t.Fatalf("unexpected decoded object signature: %+v", objSig)
	}
	round, _ = json.Marshal(objSig)
	if !strings.Contains(string(round), `"profile":"did-web-v1"`) {
		t.Errorf("object signature must round-trip as an object, got %s", round)
	}
}

func TestVerifyARDDetachedJWSStringProfile(t *testing.T) {
	ctx := context.Background()
	signer := "did:web:pub.example"
	kid := signer + "#key-es256-1"
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	// Unknown member `evaluationSummary` must survive into the signed payload (raw-bytes canonicalization).
	unsigned := map[string]any{
		"identity": signer,
		"issuedAt": "2026-01-01T00:00:00Z",
		"subject": map[string]any{
			"identifier": "urn:air:pub.example:mcp:weather",
			"type":       v1alpha1.MediaTypeMCPServerCard,
			"version":    "1.0.0",
			"digest":     "sha256:" + strings.Repeat("ab", 32),
		},
		"evaluationSummary": map[string]any{"verdict": "CONFORMANT", "checks": []any{"a", "b"}},
	}
	jws := ardStringSigner(t, unsigned, "ES256", kid, es256Sign(t, priv))

	docJSON, _ := json.Marshal(map[string]any{
		"identifier":    "urn:air:pub.example:mcp:weather",
		"type":          v1alpha1.MediaTypeMCPServerCard,
		"version":       "1.0.0",
		"url":           "https://pub.example/mcp",
		"digest":        "sha256:" + strings.Repeat("ab", 32),
		"trustManifest": mergeSig(unsigned, jws),
	})
	var entry v1alpha1.ArdEntry
	if err := json.Unmarshal(docJSON, &entry); err != nil {
		t.Fatalf("unmarshal entry: %v", err)
	}
	if entry.TrustManifest == nil || !entry.TrustManifest.Signature.IsARDDetachedJWS() {
		t.Fatalf("expected ARD string signature profile, got %+v", entry.TrustManifest)
	}

	resolver := NewStaticKeyResolver()
	resolver.RegisterKey(kid, &priv.PublicKey)
	verifier := NewVerifier(resolver)
	verifier.Now = func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) }

	if err := verifier.VerifyTrustManifestSignature(ctx, &entry, entry.TrustManifest); err != nil {
		t.Fatalf("expected ARD string-profile ES256 signature to verify, got: %v", err)
	}

	// Tampering with an unmodeled member must still break the signature.
	tampered := strings.Replace(string(docJSON), "CONFORMANT", "FAILED", 1)
	var tamperedEntry v1alpha1.ArdEntry
	if err := json.Unmarshal([]byte(tampered), &tamperedEntry); err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyTrustManifestSignature(ctx, &tamperedEntry, tamperedEntry.TrustManifest); err == nil {
		t.Error("expected tampered evaluationSummary to fail signature verification")
	}

	// alg:none is still rejected under the ARD profile.
	noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"` + kid + `"}`))
	var forged v1alpha1.ArdEntry
	_ = json.Unmarshal(docJSON, &forged)
	forged.TrustManifest.Signature.JWS = noneHeader + ".."
	if err := verifier.VerifyTrustManifestSignature(ctx, &forged, forged.TrustManifest); err == nil || !strings.Contains(err.Error(), "rejected JWS alg") {
		t.Errorf("expected alg:none rejection, got: %v", err)
	}
}

func TestVerifyARDDetachedJWSEdDSA(t *testing.T) {
	ctx := context.Background()
	signer := "did:web:pub.example"
	kid := signer + "#key-ed25519-1"
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)

	unsigned := map[string]any{
		"identity": signer,
		"issuedAt": "2026-01-01T00:00:00Z",
		"subject": map[string]any{
			"identifier": "urn:air:pub.example:agent:triage",
			"type":       v1alpha1.MediaTypeA2AAgentCard,
			"digest":     "sha256:" + strings.Repeat("cd", 32),
		},
	}
	jws := ardStringSigner(t, unsigned, "EdDSA", kid, func(in []byte) []byte { return ed25519.Sign(priv, in) })
	docJSON, _ := json.Marshal(map[string]any{
		"identifier":    "urn:air:pub.example:agent:triage",
		"type":          v1alpha1.MediaTypeA2AAgentCard,
		"url":           "https://pub.example/a2a",
		"digest":        "sha256:" + strings.Repeat("cd", 32),
		"trustManifest": mergeSig(unsigned, jws),
	})
	var entry v1alpha1.ArdEntry
	if err := json.Unmarshal(docJSON, &entry); err != nil {
		t.Fatal(err)
	}

	resolver := &ed25519StaticResolver{StaticKeyResolver: NewStaticKeyResolver(), ed: map[string]ed25519.PublicKey{kid: pub}}
	verifier := NewVerifier(resolver)
	verifier.Now = func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) }
	if err := verifier.VerifyTrustManifestSignature(ctx, &entry, entry.TrustManifest); err != nil {
		t.Fatalf("expected EdDSA ARD signature to verify, got: %v", err)
	}

	// A resolver without Ed25519 support must fail closed.
	plain := NewVerifier(NewStaticKeyResolver())
	plain.Now = verifier.Now
	if err := plain.VerifyTrustManifestSignature(ctx, &entry, entry.TrustManifest); err == nil {
		t.Error("expected EdDSA verification to fail without an Ed25519-capable resolver")
	}

	// EdDSA is not permitted for the AI Catalog object profile.
	objTM := *entry.TrustManifest
	objTM.Signature = &v1alpha1.Signature{Signer: signer, Profile: v1alpha1.ProfileDIDWebV1, IssuedAt: "2026-01-01T00:00:00Z", JWS: jws}
	if err := verifier.VerifyTrustManifestSignature(ctx, &entry, &objTM); err == nil || !strings.Contains(err.Error(), "only ES256 is permitted") {
		t.Errorf("expected EdDSA to be rejected for AI Catalog profile, got: %v", err)
	}
}

func TestDIDWebURLPathSegments(t *testing.T) {
	cases := map[string]string{
		"did:web:acme.com":                "https://acme.com/.well-known/did.json",
		"did:web:pages.example.org:trust": "https://pages.example.org/trust/did.json",
		"did:web:acme.com:teams:secops":   "https://acme.com/teams/secops/did.json",
		"did:web:acme.com%3A8443":         "",
		"did:web:acme.com:..":             "",
		"did:web:acme.com:":               "",
		"did:web:Acme.com:Trust":          "",
		"did:web:acme.com:a/b":            "",
	}
	for in, want := range cases {
		got, err := DIDWebURL(in)
		if want == "" {
			if err == nil {
				t.Errorf("%s: expected rejection, got %s", in, got)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("%s: got (%q, %v), want %q", in, got, err, want)
		}
	}
}

func TestDecodeEd25519PublicKeyJWK(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	jwk := &PublicKeyJWK{Kty: "OKP", Crv: "Ed25519", X: base64.RawURLEncoding.EncodeToString(pub)}
	got, err := DecodeEd25519PublicKeyJWK(jwk)
	if err != nil || !got.Equal(pub) {
		t.Fatalf("decode OKP JWK: %v", err)
	}
	if _, err := DecodeEd25519PublicKeyJWK(&PublicKeyJWK{Kty: "EC", Crv: "P-256", X: jwk.X, Y: jwk.X}); err == nil {
		t.Error("expected EC JWK to be rejected by Ed25519 decoder")
	}
	if _, err := DecodeP256PublicKeyJWK(jwk); err == nil {
		t.Error("expected OKP JWK to be rejected by P-256 decoder")
	}
}

func mergeSig(unsigned map[string]any, jws string) map[string]any {
	out := make(map[string]any, len(unsigned)+1)
	for k, v := range unsigned {
		out[k] = v
	}
	out["signature"] = jws
	return out
}
