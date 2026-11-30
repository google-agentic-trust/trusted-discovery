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
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestDIDWebKeyResolverAndExport(t *testing.T) {
	ctx := context.Background()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	signer := "did:web:acme.com"
	kid := "did:web:acme.com#release-key-2026"
	doc, err := ExportDIDDocument(signer, map[string]*ecdsa.PublicKey{
		kid: &priv.PublicKey,
	})
	if err != nil {
		t.Fatalf("ExportDIDDocument: %v", err)
	}
	docBytes, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}

	fetchCount := 0
	resolver := NewDIDWebKeyResolver(2*time.Second, 5*time.Minute)
	resolver.FetchFunc = func(_ context.Context, rawURL string) ([]byte, error) {
		fetchCount++
		if rawURL != "https://acme.com/.well-known/did.json" {
			return nil, fmt.Errorf("unexpected DID URL %q", rawURL)
		}
		return docBytes, nil
	}

	// 1. Valid key resolves and caches
	pub, err := resolver.ResolveP256Key(ctx, signer, kid)
	if err != nil {
		t.Fatalf("ResolveP256Key failed: %v", err)
	}
	if !pub.Equal(&priv.PublicKey) {
		t.Error("resolved public key does not match original P-256 public key")
	}
	if _, err := resolver.ResolveP256Key(ctx, signer, kid); err != nil {
		t.Fatal(err)
	}
	if fetchCount != 1 {
		t.Errorf("expected cached DID doc to be fetched once, got %d fetches", fetchCount)
	}

	// 2. Key not in assertionMethod is rejected
	docNoAssertion := *doc
	docNoAssertion.AssertionMethod = nil
	if _, err := ExtractAuthorizedP256Key(&docNoAssertion, signer, kid); err == nil || !strings.Contains(err.Error(), "not authorized under assertionMethod") {
		t.Errorf("expected missing assertionMethod to be rejected, got: %v", err)
	}

	// 3. Path-scoped did:web resolves per W3C did:web §3.2; percent-encoded ports are rejected
	if got, err := DIDWebURL("did:web:acme.com:subpath"); err != nil || got != "https://acme.com/subpath/did.json" {
		t.Errorf("expected path-scoped did:web to resolve to /subpath/did.json, got (%q, %v)", got, err)
	}
	if _, err := DIDWebURL("did:web:acme.com%3A8443"); err == nil {
		t.Error("expected percent-encoded port in did:web to be rejected")
	}
}
