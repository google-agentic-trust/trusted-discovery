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

// Package client implements client-side discovery, key management, TrustManifest signing,
// detached attestation overlay merging, policy verification, and local agent harness config sync
// for ARD and AI Catalog resources.
package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google-agentic-trust/trusted-discovery/pkg/identity"
)

const maxKeyFileBytes = 64 * 1024

// GenerateP256KeyPair generates a cryptographically random ECDSA P-256 private key.
func GenerateP256KeyPair() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// WritePrivateKeyPEM encodes an ECDSA P-256 private key as PKCS#8 PEM and writes it
// atomically with strict 0600 permissions.
func WritePrivateKeyPEM(path string, priv *ecdsa.PrivateKey) error {
	if priv == nil || priv.Curve != elliptic.P256() {
		return errors.New("private key must be a non-nil ECDSA P-256 key")
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal PKCS#8 private key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	})
	return AtomicWriteFile(path, pemBytes, 0o600)
}

// LoadPrivateKeyPEM loads and validates an ECDSA P-256 private key from a PEM file
// (supporting both PKCS#8 "PRIVATE KEY" and SEC1 "EC PRIVATE KEY").
func LoadPrivateKeyPEM(path string) (*ecdsa.PrivateKey, error) {
	cleanPath := filepath.Clean(path)
	info, err := os.Stat(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("stat private key %q: %w", cleanPath, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("private key path %q is a directory", cleanPath)
	}
	if info.Size() > maxKeyFileBytes {
		return nil, fmt.Errorf("private key file %q exceeds %d bytes", cleanPath, maxKeyFileBytes)
	}
	raw, err := os.ReadFile(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("read private key %q: %w", cleanPath, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %q", cleanPath)
	}
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		ecKey, ok := parsed.(*ecdsa.PrivateKey)
		if !ok || ecKey.Curve != elliptic.P256() {
			return nil, fmt.Errorf("key in %q is not an ECDSA P-256 private key", cleanPath)
		}
		return ecKey, nil
	}
	ecKey, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse ECDSA private key from %q: %w", cleanPath, err)
	}
	if ecKey.Curve != elliptic.P256() {
		return nil, fmt.Errorf("ECDSA key in %q uses unsupported curve (expected P-256)", cleanPath)
	}
	return ecKey, nil
}

// LocalDIDDocResolver resolves `did:web:<domain>#<kid>` keys from locally pinned W3C `did.json` files.
type LocalDIDDocResolver struct {
	Docs map[string]*identity.DIDDocument
}

// NewLocalDIDDocResolver loads a map of `signerDID -> filePath` W3C DID documents from disk.
func NewLocalDIDDocResolver(didToPath map[string]string) (*LocalDIDDocResolver, error) {
	docs := make(map[string]*identity.DIDDocument, len(didToPath))
	for signerDID, p := range didToPath {
		signerDID = strings.TrimSpace(signerDID)
		cleanPath := filepath.Clean(strings.TrimSpace(p))
		raw, err := os.ReadFile(cleanPath)
		if err != nil {
			return nil, fmt.Errorf("read DID document for %q from %q: %w", signerDID, cleanPath, err)
		}
		var doc identity.DIDDocument
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("parse DID document %q: %w", cleanPath, err)
		}
		if signerDID != "" && doc.ID != signerDID {
			return nil, fmt.Errorf("DID document %q has id %q, expected %q", cleanPath, doc.ID, signerDID)
		}
		docs[doc.ID] = &doc
	}
	return &LocalDIDDocResolver{Docs: docs}, nil
}

// ResolveP256Key extracts an assertionMethod-authorized P-256 key from a pinned local DID document.
func (r *LocalDIDDocResolver) ResolveP256Key(_ context.Context, signer, kid string) (*ecdsa.PublicKey, error) {
	if r == nil || len(r.Docs) == 0 {
		return nil, fmt.Errorf("no local DID document pinned for %q", signer)
	}
	doc, ok := r.Docs[signer]
	if !ok {
		return nil, fmt.Errorf("no local DID document pinned for %q", signer)
	}
	return identity.ExtractAuthorizedP256Key(doc, signer, kid)
}

// ResolveEd25519Key extracts an assertionMethod-authorized Ed25519 key from a pinned local DID document.
func (r *LocalDIDDocResolver) ResolveEd25519Key(_ context.Context, signer, kid string) (ed25519.PublicKey, error) {
	if r == nil || len(r.Docs) == 0 {
		return nil, fmt.Errorf("no local DID document pinned for %q", signer)
	}
	doc, ok := r.Docs[signer]
	if !ok {
		return nil, fmt.Errorf("no local DID document pinned for %q", signer)
	}
	return identity.ExtractAuthorizedEd25519Key(doc, signer, kid)
}

// NewKeyResolver constructs a composite KeyResolver combining optional locally pinned W3C `did.json`
// files (`--did-doc did:web:domain=path`) with SSRF-safe live HTTPS `did:web` resolution when `!offline`.
func NewKeyResolver(didToPath map[string]string, offline bool, timeout time.Duration) (identity.KeyResolver, error) {
	var resolvers []identity.KeyResolver
	if len(didToPath) > 0 {
		localRes, err := NewLocalDIDDocResolver(didToPath)
		if err != nil {
			return nil, err
		}
		resolvers = append(resolvers, localRes)
	}
	if !offline {
		resolvers = append(resolvers, identity.NewDIDWebKeyResolver(timeout, 5*time.Minute))
	}
	if len(resolvers) == 0 {
		return &LocalDIDDocResolver{}, nil
	}
	return &identity.FallbackKeyResolver{Resolvers: resolvers}, nil
}

// ParseDIDDocFlags parses repeatable `did:web:<domain>=/path/to/did.json` CLI flag values.
func ParseDIDDocFlags(items []string) (map[string]string, error) {
	out := make(map[string]string, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		idx := strings.IndexByte(item, '=')
		if idx <= 0 || idx == len(item)-1 {
			return nil, fmt.Errorf("invalid --did-doc %q: expected <did:web:domain>=<file-path>", item)
		}
		did := strings.TrimSpace(item[:idx])
		path := strings.TrimSpace(item[idx+1:])
		if !strings.HasPrefix(did, "did:web:") {
			return nil, fmt.Errorf("invalid DID %q in --did-doc: must start with did:web:", did)
		}
		out[did] = path
	}
	return out, nil
}
