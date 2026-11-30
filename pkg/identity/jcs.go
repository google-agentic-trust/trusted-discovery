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

// Package identity implements cryptographic identity verification, RFC 8785 JSON Canonicalization
// Scheme (JCS), AI Catalog v0.9.0 detached ES256 JWS signing/verification, ARD §4.5.1 Publisher
// Authority Binding, Substrate (ate.dev) SPIFFE/actorJwt verification, trust policy evaluation,
// and SSRF-safe fetching.
package identity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/google-agentic-trust/trusted-discovery/api/v1alpha1"
)

// CanonicalizeJSON canonicalizes an arbitrary JSON value or struct according to RFC 8785 (JCS):
// object keys sorted lexicographically by UTF-16 code units, no insignificant whitespace,
// and standard UTF-8 JSON string/primitive serialization.
func CanonicalizeJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("marshal for JCS: %w", err)
	}
	return CanonicalizeRawJSON(raw)
}

// CanonicalizeRawJSON canonicalizes raw UTF-8 JSON bytes according to RFC 8785 (JCS).
func CanonicalizeRawJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, fmt.Errorf("decode JSON for JCS: %w", err)
	}
	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, parsed); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonicalValue(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		buf.WriteString(val.String())
	case string:
		encoded, err := json.Marshal(val)
		if err != nil {
			return err
		}
		buf.Write(encoded)
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			keyBytes, err := json.Marshal(k)
			if err != nil {
				return err
			}
			buf.Write(keyBytes)
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		encoded, err := json.Marshal(val)
		if err != nil {
			return err
		}
		buf.Write(encoded)
	}
	return nil
}

// CanonicalizeTrustManifestPayload constructs the JCS-canonicalized signing payload for a
// TrustManifest.
//
//   - AI Catalog v0.9.0 §Signed Payload and JWS Construction: omits only the immediate
//     `signature.jws` and immediate `additionalSignatures` fields.
//   - ARD v0.91 §4.5 detached JWS string profile: omits the entire `signature` member.
func CanonicalizeTrustManifestPayload(tm *v1alpha1.TrustManifest) ([]byte, error) {
	if tm == nil {
		return nil, errors.New("trustManifest cannot be nil")
	}
	raw := tm.RawJSON()
	if len(raw) == 0 || !tm.Signature.IsARDDetachedJWS() {
		// AI Catalog profile (or Go-constructed manifests): canonicalize the typed struct.
		var err error
		raw, err = json.Marshal(tm)
		if err != nil {
			return nil, err
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	delete(obj, "additionalSignatures")
	if tm.Signature.IsARDDetachedJWS() {
		delete(obj, "signature")
	} else if sigRaw, ok := obj["signature"].(map[string]any); ok {
		delete(sigRaw, "jws")
	}
	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, obj); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ComputeSHA256Digest computes a lowercase `sha256:<hex>` digest over raw bytes.
func ComputeSHA256Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ComputeInlineDataDigest computes the `sha256:<hex>` digest over JCS-canonicalized inline JSON data
// per AI Catalog v0.9.0 §Verifying Artifact Integrity.
func ComputeInlineDataDigest(rawJSON json.RawMessage) (string, error) {
	canonical, err := CanonicalizeRawJSON(rawJSON)
	if err != nil {
		return "", err
	}
	return ComputeSHA256Digest(canonical), nil
}

// ComputeTrustManifestDigest computes the `sha256:<hex>` digest over the complete JCS-canonicalized
// signed TrustManifest object for `basedOnManifests` composite chaining.
func ComputeTrustManifestDigest(tm *v1alpha1.TrustManifest) (string, error) {
	if tm == nil {
		return "", errors.New("trustManifest cannot be nil")
	}
	canonical, err := CanonicalizeJSON(tm)
	if err != nil {
		return "", err
	}
	return ComputeSHA256Digest(canonical), nil
}
