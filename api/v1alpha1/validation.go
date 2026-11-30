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

package v1alpha1

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
)

var (
	// airNamePattern validates {name} in urn:air:{publisher}:{name}[:{kind}],
	// allowing slash-separated hierarchical segments with no empty or dot-traversal segments.
	airNamePattern = regexp.MustCompile(`^[a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._-]+)*$`)
	// airKindPattern validates the optional :{kind} suffix in urn:air:{publisher}:{name}[:{kind}].
	airKindPattern = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	// domainLabelPattern validates standard ASCII DNS labels (no IP addresses, no ports, no trailing dot).
	domainLabelPattern = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
)

// ParsedURN represents a parsed `urn:air:<publisher>:<name>[:<kind>]` identifier.
type ParsedURN struct {
	Raw       string
	Publisher string
	Name      string
	Kind      string
}

// ShortName returns the final slash-delimited segment of Name for display or
// local directory naming (for example, "code-review" for "engineering/cloud/code-review").
func (p *ParsedURN) ShortName() string {
	if p == nil {
		return ""
	}
	if idx := strings.LastIndexByte(p.Name, '/'); idx >= 0 {
		return p.Name[idx+1:]
	}
	return p.Name
}

// ParseURN parses and validates a domain-anchored `urn:air:<publisher>:<name>[:<kind>]`
// identifier per AI Catalog v0.9.0 and ARD Appendix C.
func ParseURN(identifier string) (*ParsedURN, error) {
	if identifier == "" {
		return nil, errors.New("identifier is required")
	}
	if !strings.HasPrefix(identifier, "urn:air:") {
		return nil, fmt.Errorf("invalid urn:air identifier %q: must match urn:air:<publisher>:<name>[:<kind>]", identifier)
	}
	rest := strings.TrimPrefix(identifier, "urn:air:")
	parts := strings.Split(rest, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return nil, fmt.Errorf("invalid urn:air identifier %q: must match urn:air:<publisher>:<name>[:<kind>]", identifier)
	}

	publisher := parts[0]
	if err := ValidatePublisherDomain(publisher); err != nil {
		return nil, fmt.Errorf("invalid publisher domain in %q: %w", identifier, err)
	}

	name := parts[1]
	if !airNamePattern.MatchString(name) {
		return nil, fmt.Errorf("invalid name %q in urn:air identifier %q", name, identifier)
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "." || seg == ".." {
			return nil, fmt.Errorf("dot path segment %q is not permitted in urn:air name %q", seg, identifier)
		}
	}

	var kind string
	if len(parts) == 3 {
		kind = parts[2]
		if !airKindPattern.MatchString(kind) || kind == "." || kind == ".." {
			return nil, fmt.Errorf("invalid kind %q in urn:air identifier %q", kind, identifier)
		}
	}

	return &ParsedURN{
		Raw:       identifier,
		Publisher: strings.ToLower(publisher),
		Name:      name,
		Kind:      kind,
	}, nil
}

// ValidatePublisherDomain checks that a publisher domain is a valid multi-label FQDN
// (not an IP literal, no port, no trailing dot).
func ValidatePublisherDomain(domain string) error {
	if domain == "" {
		return errors.New("domain cannot be empty")
	}
	if strings.HasSuffix(domain, ".") || strings.HasPrefix(domain, ".") {
		return errors.New("domain must not have leading or trailing dot")
	}
	if net.ParseIP(domain) != nil {
		return errors.New("publisher domain must be a DNS hostname, not an IP address")
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return errors.New("publisher domain must be a fully qualified domain name (at least two labels)")
	}
	for _, label := range labels {
		if !domainLabelPattern.MatchString(label) {
			return fmt.Errorf("invalid DNS label %q", label)
		}
	}
	return nil
}

// ValidateDigest checks that a digest string uses `algorithm:hex` with SHA-256 or stronger
// (AI Catalog v0.9.0 §Digest Format).
func ValidateDigest(digest string) error {
	parts := strings.SplitN(digest, ":", 2)
	if len(parts) != 2 {
		return fmt.Errorf("invalid digest %q: expected algorithm:hex-value", digest)
	}
	alg := parts[0]
	hexVal := parts[1]
	if hexVal != strings.ToLower(hexVal) {
		return fmt.Errorf("digest hex value in %q must be lowercase", digest)
	}
	decoded, err := hex.DecodeString(hexVal)
	if err != nil {
		return fmt.Errorf("invalid hex encoding in digest %q: %w", digest, err)
	}
	switch alg {
	case "sha256":
		if len(decoded) != 32 {
			return fmt.Errorf("sha256 digest must be 32 bytes (64 hex chars), got %d bytes", len(decoded))
		}
	case "sha384":
		if len(decoded) != 48 {
			return fmt.Errorf("sha384 digest must be 48 bytes, got %d bytes", len(decoded))
		}
	case "sha512":
		if len(decoded) != 64 {
			return fmt.Errorf("sha512 digest must be 64 bytes, got %d bytes", len(decoded))
		}
	default:
		return fmt.Errorf("unsupported or weak digest algorithm %q (must be sha256, sha384, or sha512)", alg)
	}
	return nil
}

// ResolveDisplayName resolves a human-readable display name for an ArdEntry per
// AI Catalog v0.9.0 §Resolving an Artifact's Display Name.
func (e *ArdEntry) ResolveDisplayName() string {
	if e.DisplayName != "" {
		return e.DisplayName
	}
	if parsed, err := ParseURN(e.Identifier); err == nil && parsed.ShortName() != "" {
		return parsed.ShortName()
	}
	if idx := strings.LastIndexAny(e.Identifier, ":/"); idx >= 0 && idx+1 < len(e.Identifier) {
		return e.Identifier[idx+1:]
	}
	return e.Identifier
}

// ValidateArdEntry validates an ArdEntry against ARD §4.2 / §D.2 and AI Catalog v0.9.0 rules.
// It returns non-fatal conformance warnings (such as missing representativeQueries) and a fatal error if invalid.
func ValidateArdEntry(entry *ArdEntry) (warnings []string, err error) {
	if entry == nil {
		return nil, errors.New("entry cannot be nil")
	}
	if _, err := ParseURN(entry.Identifier); err != nil {
		return nil, err
	}
	if strings.TrimSpace(entry.Type) == "" {
		return nil, errors.New("entry type is required")
	}
	if strings.TrimSpace(entry.DisplayName) == "" {
		warnings = append(warnings, "displayName is omitted (recommended by ARD §4.2; falling back to identifier suffix)")
	}

	hasURL := strings.TrimSpace(entry.URL) != ""
	hasData := len(entry.Data) > 0 && string(entry.Data) != "null"
	if hasURL && hasData {
		return nil, errors.New("entry must contain exactly one of url or data, not both (ARD §4.3)")
	}
	if !hasURL && !hasData {
		return nil, errors.New("entry must contain either url or data (ARD §4.3)")
	}

	if entry.Digest != "" {
		if err := ValidateDigest(entry.Digest); err != nil {
			return nil, fmt.Errorf("invalid entry.digest: %w", err)
		}
	}
	if entry.PrivacyPolicyURL != "" && !strings.HasPrefix(entry.PrivacyPolicyURL, "https://") {
		return nil, fmt.Errorf("invalid privacyPolicyUrl %q: must use https:// scheme (AI Catalog ADR-0029)", entry.PrivacyPolicyURL)
	}
	if entry.TermsOfServiceURL != "" && !strings.HasPrefix(entry.TermsOfServiceURL, "https://") {
		return nil, fmt.Errorf("invalid termsOfServiceUrl %q: must use https:// scheme (AI Catalog ADR-0029)", entry.TermsOfServiceURL)
	}

	// ARD §D.2: representativeQueries presence and count (2-5) is a warning, not a hard error.
	qCount := len(entry.RepresentativeQueries)
	if qCount == 0 {
		warnings = append(warnings, "representativeQueries is missing; entry will not be discoverable via semantic search (ARD §4.2)")
	} else if qCount < 2 || qCount > 5 {
		warnings = append(warnings, fmt.Sprintf("representativeQueries has %d items; ARD §4.2 recommends 2-5 examples", qCount))
	}

	for i, tm := range entry.AllTrustManifests() {
		if err := ValidateTrustManifestStructure(&tm); err != nil {
			return warnings, fmt.Errorf("trustManifest[%d]: %w", i, err)
		}
	}

	return warnings, nil
}

// ValidateTrustManifestStructure checks the structural validity of a TrustManifest per
// AI Catalog v0.9.0 §Manifest Validity and ARD §4.5.
func ValidateTrustManifestStructure(tm *TrustManifest) error {
	if tm == nil {
		return errors.New("trustManifest is nil")
	}
	effID := strings.TrimSpace(tm.EffectiveIdentity())
	if effID == "" {
		return errors.New("trustManifest must specify contributor or identity")
	}
	hasSubstance := tm.Signature != nil ||
		tm.TrustSchema != nil ||
		len(tm.Attestations) > 0 ||
		len(tm.Provenance) > 0 ||
		tm.EvaluationReportCard != nil ||
		len(tm.Extensions) > 0
	if !hasSubstance {
		return errors.New("empty trustManifest is invalid: must contain signature, trustSchema, attestations, provenance, evaluationReportCard, or extensions")
	}
	if tm.Signature != nil {
		if tm.Signature.IsARDDetachedJWS() {
			// ARD v0.91 string profile: signer/issuedAt live on the enclosing manifest.
			if strings.TrimSpace(tm.Signature.JWS) == "" {
				return errors.New("ARD detached JWS signature string must not be empty")
			}
			if tm.Signature.Signer != "" && tm.Signature.Signer != effID {
				return fmt.Errorf("signature.signer %q must equal manifest identity %q", tm.Signature.Signer, effID)
			}
		} else {
			if strings.TrimSpace(tm.Signature.Signer) == "" ||
				strings.TrimSpace(tm.Signature.Profile) == "" ||
				strings.TrimSpace(tm.Signature.IssuedAt) == "" ||
				strings.TrimSpace(tm.Signature.JWS) == "" {
				return errors.New("signature must contain signer, profile, issuedAt, and jws")
			}
			if tm.Contributor != "" && tm.Signature.Signer != tm.Contributor {
				return fmt.Errorf("signature.signer %q must exactly equal contributor %q", tm.Signature.Signer, tm.Contributor)
			}
		}
		if tm.Subject == nil {
			return errors.New("signed trustManifest must contain subject (AI Catalog v0.9.0 §Manifest Validity)")
		}
		if err := ValidateDigest(tm.Subject.Digest); err != nil {
			return fmt.Errorf("invalid subject.digest: %w", err)
		}
	}
	return nil
}
