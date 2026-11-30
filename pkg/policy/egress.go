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

// Package policy translates cryptographically verified ARD and AI Catalog resources into
// Agent Substrate (`ate.dev`) `EgressPolicy` Custom Resources (`cmd/atenet-egress`).
package policy

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/google-agentic-trust/trusted-discovery/api/v1alpha1"
	"github.com/google-agentic-trust/trusted-discovery/pkg/identity"
)

const (
	// DefaultActorJWTHeader is the default HTTP header injected out-of-process by `atenet-egress` (`atunnel`).
	DefaultActorJWTHeader = "X-Substrate-Actor-JWT"
	// SubstrateActorJWTSource is the `ate-idp-server` token reference consumed by `atenet-egress`.
	SubstrateActorJWTSource = "ate-idp://actorJwt"
)

// BuildEgressRule translates a verified AgentResourceSpec into a SubstrateEgressRule
// for `atenet-egress`. Returns an error if the resource URL is missing or fails SSRF/HTTPS validation.
func BuildEgressRule(resSpec *v1alpha1.AgentResourceSpec, egressCfg *v1alpha1.SubstrateEgressConfig) (*v1alpha1.SubstrateEgressRule, error) {
	if resSpec == nil {
		return nil, fmt.Errorf("resource spec is nil")
	}
	rawURL := strings.TrimSpace(resSpec.Entry.URL)
	if rawURL == "" {
		return nil, fmt.Errorf("entry %q has no URL for network egress rule", resSpec.Entry.Identifier)
	}
	parsedURL, err := identity.ValidateSafeFetchURL(rawURL)
	if err != nil {
		return nil, fmt.Errorf("entry %q URL failed egress security check: %w", resSpec.Entry.Identifier, err)
	}

	port := 443
	if egressCfg != nil && egressCfg.DefaultAllowedPort > 0 {
		port = egressCfg.DefaultAllowedPort
	}
	if pStr := parsedURL.Port(); pStr != "" {
		parsedPort, err := strconv.Atoi(pStr)
		if err != nil || parsedPort <= 0 || parsedPort > 65535 {
			return nil, fmt.Errorf("invalid port %q in URL %q", pStr, rawURL)
		}
		port = parsedPort
	}

	pathPrefix := parsedURL.Path
	if pathPrefix == "" {
		pathPrefix = "/"
	}

	var headers []v1alpha1.HeaderReplacement
	injectActorJWT := resSpec.InjectActorJWT || (egressCfg != nil && egressCfg.EnableActorJWTInjection)
	if injectActorJWT {
		headerName := DefaultActorJWTHeader
		if egressCfg != nil && egressCfg.ActorJWTHeaderName != "" {
			headerName = egressCfg.ActorJWTHeaderName
		}
		headers = append(headers, v1alpha1.HeaderReplacement{
			Name:        headerName,
			ValueSource: SubstrateActorJWTSource,
		})
	}
	if resSpec.CredentialProvider != "" {
		headers = append(headers, v1alpha1.HeaderReplacement{
			Name:        "Authorization",
			ValueSource: "secret://" + resSpec.CredentialProvider,
		})
	}

	return &v1alpha1.SubstrateEgressRule{
		ResourceIdentifier: resSpec.Entry.Identifier,
		DNSName:            strings.ToLower(parsedURL.Hostname()),
		Port:               port,
		Protocol:           "HTTPS",
		PathPrefix:         pathPrefix,
		ReplaceHeaders:     headers,
	}, nil
}

// BuildSubstrateEgressPolicy constructs an `ate.dev/v1alpha1` `EgressPolicy` CRD from a list
// of verified EgressRules for a target `atespace`.
func BuildSubstrateEgressPolicy(
	policyName string,
	atespace string,
	actorSelector map[string]string,
	rules []v1alpha1.SubstrateEgressRule,
) *v1alpha1.SubstrateEgressPolicy {
	if atespace == "" {
		atespace = "default"
	}
	if rules == nil {
		rules = []v1alpha1.SubstrateEgressRule{}
	}
	return &v1alpha1.SubstrateEgressPolicy{
		TypeMeta: v1alpha1.TypeMeta{
			APIVersion: "ate.dev/v1alpha1",
			Kind:       "EgressPolicy",
		},
		ObjectMeta: v1alpha1.ObjectMeta{
			Name:     policyName,
			Atespace: atespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by":    "trusted-discovery-trust-controller",
				"trust.trusted-discovery.dev/atespace": atespace,
			},
		},
		Spec: v1alpha1.SubstrateEgressPolicySpec{
			Atespace:      atespace,
			ActorSelector: actorSelector,
			Rules:         rules,
		},
	}
}
