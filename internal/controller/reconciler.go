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

// Package controller implements the Kubernetes control loop reconciling AgentResource and
// AgentTrustPolicy Custom Resources into verified ARD Registry entries and Substrate EgressPolicy CRDs.
package controller

import (
	"context"
	"fmt"
	"time"

	"github.com/google-agentic-trust/trusted-discovery/api/v1alpha1"
	"github.com/google-agentic-trust/trusted-discovery/pkg/identity"
	"github.com/google-agentic-trust/trusted-discovery/pkg/policy"
	"github.com/google-agentic-trust/trusted-discovery/pkg/registry"
)

// ReconcileOutcome captures the result of reconciling a batch of AgentResources for an atespace.
type ReconcileOutcome struct {
	UpdatedResources []v1alpha1.AgentResource
	EgressPolicy     *v1alpha1.SubstrateEgressPolicy
	AdmittedCount    int
	RejectedCount    int
}

// TrustReconciler verifies AgentResources against an AgentTrustPolicy, indexes verified entries
// into the in-cluster ARD Registry, and synthesizes the Substrate EgressPolicy CRD.
type TrustReconciler struct {
	Verifier *identity.Verifier
	Registry *registry.Server
	Now      func() time.Time
}

// NewTrustReconciler creates a new TrustReconciler.
func NewTrustReconciler(verifier *identity.Verifier, reg *registry.Server) *TrustReconciler {
	return &TrustReconciler{
		Verifier: verifier,
		Registry: reg,
		Now:      time.Now,
	}
}

// Reconcile evaluates each AgentResource against trustPolicy (fail-closed):
// - Verified resources are indexed in the ARD Registry and added to the Substrate EgressPolicy.
// - Unverified resources are rejected (Status.Verified = false) and blocked by Substrate's default-deny egress.
func (r *TrustReconciler) Reconcile(
	ctx context.Context,
	trustPolicy *v1alpha1.AgentTrustPolicy,
	resources []v1alpha1.AgentResource,
) (*ReconcileOutcome, error) {
	if trustPolicy == nil {
		return nil, fmt.Errorf("trustPolicy cannot be nil (fail-close)")
	}
	if r.Verifier == nil {
		return nil, fmt.Errorf("verifier cannot be nil (fail-close)")
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	if r.Now != nil {
		nowStr = r.Now().UTC().Format(time.RFC3339)
	}

	egressPolicyName := fmt.Sprintf("ard-verified-egress-%s", trustPolicy.Spec.TargetAtespace)
	var (
		updated []v1alpha1.AgentResource
		rules   []v1alpha1.SubstrateEgressRule
		admit   int
		reject  int
	)

	for _, res := range resources {
		resCopy := res
		resCopy.Status.LastEvaluatedAt = nowStr

		verRes, err := r.Verifier.VerifyEntry(ctx, &resCopy.Spec.Entry, &trustPolicy.Spec)
		if err != nil {
			resCopy.Status.Verified = false
			resCopy.Status.Reason = fmt.Sprintf("VerificationFailed: %v", err)
			resCopy.Status.EgressPolicyName = ""
			reject++
			updated = append(updated, resCopy)
			continue
		}

		// If the entry has an external URL, build a Substrate EgressRule for `atenet-egress`
		if resCopy.Spec.Entry.URL != "" {
			rule, err := policy.BuildEgressRule(&resCopy.Spec, &trustPolicy.Spec.EgressConfig)
			if err != nil {
				resCopy.Status.Verified = false
				resCopy.Status.Reason = fmt.Sprintf("EgressRuleRejected: %v", err)
				reject++
				updated = append(updated, resCopy)
				continue
			}
			rules = append(rules, *rule)
		}

		if r.Registry != nil {
			if err := r.Registry.UpsertEntry(ctx, resCopy.Spec.Entry); err != nil {
				resCopy.Status.Verified = false
				resCopy.Status.Reason = fmt.Sprintf("RegistryIndexFailed: %v", err)
				reject++
				updated = append(updated, resCopy)
				continue
			}
		}

		resCopy.Status.Verified = true
		resCopy.Status.VerifiedPublisher = verRes.PublisherDomain
		resCopy.Status.EvaluationScore = verRes.EvaluationScore
		resCopy.Status.RuntimeTrustScore = verRes.RuntimeTrustScore
		resCopy.Status.RuntimeVerdict = verRes.RuntimeVerdict
		resCopy.Status.EgressPolicyName = egressPolicyName
		resCopy.Status.Reason = "VerifiedAndAdmitted"
		admit++
		updated = append(updated, resCopy)
	}

	egressCRD := policy.BuildSubstrateEgressPolicy(
		egressPolicyName,
		trustPolicy.Spec.TargetAtespace,
		nil,
		rules,
	)

	return &ReconcileOutcome{
		UpdatedResources: updated,
		EgressPolicy:     egressCRD,
		AdmittedCount:    admit,
		RejectedCount:    reject,
	}, nil
}
