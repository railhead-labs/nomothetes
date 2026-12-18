package render

import (
	"errors"
	"fmt"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/canon"
)

// ContentHash is the RenderedHash of a rendered child: canon.SHA256 of
// {"apiVersion", "kind", "labels": metadata.labels, "spec", "specs"}. Name,
// namespace, ownerReferences and annotations are left out, so a candidate's
// name can be derived from its hash without a cycle.
//
// A candidate's name follows its content, and that content includes
// spec.log.value "nmt:c:<first 8 characters of the owner uid>"
// (CandidateLogValue). So a new owner uid gives a new candidate name. A
// preview rendered without a uid (Owner.UID == "", for example a new MP in
// check or plan) has the log value "nmt:c:", and its candidate name is
// provisional: the operator will write a different one.
func ContentHash(child *unstructured.Unstructured) (string, error) {
	o := child.Object
	var labels any
	if md, ok := o["metadata"].(map[string]any); ok {
		labels = md["labels"]
	}
	return canon.SHA256(map[string]any{
		"apiVersion": o["apiVersion"],
		"kind":       o["kind"],
		"labels":     labels,
		"spec":       o["spec"],
		"specs":      o["specs"],
	})
}

// EmbeddedHash is the contentHash of an embedded spec.resource or
// spec.candidate object: canon.SHA256 of {"apiVersion", "kind", "spec",
// "specs"}. Waves, promotion records, Revert detection and `diff` compare it.
// Metadata is left out because the renderer controls the child's metadata.
func EmbeddedHash(embedded *unstructured.Unstructured) (string, error) {
	o := embedded.Object
	return canon.SHA256(map[string]any{
		"apiVersion": o["apiVersion"],
		"kind":       o["kind"],
		"spec":       o["spec"],
		"specs":      o["specs"],
	})
}

// DesiredSpecHash is the hash every entry of the policy.nomothetes.io/consents
// annotation names (findings.BoundConsent; design §16.3 items 3 and 4):
// canon.SHA256 of {"resource": EmbeddedHash(spec.resource), "candidate":
// EmbeddedHash(spec.candidate)}, with null for an absent object. A change to
// the apiVersion, kind, spec or specs of either object, adding or removing
// either, or a promotion (the candidate moved to resource) gives a new hash,
// so consents bound to the old one are no longer honoured. spec.drift,
// spec.suspend and embedded metadata are left out, as in EmbeddedHash: they
// do not change what Cilium enforces, and the API server rewrites embedded
// metadata (it drops an empty labels map). verify hashes the repository
// file to honour entries, apply the desired object to bind the --accept
// consents it records, and the operator the live object to copy matching
// entries to status; all three agree (desired_hash_envtest_test.go). plan
// and apply never honour an entry of the annotation. It fails when spec is
// nil, holds neither object, or an object does not decode.
func DesiredSpecHash(spec *v1alpha1.ManagedPolicySpec) (string, error) {
	if spec == nil {
		return "", errors.New("render: no spec to hash")
	}
	resource, err := spec.ResourceObject()
	if err != nil {
		return "", fmt.Errorf("render: spec.resource: %w", err)
	}
	candidate, err := spec.CandidateObject()
	if err != nil {
		return "", fmt.Errorf("render: spec.candidate: %w", err)
	}
	if resource == nil && candidate == nil {
		return "", errors.New("render: spec has neither resource nor candidate")
	}
	rh, err := embeddedHashOrNil(resource)
	if err != nil {
		return "", fmt.Errorf("render: spec.resource: %w", err)
	}
	ch, err := embeddedHashOrNil(candidate)
	if err != nil {
		return "", fmt.Errorf("render: spec.candidate: %w", err)
	}
	return canon.SHA256(map[string]any{"resource": rh, "candidate": ch})
}

// embeddedHashOrNil is EmbeddedHash(obj), or nil (JSON null) for an absent object.
func embeddedHashOrNil(obj *unstructured.Unstructured) (any, error) {
	if obj == nil {
		return nil, nil
	}
	return EmbeddedHash(obj)
}
