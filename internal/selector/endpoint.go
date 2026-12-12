package selector

import (
	"errors"
	"fmt"
	"slices"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// ErrNoIdentity is returned by EndpointFromCEP for an endpoint that has no
// security identity yet. Its labels, and so its policies, are not known.
var ErrNoIdentity = errors.New("CiliumEndpoint has no identity yet")

// EndpointFromCEP reads a cilium.io/v2 CiliumEndpoint object.
func EndpointFromCEP(cep *unstructured.Unstructured) (Endpoint, error) {
	if cep.GetAPIVersion() != "cilium.io/v2" || cep.GetKind() != "CiliumEndpoint" {
		return Endpoint{}, fmt.Errorf("%s %s is not a cilium.io/v2 CiliumEndpoint", cep.GetAPIVersion(), cep.GetKind())
	}
	id, found, err := unstructured.NestedInt64(cep.Object, "status", "identity", "id")
	if err != nil {
		return Endpoint{}, fmt.Errorf("CiliumEndpoint %s/%s: status.identity.id: %w", cep.GetNamespace(), cep.GetName(), err)
	}
	if !found {
		return Endpoint{}, fmt.Errorf("CiliumEndpoint %s/%s: %w", cep.GetNamespace(), cep.GetName(), ErrNoIdentity)
	}
	labels, _, err := unstructured.NestedStringSlice(cep.Object, "status", "identity", "labels")
	if err != nil {
		return Endpoint{}, fmt.Errorf("CiliumEndpoint %s/%s: status.identity.labels: %w", cep.GetNamespace(), cep.GetName(), err)
	}
	slices.Sort(labels)
	return Endpoint{Namespace: cep.GetNamespace(), Name: cep.GetName(), Identity: id, Labels: labels}, nil
}
