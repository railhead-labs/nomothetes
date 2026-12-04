package render

import (
	"errors"
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/runtime"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// CopiedLabel reports whether Render copies an embedded label with this key
// to the children. It drops app.kubernetes.io/managed-by and every key whose
// prefix is nomothetes.io or ends in ".nomothetes.io", because the renderer
// and the operator own those labels. The admission policies (M0.04) can use
// the same rule to deny such labels at admission.
func CopiedLabel(key string) bool {
	if key == v1alpha1.LabelManagedBy {
		return false
	}
	prefix, _, hasPrefix := strings.Cut(key, "/")
	if !hasPrefix {
		return true
	}
	return prefix != "nomothetes.io" && !strings.HasSuffix(prefix, ".nomothetes.io")
}

// checkOwner rejects an Owner the caller built wrongly (a plain error) and an
// owner whose label value does not fit in 63 characters (InvalidSpec).
func checkOwner(o Owner) error {
	switch o.Kind {
	case v1alpha1.KindManagedPolicy:
		if o.Namespace == "" {
			return errors.New("render: a ManagedPolicy owner needs a namespace")
		}
	case v1alpha1.KindClusterManagedPolicy:
		if o.Namespace != "" {
			return errors.New("render: a ClusterManagedPolicy owner has no namespace")
		}
	default:
		return fmt.Errorf("render: owner kind %q is not ManagedPolicy or ClusterManagedPolicy", o.Kind)
	}
	if o.Name == "" {
		return errors.New("render: owner name is empty")
	}
	if !v1alpha1.OwnerValueFits(o.Namespace, o.Name) {
		return invalid("metadata.name", "namespace and name are too long: the owner label value <namespace>.<name> must fit in 63 characters")
	}
	return nil
}

// childMeta checks the embedded object's metadata and returns the child's
// metadata: name (the owner's name; the caller renames candidates), namespace
// (ManagedPolicy only), the copied labels plus the two managed labels, and the
// controller ownerReference when the owner uid is known. Everything else in
// the embedded metadata (annotations, uid, resourceVersion, ...) is dropped.
// base is the MP path of the embedded object, for example "spec.resource".
func childMeta(owner Owner, embedded map[string]any, base string) (map[string]any, error) {
	p := base + ".metadata"
	md, _, err := optMap(embedded, "metadata", p)
	if err != nil {
		return nil, err
	}
	if v, ok := md["name"]; ok && v != nil && v != "" && v != owner.Name {
		return nil, invalid(p+".name", "must be empty or equal the owner's metadata.name")
	}
	if v, ok := md["generateName"]; ok && v != nil && v != "" {
		return nil, invalid(p+".generateName", "is not allowed")
	}
	if v, ok := md["namespace"]; ok && v != nil && v != "" {
		if owner.Namespace == "" {
			return nil, invalid(p+".namespace", "must be empty in a ClusterManagedPolicy")
		}
		if v != owner.Namespace {
			return nil, invalid(p+".namespace", "must be empty or equal the ManagedPolicy's namespace")
		}
	}
	if nonEmpty(md["finalizers"]) {
		return nil, invalid(p+".finalizers", "embedded finalizers are not allowed")
	}
	if nonEmpty(md["ownerReferences"]) {
		return nil, invalid(p+".ownerReferences", "embedded ownerReferences are not allowed")
	}

	labels := map[string]any{}
	raw, _, err := optMap(md, "labels", p+".labels")
	if err != nil {
		return nil, err
	}
	for k, v := range raw {
		s, isString := v.(string)
		if !isString {
			return nil, invalid(p+".labels", "label values must be strings")
		}
		if CopiedLabel(k) {
			labels[k] = s
		}
	}
	labels[v1alpha1.LabelManagedBy] = v1alpha1.LabelManagedByValue
	labels[v1alpha1.LabelOwner] = owner.LabelValue()

	out := map[string]any{"name": owner.Name, "labels": labels}
	if owner.Namespace != "" {
		out["namespace"] = owner.Namespace
	}
	if ref := owner.OwnerReference(); ref != nil {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(ref)
		if err != nil {
			return nil, fmt.Errorf("render: ownerReference: %w", err)
		}
		out["ownerReferences"] = []any{m}
	}
	return out, nil
}

// nonEmpty reports whether a metadata value is set: anything but absent,
// null or an empty list. A value of the wrong type counts as set.
func nonEmpty(v any) bool {
	if v == nil {
		return false
	}
	if l, isList := v.([]any); isList {
		return len(l) > 0
	}
	return true
}
