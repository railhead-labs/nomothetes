package bundles

// ValidateEmbedded checks obj as an object embedded in another one, such as
// spec.resource or spec.candidate of a ManagedPolicy, which the operator
// renders into a child. It differs from Validate only in the metadata rules:
// it applies the API server's check for an embedded object
// (x-kubernetes-embedded-resource) instead of the rules of a standalone
// create. In k8s.io/apiextensions-apiserver v0.37.3,
// pkg/apiserver/schema/objectmeta/validation.go validateEmbeddedResource
// requires apiVersion and kind "but not metadata", replaces an empty
// metadata.name with "fakename" before it validates the metadata, and
// requires a namespace only when one is set; objectmeta.Validate with
// isResourceRoot applies that check to obj itself. Render names the child
// after its owner when the embedded name is empty, and the ManagedPolicy
// CEL rules allow an empty embedded name. Unknown fields, the OpenAPI
// schema, list types and CEL are checked as Validate checks them. obj is
// not modified. Violations are sorted by path.
func (s *Schema) ValidateEmbedded(obj map[string]any) []Violation {
	return s.validate(obj, true)
}
