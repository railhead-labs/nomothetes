package render

import (
	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/kinds"
)

// input is one decoded embedded object and its context.
type input struct {
	kind kinds.Kind
	obj  map[string]any // the decoded embedded object; Render owns it and may change it
	base string         // "spec.resource" or "spec.candidate"
	role v1alpha1.ChildRole
	meta map[string]any // the child's metadata, from childMeta
}
