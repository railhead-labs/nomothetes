package bundles

import (
	"context"
	"sort"
	"strings"

	structuralschema "k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	structuraldefaulting "k8s.io/apiextensions-apiserver/pkg/apiserver/schema/defaulting"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/listtype"
	schemaobjectmeta "k8s.io/apiextensions-apiserver/pkg/apiserver/schema/objectmeta"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/pruning"
	apiservervalidation "k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	metavalidation "k8s.io/apimachinery/pkg/api/validation"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
)

// Violation is one problem the API server would report.
type Violation struct {
	// Path is the field path, for example "spec.ingress[0].toPorts[0].rules.kafka".
	Path string
	// Detail is the API server's message for the path.
	Detail string
	// Unknown is true for a field the schema does not declare. A Strict write
	// rejects it; any other write silently drops it.
	Unknown bool
}

// Validate checks obj the way the API server checks a create with
// fieldValidation=Strict: unknown fields, metadata, the OpenAPI schema,
// embedded resources, list types and x-kubernetes-validations (CEL). obj is
// not modified. Violations are sorted by path.
func (s *Schema) Validate(obj map[string]any) []Violation {
	o := runtime.DeepCopyJSON(obj)
	var out []Violation
	for _, p := range pruning.PruneWithOptions(o, s.structural, true, structuralschema.UnknownFieldPathOptions{TrackUnknownFieldPaths: true}) {
		out = append(out, Violation{Path: p, Detail: "unknown field", Unknown: true})
	}
	structuraldefaulting.PruneNonNullableNullsWithoutDefaults(o, s.structural)
	ferr, unknownMeta := schemaobjectmeta.CoerceWithOptions(nil, o, s.structural, true, schemaobjectmeta.CoerceOptions{ReturnUnknownFieldPaths: true})
	for _, p := range unknownMeta {
		out = append(out, Violation{Path: p, Detail: "unknown field", Unknown: true})
	}
	if ferr != nil {
		return sortViolations(append(out, fromFieldErrors(field.ErrorList{ferr})...))
	}
	if s.hasStatus {
		// PrepareForCreate drops status when the CRD has a status subresource.
		// Unknown status fields are reported above: the decoder finds them first.
		delete(o, "status")
	}
	structuraldefaulting.Default(o, s.structural)

	var errs field.ErrorList
	if meta, _, err := schemaobjectmeta.GetObjectMeta(o, false); err != nil {
		errs = append(errs, field.Invalid(field.NewPath("metadata"), nil, err.Error()))
	} else if meta != nil {
		m := meta.DeepCopy()
		if s.Namespaced && m.Namespace == "" {
			m.Namespace = "default" // a file may leave the namespace to the applier
		}
		if !s.Namespaced {
			m.Namespace = ""
		}
		errs = append(errs, metavalidation.ValidateObjectMeta(m, s.Namespaced, metavalidation.NameIsDNSSubdomain, field.NewPath("metadata"))...)
	}
	errs = append(errs, apiservervalidation.ValidateCustomResource(nil, o, s.validator)...)
	errs = append(errs, schemaobjectmeta.Validate(context.Background(), nil, o, s.structural, false)...)
	errs = append(errs, listtype.ValidateListSetsAndMaps(nil, s.structural, o)...)
	if s.cel != nil { // cel is nil when the CRD has no CEL rules
		if blocksCEL(errs) {
			errs = append(errs, field.Invalid(nil, nil, celSkipped))
		} else {
			celErrs, _ := s.cel.Validate(context.Background(), nil, s.structural, o, nil, celconfig.RuntimeCELCostBudget)
			errs = append(errs, celErrs...)
		}
	}
	return sortViolations(append(out, fromFieldErrors(errs)...))
}

// celSkipped is the API server's message when CEL rules do not run.
const celSkipped = "some validation rules were not checked because the object was invalid; correct the existing errors to complete validation"

// blocksCEL copies the API server's hasBlockingErr
// (apiextensions-apiserver pkg/registry/customresource/strategy.go): these
// error types stop CRD CEL rules from running. Any other error does not.
func blocksCEL(errs field.ErrorList) bool {
	for _, e := range errs {
		switch e.Type {
		case field.ErrorTypeNotSupported, field.ErrorTypeRequired, field.ErrorTypeTooLong, field.ErrorTypeTooMany, field.ErrorTypeTypeInvalid:
			return true
		}
	}
	return false
}

func fromFieldErrors(errs field.ErrorList) []Violation {
	out := make([]Violation, 0, len(errs))
	for _, e := range errs {
		path := strings.TrimPrefix(e.Field, "<nil>")
		path = strings.TrimPrefix(path, ".")
		out = append(out, Violation{Path: path, Detail: e.ErrorBody()})
	}
	return out
}

func sortViolations(v []Violation) []Violation {
	sort.SliceStable(v, func(i, j int) bool {
		if v[i].Path != v[j].Path {
			return v[i].Path < v[j].Path
		}
		return v[i].Detail < v[j].Detail
	})
	return v
}
