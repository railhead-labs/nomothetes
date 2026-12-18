package render

import "strconv"

// The two places a Cilium object holds rules.
const (
	fieldSpec  = "spec"
	fieldSpecs = "specs"
)

// rule is one Cilium rule inside a CNP or CCNP: spec, or one entry of specs.
// m is the rule map itself, so changes to it write through to the object.
type rule struct {
	path string // "spec" or "specs[N]", relative to the object
	m    map[string]any
}

// rulesOf returns the rules of a Cilium object, spec first. base is the path
// of the object inside the MP ("spec.resource"), used in errors.
func rulesOf(obj map[string]any, base string) ([]rule, error) {
	var out []rule
	spec, ok, err := optMap(obj, fieldSpec, join(base, fieldSpec))
	if err != nil {
		return nil, err
	}
	if ok {
		out = append(out, rule{path: fieldSpec, m: spec})
	}
	specs, err := mapList(obj, fieldSpecs, join(base, fieldSpecs))
	if err != nil {
		return nil, err
	}
	for i, m := range specs {
		out = append(out, rule{path: at(fieldSpecs, i), m: m})
	}
	return out, nil
}

// optMap returns m[key] as a map. It returns ok=false when the key is absent
// or null, and an InvalidSpecError at path when the value is not an object.
func optMap(m map[string]any, key, path string) (map[string]any, bool, error) {
	v, present := m[key]
	if !present || v == nil {
		return nil, false, nil
	}
	mm, isMap := v.(map[string]any)
	if !isMap {
		return nil, false, invalid(path, "must be an object")
	}
	return mm, true, nil
}

// mapList returns m[key] as a list of maps. The maps are the originals, so
// changes write through. It returns nil when the key is absent or null, and an
// InvalidSpecError when the value is not a list of objects.
func mapList(m map[string]any, key, path string) ([]map[string]any, error) {
	v, present := m[key]
	if !present || v == nil {
		return nil, nil
	}
	list, isList := v.([]any)
	if !isList {
		return nil, invalid(path, "must be a list")
	}
	out := make([]map[string]any, len(list))
	for i, e := range list {
		em, isMap := e.(map[string]any)
		if !isMap {
			return nil, invalid(at(path, i), "must be an object")
		}
		out[i] = em
	}
	return out, nil
}

// invalid builds an InvalidSpecError. msg must be fixed text: the operator
// writes it into status.
func invalid(path, msg string) *InvalidSpecError {
	return &InvalidSpecError{Path: path, Message: msg}
}

// join joins two dotted path parts; an empty part is skipped.
func join(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + "." + b
}

// at appends a list index to a path: at("spec.ingress", 2) is "spec.ingress[2]".
func at(path string, i int) string {
	return path + "[" + strconv.Itoa(i) + "]"
}
