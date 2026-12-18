package render

import (
	"reflect"
	"sort"
)

// ignoredTopLevel are top-level fields the server owns. They are never compared.
var ignoredTopLevel = map[string]bool{
	"status": true,
}

// ignoredMetadata are metadata fields the API server sets or mutates, plus the
// annotation kubectl apply writes. Keys under metadata.annotations are listed
// as "annotations.<key>".
var ignoredMetadata = map[string]bool{
	"resourceVersion":            true,
	"uid":                        true,
	"generation":                 true,
	"creationTimestamp":          true,
	"managedFields":              true,
	"selfLink":                   true,
	"deletionTimestamp":          true,
	"deletionGracePeriodSeconds": true,
	"ownerReferences":            true,
	"annotations.kubectl.kubernetes.io/last-applied-configuration": true,
}

// DiffPaths returns the sorted dotted paths under want that are absent from or
// unequal in live (subset semantics). It is the port of diffPaths from the old
// operator (design §13): server-owned metadata and status are ignored, maps
// recurse, slices compare whole with EqualValues.
func DiffPaths(want, live map[string]any) []string {
	paths := diffPaths(want, live, "")
	sort.Strings(paths)
	return paths
}

// diffPaths recurses through maps, so a change deep inside a rule is reported
// at its exact path. Slices are compared whole: index-based paths would mean
// nothing to a reader once a list is reordered.
func diffPaths(want, live map[string]any, prefix string) []string {
	var paths []string
	for key, wantVal := range want {
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		if prefix == "" && ignoredTopLevel[key] {
			continue
		}
		if prefix == "metadata" && ignoredMetadata[key] {
			continue
		}
		if prefix == "metadata.annotations" && ignoredMetadata["annotations."+key] {
			continue
		}
		liveVal, present := live[key]
		if !present {
			paths = append(paths, path)
			continue
		}
		wantMap, wantIsMap := wantVal.(map[string]any)
		liveMap, liveIsMap := liveVal.(map[string]any)
		if wantIsMap && liveIsMap {
			paths = append(paths, diffPaths(wantMap, liveMap, path)...)
			continue
		}
		if !EqualValues(wantVal, liveVal) {
			paths = append(paths, path)
		}
	}
	return paths
}

// EqualValues compares decoded JSON or YAML values structurally, treating
// int, int32, int64, float32 and float64 holding the same number as equal.
// Maps compare with subset semantics at every depth, including inside slices:
// every key in want must be present and equal in live.
func EqualValues(want, live any) bool {
	if wantNum, ok := toFloat(want); ok {
		if liveNum, ok := toFloat(live); ok {
			return wantNum == liveNum
		}
		return false
	}
	wantSlice, wantIsSlice := want.([]any)
	liveSlice, liveIsSlice := live.([]any)
	if wantIsSlice && liveIsSlice {
		if len(wantSlice) != len(liveSlice) {
			return false
		}
		for i := range wantSlice {
			if !EqualValues(wantSlice[i], liveSlice[i]) {
				return false
			}
		}
		return true
	}
	wantMap, wantIsMap := want.(map[string]any)
	liveMap, liveIsMap := live.(map[string]any)
	if wantIsMap && liveIsMap {
		// "nested" keeps the top-level and metadata ignore rules from applying here.
		return len(diffPaths(wantMap, liveMap, "nested")) == 0
	}
	// The old code used ==, which panics on two values of the same
	// uncomparable type, such as map[string]string. DeepEqual never panics.
	return reflect.DeepEqual(want, live)
}

// toFloat normalises the numeric types decoded YAML and JSON can produce.
func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int32:
		return float64(n), true
	case int64:
		return float64(n), true
	case float32:
		return float64(n), true
	case float64:
		return n, true
	}
	return 0, false
}
