package render

// dropNulls deletes, in place, every map entry whose value is null, at every
// depth, including maps inside lists. A null list item stays. assemble runs it
// on every child before hashing, so a child holds what the API server stores
// and DiffPaths reports no drift for a null the API server removed.
//
// It mirrors the API server for the CiliumNetworkPolicy and
// CiliumClusterwideNetworkPolicy CRDs (Cilium 1.18.17, 1.19.11 and 1.20.5):
//   - PruneNonNullableNullsWithoutDefaults (Kubernetes v1.33.0,
//     apiextensions-apiserver pkg/apiserver/schema/defaulting/prunenulls.go:44-66,
//     called from customresource_handler.go:1372) deletes a null object field
//     unless its schema is nullable or has a default. It recurses into list
//     items but never removes a null item; validation then rejects one.
//   - The Cilium CRDs mark no field nullable. Their only default is
//     icmps[].fields[].family (IPv4), in each of the eight allow and deny
//     lists of spec and specs. Defaulting (defaulting/algorithm.go:45) turns a
//     null family into IPv4, as it does an absent one, so dropping that null
//     stores the same object; DiffPaths ignores fields only the live object has.
func dropNulls(v any) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if e == nil {
				delete(x, k)
				continue
			}
			dropNulls(e)
		}
	case []any:
		for _, e := range x {
			dropNulls(e)
		}
	}
}
