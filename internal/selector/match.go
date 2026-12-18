package selector

// Matches reports whether a CNP or CCNP subject endpointSelector selects ep.
// policyNamespace is "" for a CCNP. Cilium's scoping is applied: a CNP adds
// k8s:io.kubernetes.pod.namespace=<policyNamespace>. An invalid selector is
// an error.
func Matches(endpointSelector map[string]any, policyNamespace string, cfg Config, ep Endpoint) (bool, error) {
	e, err := Explain(endpointSelector, policyNamespace, cfg, ep)
	return e.Matched, err
}

// Explain is Matches with a per-requirement breakdown, in requirement order
// (sorted by key). Subject selectors do not depend on cfg; it is kept so
// callers pass the same arguments to Matches and Explain.
func Explain(endpointSelector map[string]any, policyNamespace string, cfg Config, ep Endpoint) (Explanation, error) {
	es, err := subjectSelector(endpointSelector, policyNamespace)
	if err != nil {
		return Explanation{}, err
	}
	labels := parseLabels(ep.Labels)
	ex := Explanation{Matched: true, Requirements: []RequirementResult{}}
	for _, r := range es.requirements() {
		met := r.matches(labels)
		ex.Requirements = append(ex.Requirements, RequirementResult{Requirement: r.String(), Met: met})
		ex.Matched = ex.Matched && met
	}
	return ex, nil
}
