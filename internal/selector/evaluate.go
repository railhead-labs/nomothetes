package selector

import (
	"errors"
	"fmt"
)

// endpoint is an Endpoint with parsed labels.
type endpoint struct {
	Endpoint
	labels []label
	// init is true when any label has the key "init". Cilium's
	// computePolicyEnforcementAndRules checks lbls.Has("init"), which looks up
	// the key with source "any", so such endpoints are always default-deny.
	init bool
}

func parseEndpoints(eps []Endpoint) []endpoint {
	out := make([]endpoint, len(eps))
	for i, e := range eps {
		ls := parseLabels(e.Labels)
		_, init := lookup(ls, label{source: sourceAny, key: "init"})
		out[i] = endpoint{Endpoint: e, labels: ls, init: init}
	}
	return out
}

// selects reports whether r applies to e. Node rules apply only to the host,
// which has no CiliumEndpoint.
func (r *rule) selects(e endpoint) bool {
	return !r.node && matchAll(r.subject, e.labels)
}

// parseLive parses policies the cluster holds. Objects the cilium-agent would
// refuse are skipped: a restarted agent imports nothing from them. A nil
// object, or one that is not a Cilium policy or NetworkPolicy, is an error.
func parseLive(p Policies, cfg Config) ([]*policy, []*netpol, error) {
	var ps []*policy
	for _, o := range p.Cilium {
		if o == nil {
			return nil, nil, errors.New("selector: Policies.Cilium holds a nil object")
		}
		if k := o.GetKind(); k != kindCNP && k != kindCCNP {
			return nil, nil, fmt.Errorf("%s %s/%s is not a Cilium network policy", k, o.GetNamespace(), o.GetName())
		}
		if pp, err := parsePolicy(o, cfg); err == nil {
			ps = append(ps, pp)
		}
	}
	var nps []*netpol
	for _, o := range p.NetworkPolicies {
		if o == nil {
			return nil, nil, errors.New("selector: Policies.NetworkPolicies holds a nil object")
		}
		if o.GetKind() != kindNetworkPolicy {
			return nil, nil, fmt.Errorf("%s %s/%s is not a NetworkPolicy", o.GetKind(), o.GetNamespace(), o.GetName())
		}
		if !cfg.K8sNetworkPolicy {
			continue
		}
		if np, err := parseNetworkPolicy(o); err == nil {
			nps = append(nps, np)
		}
	}
	return ps, nps, nil
}

// evaluate computes default-deny per endpoint and direction. A direction is
// default-deny when any selecting entry has DefaultDeny, or the endpoint is an
// init endpoint (Cilium's computePolicyEnforcementAndRules).
func evaluate(ps []*policy, nps []*netpol, eps []endpoint) []EndpointState {
	out := make([]EndpointState, len(eps))
	for i, e := range eps {
		st := EndpointState{Endpoint: e.Endpoint, IngressDefaultDeny: e.init, EgressDefaultDeny: e.init}
		for _, p := range ps {
			for _, r := range p.rules {
				if !r.selects(e) {
					continue
				}
				st.IngressDefaultDeny = st.IngressDefaultDeny || r.dirs[0].defaultDeny
				st.EgressDefaultDeny = st.EgressDefaultDeny || r.dirs[1].defaultDeny
			}
		}
		for _, np := range nps {
			if matchAll(np.subject, e.labels) {
				st.IngressDefaultDeny = st.IngressDefaultDeny || np.ingress
				st.EgressDefaultDeny = st.EgressDefaultDeny || np.egress
			}
		}
		out[i] = st
	}
	return out
}

// Evaluate computes default-deny per endpoint and direction for a policy set,
// in the order of eps. It counts every CNP, CCNP and, when
// enable-k8s-networkpolicy is on, every NetworkPolicy. A policy the
// cilium-agent would refuse is skipped. Evaluate does not model enable-policy
// always or never; ConfigFromInfo reports those as EVAL-003.
func Evaluate(p Policies, cfg Config, eps []Endpoint) ([]EndpointState, error) {
	ps, nps, err := parseLive(p, cfg)
	if err != nil {
		return nil, err
	}
	return evaluate(ps, nps, parseEndpoints(eps)), nil
}
