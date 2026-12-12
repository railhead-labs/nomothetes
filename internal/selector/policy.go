package selector

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// Policy kinds Evaluate and Analyze read.
const (
	kindCNP           = "CiliumNetworkPolicy"
	kindCCNP          = "CiliumClusterwideNetworkPolicy"
	kindNetworkPolicy = "NetworkPolicy"
)

// directions orders the two directions in per-rule arrays.
var directions = [2]Direction{Ingress, Egress}

// candidateNameRE matches the name of a rendered candidate child (design §3).
var candidateNameRE = regexp.MustCompile(`-nmt-c[0-9a-f]{6}$`)

// ciliumProtocols are the toPorts protocols Cilium 1.18 to 1.20 accept
// (api.L4Proto, the union of the three minors). The agent refuses any other
// value, and check prints the protocol outside "observed", so it must stay a
// fixed token.
var ciliumProtocols = []string{"TCP", "UDP", "SCTP", "ICMP", "ICMPV6", "VRRP", "IGMP", "GRE", "IPIP", "IPV6", "ESP", "AH", "ANY"}

// portProto is one toPorts[].ports[] entry.
type portProto struct {
	port     string // a number or a port name; "" or "0" means every port
	endPort  int32
	protocol string // TCP, UDP, SCTP, ANY, ...
}

// l7Kind says how a toPorts entry treats L7.
type l7Kind int

const (
	l7None   l7Kind = iota // L4 only
	l7DNSAll               // DNS rules that include matchPattern "*": every name passes
	l7Filter               // other L7 rules: HTTP, Kafka, DNS without "*", l7proto
)

// portRule is one toPorts entry. It always lists at least one port: parseAllow
// drops an entry without ports, because such an entry allows nothing.
type portRule struct {
	ports []portProto
	l7    l7Kind
	dns   bool // has DNS rules, so the DNS proxy runs (CNP-008)
}

// peers is the L3 part of an allow rule.
type peers struct {
	all       bool               // every peer
	selectors []endpointSelector // fromEndpoints or toEndpoints, scoped
	entities  []string
	external  bool // CIDR, CIDR set, FQDN, node or group peers: outside the CiliumEndpoint set
}

// allowRule is one ingress or egress entry that allows something.
type allowRule struct {
	peers  peers
	l3Only bool       // no toPorts and no icmps: every port
	ports  []portRule // the toPorts entries that list ports
	fqdn   bool       // toFQDNs is set
}

// denyRule is one ingressDeny or egressDeny entry that denies something. The
// agent's deny entries carry no L7 rules (PortDenyRule holds only ports), and
// EgressDenyRule has no toFQDNs.
type denyRule struct {
	peers  peers
	l3Only bool        // no toPorts and no icmps: every port
	ports  []portProto // the ports of its toPorts entries
}

// dirRules is one direction of a rule.
type dirRules struct {
	present     bool // the direction has allow or deny entries
	defaultDeny bool // its entries turn the direction default-deny
	denyOnly    bool // deny entries and no allow entries
	allows      []*allowRule
	denies      []*denyRule
}

// rule is one Cilium rule (spec, or one entry of specs).
type rule struct {
	node    bool          // nodeSelector rule: selects the host, never a CiliumEndpoint
	subject []requirement // the scoped endpointSelector
	dirs    [2]dirRules   // indexed like directions
}

// policy is one parsed CNP or CCNP.
type policy struct {
	kind, namespace, name string
	candidate             bool // a rendered Nomothetes candidate child
	rules                 []*rule
}

// netpol is one parsed Kubernetes NetworkPolicy. Cilium gives its entries
// DefaultDeny=true in every direction it has.
type netpol struct {
	subject         []requirement
	ingress, egress bool
}

// parsePolicy parses a CNP or CCNP the way the cilium-agent imports it
// (CiliumNetworkPolicy.Parse, Rule.Sanitize). An error means the agent would
// refuse the whole object.
func parsePolicy(obj *unstructured.Unstructured, cfg Config) (*policy, error) {
	p := &policy{kind: obj.GetKind(), name: obj.GetName()}
	switch p.kind {
	case kindCNP:
		p.namespace = obj.GetNamespace()
		if p.namespace == "" {
			return nil, errors.New("a CiliumNetworkPolicy needs a namespace")
		}
	case kindCCNP:
	default:
		return nil, fmt.Errorf("kind %q is not a Cilium network policy", p.kind)
	}
	p.candidate = obj.GetLabels()[v1alpha1.LabelManagedBy] == v1alpha1.LabelManagedByValue && candidateNameRE.MatchString(p.name)

	var raws []any
	if s, ok := obj.Object["spec"]; ok && s != nil {
		raws = append(raws, s)
	}
	if ss, ok := obj.Object["specs"]; ok && ss != nil {
		list, ok := ss.([]any)
		if !ok {
			return nil, errors.New("specs must be a list")
		}
		raws = append(raws, list...)
	}
	if len(raws) == 0 {
		return nil, errors.New("spec or specs is required")
	}
	for i, raw := range raws {
		m, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("rule %d must be a map", i)
		}
		r, err := parseRule(m, p.namespace, cfg)
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", i, err)
		}
		if r.node && p.kind == kindCNP {
			return nil, fmt.Errorf("rule %d: a CiliumNetworkPolicy cannot have nodeSelector", i)
		}
		p.rules = append(p.rules, r)
	}
	return p, nil
}

func mapField(m map[string]any, key string) (map[string]any, bool, error) {
	v, ok := m[key]
	if !ok || v == nil {
		return nil, false, nil
	}
	mm, ok := v.(map[string]any)
	if !ok {
		return nil, false, fmt.Errorf("%s must be a map", key)
	}
	return mm, true, nil
}

func listField(m map[string]any, key string) ([]any, bool, error) {
	v, ok := m[key]
	if !ok || v == nil {
		return nil, false, nil
	}
	l, ok := v.([]any)
	if !ok {
		return nil, false, fmt.Errorf("%s must be a list", key)
	}
	return l, true, nil
}

// parseRule parses one rule map. namespace is "" for a CCNP.
func parseRule(m map[string]any, namespace string, cfg Config) (*rule, error) {
	es, hasES, err := mapField(m, "endpointSelector")
	if err != nil {
		return nil, err
	}
	_, hasNS, err := mapField(m, "nodeSelector")
	if err != nil {
		return nil, err
	}
	switch {
	case hasES && hasNS:
		return nil, errors.New("a rule cannot have both endpointSelector and nodeSelector")
	case !hasES && !hasNS:
		return nil, errors.New("a rule needs endpointSelector or nodeSelector")
	}
	r := &rule{node: hasNS}
	matchesInit := false
	if hasES {
		plain, err := parseSelector(es, sourceAny)
		if err != nil {
			return nil, fmt.Errorf("endpointSelector: %w", err)
		}
		matchesInit = plain.hasKey(keyInit)
		scoped, err := subjectSelector(es, namespace)
		if err != nil {
			return nil, fmt.Errorf("endpointSelector: %w", err)
		}
		r.subject = scoped.requirements()
	}
	edd, _, err := mapField(m, "enableDefaultDeny")
	if err != nil {
		return nil, err
	}
	total := 0
	for i, d := range directions {
		allows, _, err := listField(m, string(d))
		if err != nil {
			return nil, err
		}
		denies, _, err := listField(m, string(d)+"Deny")
		if err != nil {
			return nil, err
		}
		total += len(allows) + len(denies)
		dr := &r.dirs[i]
		dr.present = len(allows)+len(denies) > 0
		dr.denyOnly = len(allows) == 0 && len(denies) > 0
		// Rule.Sanitize: with enable-non-default-deny-policies off, both
		// directions are forced to default-deny; otherwise an unset value
		// defaults to true whenever the direction has entries.
		dr.defaultDeny = dr.present
		if cfg.NonDefaultDenyPolicies {
			if v, ok := edd[string(d)].(bool); ok {
				dr.defaultDeny = dr.present && v
			}
		}
		for j, item := range allows {
			am, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%s[%d] must be a map", d, j)
			}
			a, err := parseAllow(am, d, namespace, cfg, matchesInit)
			if err != nil {
				return nil, fmt.Errorf("%s[%d]: %w", d, j, err)
			}
			if a != nil {
				dr.allows = append(dr.allows, a)
			}
		}
		for j, item := range denies {
			dm, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%sDeny[%d] must be a map", d, j)
			}
			dn, err := parseDeny(dm, d, namespace, cfg, matchesInit)
			if err != nil {
				return nil, fmt.Errorf("%sDeny[%d]: %w", d, j, err)
			}
			if dn != nil {
				dr.denies = append(dr.denies, dn)
			}
		}
	}
	if total == 0 {
		return nil, errors.New("a rule must have at least one of ingress, ingressDeny, egress or egressDeny")
	}
	return r, nil
}

// parseAllow parses one allow entry (parseEntry).
func parseAllow(m map[string]any, d Direction, namespace string, cfg Config, matchesInit bool) (*allowRule, error) {
	return parseEntry(m, d, false, namespace, cfg, matchesInit)
}

// parseDeny parses one deny entry (parseEntry). It returns nil when the entry
// denies nothing.
func parseDeny(m map[string]any, d Direction, namespace string, cfg Config, matchesInit bool) (*denyRule, error) {
	a, err := parseEntry(m, d, true, namespace, cfg, matchesInit)
	if a == nil || err != nil {
		return nil, err
	}
	dn := &denyRule{peers: a.peers, l3Only: a.l3Only}
	for _, pr := range a.ports {
		dn.ports = append(dn.ports, pr.ports...)
	}
	return dn, nil
}

// l3Members lists the peer fields of one entry that Cilium's Rule.Sanitize
// allows at most one of (pkg/policy/api/rule_validation.go at 1.18.17,
// 1.19.11 and 1.20.5: IngressCommonRule.sanitize, EgressCommonRule.l3Members,
// and EgressRule.l3Members, which adds ToFQDNs for allow entries only).
func l3Members(d Direction, deny bool) []string {
	prefix := "from"
	if d == Egress {
		prefix = "to"
	}
	var out []string
	for _, f := range []string{"Endpoints", "CIDR", "CIDRSet", "Entities", "Nodes", "Groups"} {
		out = append(out, prefix+f)
	}
	if d == Egress {
		out = append(out, "toServices")
		if !deny {
			out = append(out, "toFQDNs")
		}
	}
	return out
}

// checkEntry repeats two checks the agent's Rule.Sanitize makes on every allow
// and deny entry, the same at Cilium 1.18.17, 1.19.11 and 1.20.5
// (pkg/policy/api/rule_validation.go):
//   - at most one non-empty L3 peer field (IngressCommonRule.sanitize and
//     EgressCommonRule.sanitize: "combining %s and %s is not supported yet").
//     A field counts by its length, so an empty list or null beside a filled
//     one passes. The user's toEndpoints and toCIDRSet entries are never
//     Generated (that field is not in the JSON), so they count beside
//     toServices. fromRequires and toRequires are not peer fields, and
//     toPorts may sit beside any peer field (l3DependentL4Support is true for
//     each).
//   - not both a non-empty toPorts and a non-empty icmps
//     (errUnsupportedICMPWithToPorts).
//
// A failure makes the agent refuse the whole policy.
func checkEntry(m map[string]any, d Direction, deny bool) error {
	var set []string
	for _, f := range l3Members(d, deny) {
		if list, _ := m[f].([]any); len(list) > 0 {
			set = append(set, f)
		}
	}
	if len(set) > 1 {
		return fmt.Errorf("combining %s and %s is not supported", set[0], set[1])
	}
	toPorts, _ := m["toPorts"].([]any)
	icmps, _ := m["icmps"].([]any)
	if len(toPorts) > 0 && len(icmps) > 0 {
		return errors.New("icmps may not be combined with toPorts in one entry")
	}
	return nil
}

// parseEntry parses one allow entry, or one deny entry when deny is true. It
// returns an error when the agent would refuse the entry (checkEntry). It
// returns nil when the entry allows (or denies) nothing: an empty entry
// ("- {}"), any explicitly empty endpoint, entity, CIDR, CIDR-set or node
// list (even beside a filled-in L3 field), L3 fields that select nothing, or
// toPorts entries that all lack ports and icmps entries that all lack fields.
// An empty toFQDNs, toGroups, fromGroups or toServices list is not an L3
// field, because Cilium treats it as missing.
//
// An icmps entry without fields merges no filter (ICMPRule.GetPortProtocols
// returns one port per field, at 1.18.17, 1.19.11 and 1.20.5), yet the entry
// is not L3-only either, so it allows nothing, as a toPorts entry without
// ports does.
//
// A deny entry is read the same way, with three differences. Its toPorts
// entries hold only ports (PortDenyRule; L7 rules are ignored). It has no
// toFQDNs. Its toServices is never filled in, because the service watcher
// (pkg/policy/k8s/service.go processRule) rewrites only egress allow entries,
// so toServices is no L3 field there and an empty toEndpoints or toCIDRSet
// beside it selects nothing (1.18 EgressDenyRule
// GetDestinationEndpointSelectorsWithRequirements; 1.20 RulesToPolicyEntries
// passes no toServices to mergeEndpointSelectors).
//
// Cilium 1.19 and 1.20 (mergeEndpointSelectors) and 1.18
// (getAggregatedSelectors, Get*EndpointSelectorsWithRequirements) select
// nothing as soon as one of those five lists is empty, and Sanitize does not
// refuse it because it counts only non-empty lists. An entry with toServices
// survives only an empty toEndpoints or toCIDRSet, because the service watcher
// (pkg/policy/k8s/service.go processRule) appends generated entries to those
// two lists and no others; an empty toEntities, toCIDR or toNodes beside
// toServices still selects nothing. The watcher fills toEndpoints for a
// Service with a selector and toCIDRSet for one without, so an empty list of
// the other kind stays empty; check cannot see the Service, so the entry
// counts as every peer like any other toServices entry. Known limit: on 1.18 an
// empty toEntities, toCIDR or toCIDRSet beside a non-empty toFQDNs still
// selects the FQDNs (EgressRule.SetAggregatedSelectors appends them after the
// check); Config has no Cilium minor, so this follows 1.19 and 1.20.
func parseEntry(m map[string]any, d Direction, deny bool, namespace string, cfg Config, matchesInit bool) (*allowRule, error) {
	if err := checkEntry(m, d, deny); err != nil {
		return nil, err
	}
	prefix := "from"
	if d == Egress {
		prefix = "to"
	}
	a := &allowRule{}
	l3 := false
	emptyList := false  // an endpoint or CIDR-set list is present but empty (the watcher may fill it for toServices)
	emptyFixed := false // an entity, CIDR or node list is present but empty (nothing ever fills it)

	eps, has, err := listField(m, prefix+"Endpoints")
	if err != nil {
		return nil, err
	}
	l3 = l3 || has
	emptyList = emptyList || (has && len(eps) == 0)
	for i, item := range eps {
		sm, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%sEndpoints[%d] must be a map", prefix, i)
		}
		es, err := peerSelector(sm, namespace, cfg, matchesInit)
		if err != nil {
			return nil, fmt.Errorf("%sEndpoints[%d]: %w", prefix, i, err)
		}
		a.peers.selectors = append(a.peers.selectors, es)
	}

	ents, has, err := listField(m, prefix+"Entities")
	if err != nil {
		return nil, err
	}
	l3 = l3 || has
	emptyFixed = emptyFixed || (has && len(ents) == 0)
	for _, e := range ents {
		s, ok := e.(string)
		if !ok {
			return nil, fmt.Errorf("%sEntities must hold strings", prefix)
		}
		a.peers.entities = append(a.peers.entities, s)
	}

	externalFields := []string{prefix + "CIDR", prefix + "CIDRSet", prefix + "Nodes", prefix + "Groups"}
	if d == Egress && !deny {
		externalFields = append(externalFields, "toFQDNs")
	}
	for _, f := range externalFields {
		list, has, err := listField(m, f)
		if err != nil {
			return nil, err
		}
		if f == prefix+"Groups" || f == "toFQDNs" {
			// Cilium never checks these lists for being empty, so an empty
			// one is the same as a missing field, not an L3 field that
			// selects nothing (1.18 getAggregatedSelectors, 1.20
			// mergeEndpointSelectors).
			l3 = l3 || len(list) > 0
		} else {
			l3 = l3 || has
			if f == prefix+"CIDRSet" {
				emptyList = emptyList || (has && len(list) == 0)
			} else {
				emptyFixed = emptyFixed || (has && len(list) == 0)
			}
		}
		a.peers.external = a.peers.external || len(list) > 0
		a.fqdn = a.fqdn || (f == "toFQDNs" && len(list) > 0)
	}
	if d == Egress && !deny {
		// toServices can select backends that are CiliumEndpoints or not;
		// check cannot resolve them, so they count as every peer. Cilium
		// zeroes L3 for toServices only when the list is non-empty, so an
		// empty list is the same as a missing field. In a deny entry nothing
		// fills toServices in, so it is no L3 field there (parseEntry).
		list, _, err := listField(m, "toServices")
		if err != nil {
			return nil, err
		}
		l3 = l3 || len(list) > 0
		a.peers.all = a.peers.all || len(list) > 0
	}

	toPorts, _, err := listField(m, "toPorts")
	if err != nil {
		return nil, err
	}
	for i, item := range toPorts {
		pm, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("toPorts[%d] must be a map", i)
		}
		var pr portRule
		if deny {
			pr.ports, err = parsePorts(pm) // PortDenyRule holds only ports
		} else {
			pr, err = parsePortRule(pm)
		}
		if err != nil {
			return nil, fmt.Errorf("toPorts[%d]: %w", i, err)
		}
		// Cilium merges one filter per listed port and fills in no default
		// (1.18 mergeIngress/mergeEgress, 1.20 mergeL4Filter), so a toPorts
		// entry without ports allows nothing, L7 rules included.
		if len(pr.ports) > 0 {
			a.ports = append(a.ports, pr)
		}
	}
	icmps, _, err := listField(m, "icmps")
	if err != nil {
		return nil, err
	}
	icmpTypes := 0 // icmps entries with fields: only those merge a filter
	for i, item := range icmps {
		im, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("icmps[%d] must be a map", i)
		}
		fields, _, err := listField(im, "fields")
		if err != nil {
			return nil, fmt.Errorf("icmps[%d]: %w", i, err)
		}
		if len(fields) > 0 {
			icmpTypes++
		}
	}
	a.l3Only = len(toPorts) == 0 && len(icmps) == 0
	if !a.l3Only && len(a.ports) == 0 && icmpTypes == 0 {
		// Every toPorts entry lacks ports and every icmps entry lacks
		// fields. The entry still has L4, so it is not L3-only either: it
		// allows nothing.
		return nil, nil
	}
	if emptyFixed || (emptyList && (deny || !a.peers.all)) {
		// One empty endpoint, entity, CIDR, CIDR-set or node list makes
		// Cilium select nothing, whatever the other L3 fields hold. With
		// toServices in an allow entry (a.peers.all here), the watcher
		// appends generated entries only to toEndpoints or toCIDRSet, so only
		// an empty one of those two can be filled in; an empty entity, CIDR
		// or node list stays empty, and so does every list of a deny entry.
		return nil, nil
	}

	switch {
	case !l3 && a.l3Only:
		return nil, nil // "- {}": the direction is on and nothing is allowed
	case !l3:
		a.peers.all = true // toPorts or icmps without L3 peers allow every peer
	case !a.peers.all && !a.peers.external && len(a.peers.selectors) == 0 && !slices.ContainsFunc(a.peers.entities, func(e string) bool { return e != "none" }):
		return nil, nil // only empty L3 lists or entity none: nothing is selected
	}
	return a, nil
}

func parsePortRule(m map[string]any) (portRule, error) {
	var pr portRule
	ports, err := parsePorts(m)
	if err != nil {
		return pr, err
	}
	pr.ports = ports
	rules, _, err := mapField(m, "rules")
	if err != nil {
		return pr, err
	}
	filter := false
	for _, k := range []string{"http", "kafka", "l7"} {
		if list, _, _ := listField(rules, k); len(list) > 0 {
			filter = true
		}
	}
	if s, _ := rules["l7proto"].(string); s != "" {
		filter = true
	}
	dns, _, err := listField(rules, "dns")
	if err != nil {
		return pr, err
	}
	pr.dns = len(dns) > 0
	dnsAll := false
	for _, item := range dns {
		if dm, ok := item.(map[string]any); ok && dm["matchPattern"] == "*" {
			dnsAll = true
		}
	}
	switch {
	case filter || (pr.dns && !dnsAll):
		pr.l7 = l7Filter
	case dnsAll:
		pr.l7 = l7DNSAll
	}
	return pr, nil
}

// parsePorts reads the ports list of one toPorts entry.
func parsePorts(m map[string]any) ([]portProto, error) {
	var out []portProto
	ports, _, err := listField(m, "ports")
	if err != nil {
		return nil, err
	}
	for i, item := range ports {
		pm, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("ports[%d] must be a map", i)
		}
		pp := portProto{protocol: "ANY"}
		switch v := pm["port"].(type) {
		case nil:
		case string:
			pp.port = v
		case int64:
			pp.port = strconv.FormatInt(v, 10)
		case float64:
			pp.port = strconv.FormatInt(int64(v), 10)
		default:
			return nil, fmt.Errorf("ports[%d].port must be a string or number", i)
		}
		switch v := pm["endPort"].(type) {
		case nil:
		case int64:
			pp.endPort = int32(v)
		case float64:
			pp.endPort = int32(v)
		default:
			return nil, fmt.Errorf("ports[%d].endPort must be a number", i)
		}
		switch v := pm["protocol"].(type) {
		case nil:
		case string:
			if v != "" {
				pp.protocol = strings.ToUpper(v)
			}
			if !slices.Contains(ciliumProtocols, pp.protocol) {
				return nil, fmt.Errorf("ports[%d].protocol %q is not a protocol Cilium knows", i, v)
			}
		default:
			return nil, fmt.Errorf("ports[%d].protocol must be a string", i)
		}
		out = append(out, pp)
	}
	return out, nil
}

// parseNetworkPolicy parses a networking.k8s.io/v1 NetworkPolicy the way
// Cilium does (pkg/k8s/network_policy.go): an ingress entry exists when the
// policy has ingress rules, or policyTypes holds Ingress, or policyTypes does
// not hold Egress; an egress entry exists when it has egress rules or
// policyTypes holds Egress.
func parseNetworkPolicy(obj *unstructured.Unstructured) (*netpol, error) {
	if obj.GetKind() != kindNetworkPolicy {
		return nil, fmt.Errorf("kind %q is not a NetworkPolicy", obj.GetKind())
	}
	ns := obj.GetNamespace()
	if ns == "" {
		ns = "default"
	}
	spec, _, err := mapField(obj.Object, "spec")
	if err != nil {
		return nil, err
	}
	podSelector, _, err := mapField(spec, "podSelector")
	if err != nil {
		return nil, err
	}
	es, err := networkPolicySubject(podSelector, ns)
	if err != nil {
		return nil, fmt.Errorf("podSelector: %w", err)
	}
	types, _, err := listField(spec, "policyTypes")
	if err != nil {
		return nil, err
	}
	ingress, _, err := listField(spec, "ingress")
	if err != nil {
		return nil, err
	}
	egress, _, err := listField(spec, "egress")
	if err != nil {
		return nil, err
	}
	has := func(t string) bool { return slices.Contains(types, any(t)) }
	return &netpol{
		subject: es.requirements(),
		ingress: len(ingress) > 0 || has("Ingress") || !has("Egress"),
		egress:  len(egress) > 0 || has("Egress"),
	}, nil
}
