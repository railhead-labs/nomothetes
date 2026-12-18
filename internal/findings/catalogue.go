package findings

// Code is a stable finding code. `nomo explain` and `-o github` use it.
type Code string

// Severity of a finding. The first four come from design §6. Inconclusive
// marks a part that cannot be evaluated; it maps to exit 3.
type Severity string

const (
	Blocking       Severity = "blocking"
	ReviewRequired Severity = "review_required"
	Warning        Severity = "warning"
	Info           Severity = "info"
	Inconclusive   Severity = "inconclusive"
)

// Entry documents one finding code.
type Entry struct {
	Code      Code
	Severity  Severity
	Consent   Consent // the plan consent that clears it; "" when none. Only blocking codes and the EVAL-* inconclusive codes take one.
	Milestone string  // the milestone that first emits it
	Title     string  // fixed one-line message (Finding.Message)
	Explain   string  // fixed text for `nomo explain`
}

// Finding codes. Codes marked "new" are not in the design's catalogue; the
// M0.01 plan lists why each was added.
const (
	CNP001 Code = "CNP-001"
	CNP002 Code = "CNP-002"
	CNP003 Code = "CNP-003"
	CNP004 Code = "CNP-004"
	CNP005 Code = "CNP-005"
	CNP006 Code = "CNP-006"
	CNP007 Code = "CNP-007"
	CNP008 Code = "CNP-008"
	CNP009 Code = "CNP-009"
	CNP010 Code = "CNP-010"
	CNP011 Code = "CNP-011" // new: widening
	CNP012 Code = "CNP-012" // new: enable-non-default-deny-policies off or unknown
	CNP013 Code = "CNP-013" // new: L7 type removed in this Cilium minor
	CNP014 Code = "CNP-014" // new: L7 type deprecated in this Cilium minor

	TP001 Code = "TP-001"
	TP002 Code = "TP-002"
	TP003 Code = "TP-003"
	TP004 Code = "TP-004"
	TP005 Code = "TP-005"
	TP006 Code = "TP-006"
	TP007 Code = "TP-007"
	TP008 Code = "TP-008"

	GW001 Code = "GW-001"
	GW002 Code = "GW-002"
	GW003 Code = "GW-003"
	GW004 Code = "GW-004"
	GW005 Code = "GW-005"
	GW006 Code = "GW-006"

	WAVE001   Code = "WAVE-001"
	ADOPT001  Code = "ADOPT-001"
	LAYOUT001 Code = "LAYOUT-001"
	CFG001    Code = "CFG-001"
	BYPASS001 Code = "BYPASS-001"
	REV001    Code = "REV-001"

	CLS001 Code = "CLS-001" // new: measured evidence required, no verified record
	CLS002 Code = "CLS-002" // new: Narrowing
	CLS003 Code = "CLS-003" // new: DenyOrL7

	SPEC001 Code = "SPEC-001" // new: file does not parse
	SPEC002 Code = "SPEC-002" // new: schema or CEL violation
	SPEC003 Code = "SPEC-003" // new: renderer rejects (InvalidSpec)
	SPEC004 Code = "SPEC-004" // new: server-side dry-run rejected

	EVAL001 Code = "EVAL-001" // new: ClusterNetworkPolicy or AdminNetworkPolicy present
	EVAL002 Code = "EVAL-002" // new: CiliumEndpoints unavailable
	EVAL003 Code = "EVAL-003" // new: policy enforcement mode always or never
	EVAL004 Code = "EVAL-004" // new: Cilium configuration unknown, or nomothetes-info not found or stale
)

// Catalogue lists every finding code. Codes never change meaning.
var Catalogue = []Entry{
	// Cilium, blocking.
	{CNP001, Blocking, ConsentUnshadowed, "M0", "Default-deny flip without measured evidence",
		"The change turns endpoints default-deny (a first policy, or a selector that picks up new endpoints) and no verified promotion record with matching content exists. Before M2 measured evidence cannot exist, so plan needs --accept unshadowed."},
	{CNP002, Blocking, "", "M0", "Egress default-deny flip without a DNS allow",
		"Endpoints become egress default-deny and no rule allows DNS to kube-dns. Name resolution would fail. Add a DNS allow."},
	{CNP003, Blocking, ConsentProtected, "M0", "Target is a protected namespace",
		"The policy selects endpoints in a protected namespace, or a CCNP does not exclude every protected namespace. Applying it also needs the allow-protected annotation and the protected-override role."},
	{CNP006, Blocking, "", "M0", "Host policy (nodeSelector) is not supported",
		"Policies with nodeSelector select nodes, not pods. Nomothetes does not manage host firewall policies, and a CNP with nodeSelector is rejected by every agent."},
	{CNP008, Blocking, "", "M0", "toFQDNs without a DNS rule",
		"toFQDNs learns IPs through the DNS proxy, which needs an L7 DNS rule on the same endpoints. Without it the FQDN allow never matches."},
	{CNP009, Blocking, ConsentL7Bypass, "M0", "L7 filtering is bypassed during evaluation",
		"The candidate has an L4-only or DNS '*' rule on a port where an enforcing policy has L7 rules for the same peers. That L7 filtering is off while the candidate exists."},
	{CNP011, Blocking, ConsentWidening, "M0", "Candidate allows take effect at once",
		"On endpoints that are already default-deny, the candidate's allows (including L7 allows) apply as soon as it is created. Evaluation is not side-effect free."},
	{CNP012, Blocking, "", "M0", "Cilium enable-non-default-deny-policies is off or unknown",
		"Cilium forces enableDefaultDeny to true when this agent option is false, so a shadow candidate would enforce. Set the Helm value enableNonDefaultDenyPolicies=true."},
	{CNP013, Blocking, "", "M0", "L7 rule type removed in this Cilium minor",
		"Cilium 1.20 removed Kafka, l7proto and l7 rules. A strict write fails and a non-strict write silently drops the rule, widening access."},
	// Cilium, review required.
	{CNP005, ReviewRequired, "", "M0", "World, CIDR or wildcard FQDN peer",
		"The policy allows traffic to or from world, a CIDR or a wildcard FQDN. A human must review the scope."},
	{CNP007, ReviewRequired, "", "M0", "Deny-only default-deny flip",
		"A direction that holds only deny rules still turns the endpoints default-deny for that direction."},
	{CNP010, ReviewRequired, "", "M0", "Candidate added next to an existing resource",
		"The candidate's allows apply at once on endpoints the primary holds in default-deny. This matters for reverts and hand edits that skip plan."},
	// Cilium, warning and info.
	{CNP014, Warning, "", "M0", "L7 rule type deprecated in this Cilium minor",
		"Kafka (deprecated in 1.19) and l7proto (deprecated in 1.18) are removed in Cilium 1.20. Plan a replacement before upgrading."},
	{CNP004, Info, "", "M0", "'- {}' is deny-all for its direction",
		"An empty rule in ingress or egress turns the direction on and allows nothing."},
	// Tetragon (M4).
	{TP001, Blocking, "", "M4", "Enforcement without monitor evidence", "An enforcing TracingPolicy change needs measured monitor evidence first."},
	{TP002, Blocking, "", "M4", "GetUrl or DnsLookup action", "GetUrl and DnsLookup actions are not supported."},
	{TP004, Blocking, "", "M4", "Enforcement with no selectors", "An enforcing TracingPolicy without selectors would act on every process."},
	{TP006, Blocking, "", "M4", "Invalid policy-mode", "policy-mode is set by Nomothetes; a user-set value is rejected."},
	{TP007, Blocking, "", "M4", "Enforcement with gRPC off", "Enforcement actions need the Tetragon gRPC tier."},
	{TP008, ReviewRequired, "", "M4", "Buffer-type argument capture or returnCopy", "Captured buffers would reach the store and the model."},
	{TP003, Warning, "", "M4", "Sigkill on a write hook without Override", "Sigkill after a write has already let the write happen."},
	{TP005, Warning, "", "M4", "nodeSelector fails open", "Nodes whose labels fail the nodeSelector run without the policy."},
	// Gateway (M3).
	{GW001, Blocking, "", "M3", "Route apiVersion not served", "The cluster does not serve this route apiVersion."},
	{GW002, Blocking, "", "M3", "Cross-namespace backend without ReferenceGrant", "The backend owner must create a ReferenceGrant; the YAML is printed."},
	{GW004, Blocking, "", "M3", "Route kind unsupported by this Cilium", "This Cilium minor does not support the route kind."},
	{GW005, Blocking, "", "M3", "TLS Terminate on Cilium", "Cilium does not support TLS Terminate for this route."},
	{GW006, Blocking, ConsentHostnameOverlap, "M3", "Hostname overlaps another namespace's route", "Another namespace's route uses the same hostname on the same listener."},
	{GW003, Warning, "", "M3", "Same-namespace hostname overlap", "Another route in this namespace uses the same hostname on the same listener."},
	// Other.
	{WAVE001, Blocking, ConsentOutOfOrder, "M0", "Wave order not met",
		"An earlier-wave cluster does not hold this policy with the same resource contentHash and Accepted=True."},
	{ADOPT001, Blocking, ConsentAdopt, "M0", "Takeover of an existing object",
		"The policy adopts an object it did not create. A human must also label it adoptable with their own credential."},
	{LAYOUT001, Blocking, "", "M0", "Path, kind and namespace disagree",
		"The file's kind or metadata.namespace does not match its path under the workspace layout."},
	{CFG001, ReviewRequired, "", "M0", "Workspace or ignore file changed",
		"The change edits workspace clusters, class or gates, or .nomo/ignore.yaml. A platform owner must review it."},
	{BYPASS001, ReviewRequired, "", "M0", "GATE BYPASSED BY ANNOTATION",
		"The policy carries the policy.nomothetes.io/accepted annotation. verify honours it only with an approving review from gates.bypassApprovers."},
	{REV001, Warning, "", "M0", "Removal or revert",
		"The change removes the resource or restores an earlier resource. It is allowed so incidents are never blocked."},
	// Classifier (new).
	{CLS001, Blocking, ConsentUnshadowed, "M0", "Change needs measured evidence",
		"A FirstPolicy, SelectorAdds or TetragonEnforce label needs a verified promotion record with matching contentHash. Offline lint can check only its shape, so it reports it as unverified."},
	{CLS002, Blocking, ConsentNarrowing, "M0", "Narrowing change",
		"Endpoints leave the selector, or allows on still-selected endpoints change or disappear, or the input could not be classified. Until estimates exist (M5), this needs --accept narrowing."},
	{CLS003, Blocking, ConsentDenyL7, "M0", "Deny or L7 rule change",
		"The change adds or edits deny rules or toPorts[].rules, including in a first policy. Measured evidence cannot cover these, so it needs --accept deny-l7."},
	// Spec (new).
	{SPEC001, Blocking, "", "M0", "File does not parse", "The file is not valid YAML or JSON, or a document has no apiVersion and kind."},
	{SPEC002, Blocking, "", "M0", "Schema or CEL violation", "The object fails the CRD schema or a CEL rule of the embedded bundle."},
	{SPEC003, Blocking, "", "M0", "Renderer rejects the spec", "The renderer would set InvalidSpec. The detail names the field."},
	{SPEC004, Blocking, "", "M0", "Server-side dry-run rejected", "The API server rejected a dryRun=All request with fieldValidation=Strict."},
	// Evaluation (new). These map to exit 3. `plan --accept inconclusive`
	// (design §16.3 item 4) consents to them: the result still exits 3, but
	// plan writes a plan file (Cleared). No other code takes that consent.
	// CLI/operator skew outside N and N-1 (a nomothetes-info with another
	// schema) is not one of them: it is an environment error, exit 4 (design
	// §10), and no consent clears it.
	{EVAL001, Inconclusive, ConsentInconclusive, "M0", "ClusterNetworkPolicy or AdminNetworkPolicy present",
		"Tiered network policies change default-deny in ways check does not model. The result is cannot evaluate. plan writes a plan only with --accept inconclusive."},
	{EVAL002, Inconclusive, ConsentInconclusive, "M0", "CiliumEndpoints unavailable",
		"The CiliumEndpoint CRD is disabled or unreadable, so selectors cannot be evaluated. plan writes a plan only with --accept inconclusive."},
	{EVAL003, Inconclusive, ConsentInconclusive, "M0", "Policy enforcement mode is always or never",
		"With enable-policy=always or never, default-deny does not follow the policies. plan writes a plan only with --accept inconclusive."},
	{EVAL004, Inconclusive, ConsentInconclusive, "M0", "Cilium configuration unknown",
		"nomothetes-info is not found or stale, or a Cilium setting check needs is absent or unreadable. plan writes a plan only with --accept inconclusive. A nomothetes-info with another schema is not EVAL-004: nomo and the operator are outside the supported skew (nomo N or N-1 against operator N), an environment error (exit 4) that no consent clears."},
}

// Lookup returns the catalogue entry for code.
func Lookup(code Code) (Entry, bool) {
	for _, e := range Catalogue {
		if e.Code == code {
			return e, true
		}
	}
	return Entry{}, false
}
