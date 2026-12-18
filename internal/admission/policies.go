package admission

import (
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// Labels on the VAPs and bindings. They are fixed, so the chart and the
// operator produce identical objects.
var objectLabels = map[string]string{
	"app.kubernetes.io/name":      "nomothetes",
	"app.kubernetes.io/part-of":   "nomothetes",
	"app.kubernetes.io/component": "admission",
}

// ExpectedObjects returns the three VAPs and bindings for cfg, in PolicyNames
// order. internal/chartgen generates the chart's admission template from the
// same builders, and a chart test proves that `helm template` renders objects
// Compare accepts for the rendered nomothetes-config.
func ExpectedObjects(cfg *opconfig.Config) ([]Expected, error) {
	l, err := literalsFor(cfg)
	if err != nil {
		return nil, err
	}
	return build(l), nil
}

func build(l literals) []Expected {
	return []Expected{
		pair(PolicyAuthorizer, authorizerSpec(l)),
		pair(PolicyChildrenGuard, childrenGuardSpec(l)),
		pair(PolicyCRDGuard, crdGuardSpec()),
	}
}

func pair(name string, spec admissionregistrationv1.ValidatingAdmissionPolicySpec) Expected {
	return Expected{
		Policy: &admissionregistrationv1.ValidatingAdmissionPolicy{
			TypeMeta:   metav1.TypeMeta{APIVersion: "admissionregistration.k8s.io/v1", Kind: "ValidatingAdmissionPolicy"},
			ObjectMeta: metav1.ObjectMeta{Name: name, Labels: copyLabels()},
			Spec:       spec,
		},
		Binding: &admissionregistrationv1.ValidatingAdmissionPolicyBinding{
			TypeMeta:   metav1.TypeMeta{APIVersion: "admissionregistration.k8s.io/v1", Kind: "ValidatingAdmissionPolicyBinding"},
			ObjectMeta: metav1.ObjectMeta{Name: name, Labels: copyLabels()},
			Spec: admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec{
				PolicyName:        name,
				ValidationActions: []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny},
			},
		},
	}
}

func copyLabels() map[string]string {
	out := make(map[string]string, len(objectLabels))
	for k, v := range objectLabels {
		out[k] = v
	}
	return out
}

// matchResources sets every defaulted field explicitly, so the object the
// API server stores equals the one built here.
func matchResources(rules ...admissionregistrationv1.NamedRuleWithOperations) *admissionregistrationv1.MatchResources {
	return &admissionregistrationv1.MatchResources{
		NamespaceSelector: &metav1.LabelSelector{},
		ObjectSelector:    &metav1.LabelSelector{},
		MatchPolicy:       ptr.To(admissionregistrationv1.Equivalent),
		ResourceRules:     rules,
	}
}

func rule(group string, ops []admissionregistrationv1.OperationType, resources ...string) admissionregistrationv1.NamedRuleWithOperations {
	return admissionregistrationv1.NamedRuleWithOperations{
		RuleWithOperations: admissionregistrationv1.RuleWithOperations{
			Operations: ops,
			Rule: admissionregistrationv1.Rule{
				APIGroups:   []string{group},
				APIVersions: []string{"*"},
				Resources:   resources,
				Scope:       ptr.To(admissionregistrationv1.AllScopes),
			},
		},
	}
}

var writeOps = []admissionregistrationv1.OperationType{
	admissionregistrationv1.Create, admissionregistrationv1.Update, admissionregistrationv1.Delete,
}

func v(name, expr string) admissionregistrationv1.Variable {
	return admissionregistrationv1.Variable{Name: name, Expression: expr}
}

func check(expr, message string) admissionregistrationv1.Validation {
	return admissionregistrationv1.Validation{Expression: expr, Message: message}
}

// authorizerSpec: design §3 "nomothetes-authorizer".
func authorizerSpec(l literals) admissionregistrationv1.ValidatingAdmissionPolicySpec {
	g := v1alpha1.GroupVersion.Group
	return admissionregistrationv1.ValidatingAdmissionPolicySpec{
		FailurePolicy: ptr.To(admissionregistrationv1.Fail),
		MatchConstraints: matchResources(rule(g, writeOps,
			"managedpolicies", "managedpolicies/status", "clustermanagedpolicies", "clustermanagedpolicies/status")),
		MatchConditions: []admissionregistrationv1.MatchCondition{{
			Name:       "relevant-change",
			Expression: authorizerRelevant,
		}},
		Variables:   authorizerVariables(l),
		Validations: authorizerValidations,
	}
}

// authorizerRelevant skips UPDATEs that change neither spec nor annotations,
// unless they write status, change ownerReferences or drop the orphan
// finalizer of a terminating object.
const authorizerRelevant = "request.operation != 'UPDATE' || request.?subResource.orValue('') == 'status' || " +
	"object.spec != oldObject.spec || " +
	"object.metadata.?annotations.orValue({}) != oldObject.metadata.?annotations.orValue({}) || " +
	"object.metadata.?ownerReferences.orValue([]) != oldObject.metadata.?ownerReferences.orValue([]) || " +
	"(has(oldObject.metadata.deletionTimestamp) && 'orphan' in oldObject.metadata.?finalizers.orValue([]) && " +
	"!('orphan' in object.metadata.?finalizers.orValue([])))"

func authorizerVariables(l literals) []admissionregistrationv1.Variable {
	gr := func(kindVar string) string {
		return "variables." + kindVar + " in variables.kinds ? variables.kinds[variables." + kindVar + "] : ['unknown.nomothetes.io', 'unknown']"
	}
	authz := func(grVar, verb string, named bool) string {
		e := "authorizer.group(variables." + grVar + "[0]).resource(variables." + grVar + "[1]).namespace(variables.ns)"
		if named {
			e += ".name(variables.name)"
		}
		return e + ".check('" + verb + "').allowed()"
	}
	return []admissionregistrationv1.Variable{
		// Configuration: the chart templates these expressions (see chart.go).
		v("operatorUser", l.OperatorUser),
		v("systemDeleters", l.SystemDeleters),
		v("gitopsAppliers", l.GitOpsAppliers),
		// Fixed.
		v("kinds", kindMapLiteral()),
		v("isCreate", "request.operation == 'CREATE'"),
		v("isUpdate", "request.operation == 'UPDATE'"),
		v("isDelete", "request.operation == 'DELETE'"),
		v("isStatus", "request.?subResource.orValue('') == 'status'"),
		v("isSystemDeleter", "request.userInfo.username in variables.systemDeleters"),
		v("ns", "request.?namespace.orValue('')"),
		v("isGitOpsApplier", "request.userInfo.username in variables.gitopsAppliers"),
		// The primary child's name is always the policy's name (CRD CEL).
		v("name", "variables.isDelete ? oldObject.metadata.name : object.metadata.name"),
		v("newAnn", "variables.isDelete ? {} : object.metadata.?annotations.orValue({})"),
		v("oldAnn", "variables.isCreate ? {} : oldObject.metadata.?annotations.orValue({})"),
		v("specChanged", "variables.isCreate || (variables.isUpdate && object.spec != oldObject.spec)"),
		v("annotationsChanged", "variables.isCreate || (variables.isUpdate && variables.newAnn != variables.oldAnn)"),
		v("newR", "!variables.isDelete && has(object.spec.resource)"),
		v("oldR", "!variables.isCreate && has(oldObject.spec.resource)"),
		v("newC", "!variables.isDelete && has(object.spec.candidate)"),
		v("oldC", "!variables.isCreate && has(oldObject.spec.candidate)"),
		v("newRKind", "variables.newR ? object.spec.resource.apiVersion + '/' + object.spec.resource.kind : ''"),
		v("oldRKind", "variables.oldR ? oldObject.spec.resource.apiVersion + '/' + oldObject.spec.resource.kind : ''"),
		v("newCKind", "variables.newC ? object.spec.candidate.apiVersion + '/' + object.spec.candidate.kind : ''"),
		v("oldCKind", "variables.oldC ? oldObject.spec.candidate.apiVersion + '/' + oldObject.spec.candidate.kind : ''"),
		v("newRGR", gr("newRKind")),
		v("oldRGR", gr("oldRKind")),
		v("newCGR", gr("newCKind")),
		v("oldCGR", gr("oldCKind")),
		v("adoptGR", "variables.newR ? variables.newRGR : variables.newCGR"),
		// What happens to each child.
		v("rKindChanged", "variables.newR && variables.oldR && variables.newRKind != variables.oldRKind"),
		v("rCreated", "variables.newR && (!variables.oldR || variables.rKindChanged)"),
		v("rRemoved", "variables.oldR && (!variables.newR || variables.rKindChanged)"),
		v("rChanged", "variables.newR && variables.oldR && !variables.rKindChanged && object.spec.resource != oldObject.spec.resource"),
		v("cKindChanged", "variables.newC && variables.oldC && variables.newCKind != variables.oldCKind"),
		v("cCreated", "variables.newC && (!variables.oldC || variables.cKindChanged || object.spec.candidate != oldObject.spec.candidate)"),
		v("cRemoved", "variables.oldC && (!variables.newC || variables.cKindChanged || object.spec.candidate != oldObject.spec.candidate)"),
		v("orphaning", "variables.isDelete && (request.?options.?orphanDependents.hasValue() ? "+
			"request.?options.?orphanDependents.orValue(false) == true : request.?options.?propagationPolicy.orValue('') == 'Orphan')"),
		v("dropsOrphan", "variables.isUpdate && !variables.isStatus && has(oldObject.metadata.deletionTimestamp) && "+
			"'orphan' in oldObject.metadata.?finalizers.orValue([]) && !('orphan' in object.metadata.?finalizers.orValue([]))"),
		// A new or retargeted ownerReference on the policy itself: once its owner
		// is gone, the garbage collector deletes the policy and so its children.
		// The GC may still drop references or flip blockOwnerDeletion.
		v("addsOwnerRef", "!variables.isDelete && !variables.isStatus && object.metadata.?ownerReferences.orValue([]).exists(r, "+
			"variables.isCreate || !oldObject.metadata.?ownerReferences.orValue([]).exists(o, "+
			"o.uid == r.uid && o.apiVersion == r.apiVersion && o.kind == r.kind && o.name == r.name))"),
		v("adoptSet", "!variables.isDelete && !variables.isStatus && 'policy.nomothetes.io/adopt' in variables.newAnn && "+
			"(variables.isCreate || variables.newAnn['policy.nomothetes.io/adopt'] != variables.oldAnn[?'policy.nomothetes.io/adopt'].orValue(''))"),
		v("protectedSet", "!variables.isDelete && !variables.isStatus && (variables.specChanged || variables.annotationsChanged) && "+
			"variables.newAnn[?'policy.nomothetes.io/allow-protected'].orValue('') == 'true'"),
		// One authorizer check per variable: each costs 350000 of the
		// 1000000 per-expression limit. Variables are evaluated lazily, once.
		v("mayCreateR", authz("newRGR", "create", false)),
		v("mayUpdateR", authz("newRGR", "update", true)),
		v("mayDeleteOldR", authz("oldRGR", "delete", true)),
		v("mayCreateC", authz("newCGR", "create", false)),
		v("mayDeleteOldC", authz("oldCGR", "delete", false)),
		v("mayAdoptUpdate", authz("adoptGR", "update", true)),
		v("mayAdoptDelete", authz("adoptGR", "delete", true)),
		v("mayUseProtected", "variables.ns == '' ? "+
			"authorizer.group('policy.nomothetes.io').resource('protectednamespaces').check('use').allowed() : "+
			"authorizer.group('policy.nomothetes.io').resource('protectednamespaces').name(variables.ns).check('use').allowed()"),
	}
}

var authorizerValidations = []admissionregistrationv1.Validation{
	check("!variables.isStatus || request.userInfo.username == variables.operatorUser",
		"only the nomothetes operator ServiceAccount may write status"),
	check("variables.isStatus || variables.isDelete || variables.isGitOpsApplier || !(variables.specChanged || variables.annotationsChanged) || "+
		"variables.newAnn[?'policy.nomothetes.io/applied-by'].orValue('') == request.userInfo.username",
		"annotation policy.nomothetes.io/applied-by must equal your username (nomo apply sets it); only admissionPolicy.gitopsAppliers are exempt"),
	check("variables.isStatus || !variables.rCreated || variables.mayCreateR",
		"creating the spec.resource child needs create on its kind in this namespace"),
	check("variables.isStatus || !variables.rChanged || variables.mayUpdateR",
		"changing spec.resource needs update on its kind and name in this namespace"),
	check("variables.isStatus || variables.isDelete || !variables.rRemoved || variables.mayDeleteOldR",
		"removing or replacing the spec.resource child needs delete on its kind and name in this namespace"),
	check("variables.isStatus || !variables.cCreated || variables.mayCreateC",
		"a new candidate child needs create on its kind in this namespace"),
	check("variables.isStatus || variables.isDelete || !variables.cRemoved || variables.mayDeleteOldC",
		"removing or replacing the candidate child needs delete on its kind in this namespace"),
	check("!variables.isDelete || variables.orphaning || variables.isSystemDeleter || "+
		"((!variables.oldR || variables.mayDeleteOldR) && (!variables.oldC || variables.mayDeleteOldC))",
		"deleting a policy deletes its children: you need delete on the child kind, or delete with propagationPolicy=Orphan"),
	check("!variables.dropsOrphan || variables.isSystemDeleter || "+
		"((!variables.oldR || variables.mayDeleteOldR) && (!variables.oldC || variables.mayDeleteOldC))",
		"removing the orphan finalizer lets the garbage collector delete the children: you need delete on the child kind"),
	check("!variables.addsOwnerRef",
		"an ownerReference on a ManagedPolicy or ClusterManagedPolicy lets the garbage collector delete it and its children; adding one is not allowed"),
	check("!variables.adoptSet || (variables.mayAdoptUpdate && variables.mayAdoptDelete)",
		"policy.nomothetes.io/adopt takes over an existing object: you need update and delete on it"),
	check("!variables.protectedSet || variables.mayUseProtected",
		"policy.nomothetes.io/allow-protected needs the use verb on protectednamespaces.policy.nomothetes.io (ClusterRole nomothetes-protected-override)"),
}

// childrenGuardSpec: design §3 "nomothetes-children-guard". It matches the main
// resource of every in-scope kind, never a subresource, so controllers can
// still write status.
func childrenGuardSpec(l literals) admissionregistrationv1.ValidatingAdmissionPolicySpec {
	var rules []admissionregistrationv1.NamedRuleWithOperations
	idx := map[string]int{}
	for _, k := range kinds.All {
		i, ok := idx[k.Group]
		if !ok {
			i = len(rules)
			idx[k.Group] = i
			rules = append(rules, rule(k.Group, writeOps))
		}
		rules[i].Resources = append(rules[i].Resources, k.Resource)
	}
	return admissionregistrationv1.ValidatingAdmissionPolicySpec{
		FailurePolicy:    ptr.To(admissionregistrationv1.Fail),
		MatchConstraints: matchResources(rules...),
		MatchConditions: []admissionregistrationv1.MatchCondition{{
			// Dry runs persist nothing; `nomo plan` dry-runs rendered children
			// with a human's credential.
			Name:       "not-dry-run",
			Expression: "!request.?dryRun.orValue(false)",
		}},
		Variables:   childrenGuardVariables(l),
		Validations: childrenGuardValidations,
	}
}

const ctlFilter = ".filter(r, r.?controller.orValue(false) == true && r.apiVersion.startsWith('policy.nomothetes.io/'))"
const nmtFilter = ".filter(r, r.apiVersion.startsWith('policy.nomothetes.io/'))"

func childrenGuardVariables(l literals) []admissionregistrationv1.Variable {
	return []admissionregistrationv1.Variable{
		v("operatorUser", l.OperatorUser),
		v("systemDeleters", l.SystemDeleters),
		v("breakGlassGroups", l.BreakGlassGroups),
		v("protectedNamespaces", l.ProtectedNamespaces),
		v("enabledResources", l.EnabledResources),
		v("isCreate", "request.operation == 'CREATE'"),
		v("isUpdate", "request.operation == 'UPDATE'"),
		v("isDelete", "request.operation == 'DELETE'"),
		v("isOperator", "request.userInfo.username == variables.operatorUser"),
		v("isSystemDeleter", "request.userInfo.username in variables.systemDeleters"),
		v("isBreakGlass", "request.userInfo.?groups.orValue([]).exists(g, g in variables.breakGlassGroups)"),
		v("exempt", "variables.isOperator || variables.isBreakGlass"),
		v("ns", "request.?namespace.orValue('')"),
		v("name", "variables.isDelete ? oldObject.metadata.name : object.metadata.name"),
		v("newLabels", "variables.isDelete ? {} : object.metadata.?labels.orValue({})"),
		v("oldLabels", "variables.isCreate ? {} : oldObject.metadata.?labels.orValue({})"),
		v("newManaged", "variables.newLabels[?'app.kubernetes.io/managed-by'].orValue('') == 'nomothetes'"),
		v("oldManaged", "variables.oldLabels[?'app.kubernetes.io/managed-by'].orValue('') == 'nomothetes'"),
		v("newOwner", "variables.newLabels[?'policy.nomothetes.io/owner'].orValue('')"),
		v("oldAdoptable", "variables.oldLabels[?'policy.nomothetes.io/adoptable'].orValue('')"),
		v("newCtl", "variables.isDelete ? [] : object.metadata.?ownerReferences.orValue([])"+ctlFilter),
		v("oldCtl", "variables.isCreate ? [] : oldObject.metadata.?ownerReferences.orValue([])"+ctlFilter),
		v("newRefs", "variables.isDelete ? [] : object.metadata.?ownerReferences.orValue([])"+nmtFilter),
		v("oldRefs", "variables.isCreate ? [] : oldObject.metadata.?ownerReferences.orValue([])"+nmtFilter),
		v("ownerKind", "variables.ns == '' ? 'ClusterManagedPolicy' : 'ManagedPolicy'"),
		v("newCtlOK", "size(variables.newCtl) == 1 && variables.newCtl[0].kind == variables.ownerKind && "+
			"variables.newOwner == (variables.ns == '' ? variables.newCtl[0].name : variables.ns + '.' + variables.newCtl[0].name)"),
		// Guarded: a live child. An orphaned child (managed-by but no
		// controller reference) is released to its users.
		v("oldGuarded", "variables.oldManaged && size(variables.oldCtl) > 0"),
		v("metadataOnly", "variables.isUpdate && object.?spec.orValue(null) == oldObject.?spec.orValue(null) && "+
			"object.?specs.orValue(null) == oldObject.?specs.orValue(null) && variables.newLabels == variables.oldLabels && "+
			"object.metadata.?annotations.orValue({}) == oldObject.metadata.?annotations.orValue({})"),
		v("systemMetadataOnly", "variables.isSystemDeleter && variables.metadataOnly"),
		v("reservedName", "variables.name.startsWith('nmt-') || variables.name.contains('-nmt-')"),
		v("reservedLog", "!variables.isDelete && (string(object.?spec.?log.?value.orValue('')).startsWith('nmt:') || "+
			"object.?specs.orValue([]).exists(s, string(s.?log.?value.orValue('')).startsWith('nmt:')))"),
		v("reservedTag", "!variables.isDelete && ['kprobes', 'tracepoints', 'lsmhooks', 'uprobes', 'usdts'].exists(h, "+
			"object.?spec[?h].orValue([]).exists(k, k.?tags.orValue([]).exists(t, string(t).startsWith('nmt:'))))"),
		v("familyEnabled", "(request.resource.?group.orValue('') + '/' + request.resource.resource) in variables.enabledResources"),
		v("protectedLabel", "variables.newLabels[?'policy.nomothetes.io/protected'].orValue('') == 'true'"),
	}
}

var childrenGuardValidations = []admissionregistrationv1.Validation{
	// The operator ServiceAccount.
	check("!variables.isOperator || variables.isDelete || variables.familyEnabled",
		"the operator may write only kinds of enabled families (chart value kinds.*)"),
	check("!variables.isOperator || variables.isDelete || (variables.newManaged && variables.newCtlOK)",
		"operator writes need app.kubernetes.io/managed-by=nomothetes, the owner label and one controller ownerReference to the owning ManagedPolicy or ClusterManagedPolicy"),
	// On create and on adoption (an object still labelled adoptable).
	check("!variables.isOperator || !(variables.isCreate || (variables.isUpdate && variables.oldAdoptable != '')) || "+
		"!(variables.ns in variables.protectedNamespaces) || variables.protectedLabel",
		"in a protected namespace the operator needs the label policy.nomothetes.io/protected=true"),
	check("!variables.isOperator || !variables.isUpdate || "+
		"(variables.oldGuarded && size(variables.oldCtl) == 1 && size(variables.newCtl) == 1 && variables.oldCtl[0].uid == variables.newCtl[0].uid) || "+
		"(variables.oldAdoptable != '' && variables.oldAdoptable == variables.newOwner)",
		"the operator may update only its own children, or an object labelled policy.nomothetes.io/adoptable for the owner"),
	check("!variables.isOperator || !variables.isDelete || variables.oldManaged",
		"the operator may delete only objects labelled app.kubernetes.io/managed-by=nomothetes"),
	// Everyone else.
	check("variables.exempt || !variables.isUpdate || !variables.oldGuarded || variables.systemMetadataOnly",
		"this object is managed by Nomothetes: change its ManagedPolicy or ClusterManagedPolicy instead"),
	check("variables.exempt || variables.isSystemDeleter || !variables.isDelete || !variables.oldGuarded",
		"this object is managed by Nomothetes: delete its ManagedPolicy or ClusterManagedPolicy instead"),
	check("variables.exempt || !variables.newManaged || variables.oldManaged",
		"only the nomothetes operator may set app.kubernetes.io/managed-by=nomothetes"),
	check("variables.exempt || variables.isDelete || variables.systemMetadataOnly || "+
		"!(variables.reservedName || variables.reservedLog || variables.reservedTag)",
		"names starting nmt- or containing -nmt-, spec.log.value starting nmt: and hooks tagged nmt: are reserved for the nomothetes operator"),
	check("variables.exempt || variables.isDelete || variables.newRefs.all(r, variables.oldRefs.exists(o, o.uid == r.uid))",
		"only the nomothetes operator may add an ownerReference to a ManagedPolicy or ClusterManagedPolicy"),
}

// crdGuardSpec: design §3 "nomothetes-crd-guard". It matches every CRD DELETE,
// because resourceNames never match DeleteCollection items, and filters by
// oldObject.metadata.name.
func crdGuardSpec() admissionregistrationv1.ValidatingAdmissionPolicySpec {
	return admissionregistrationv1.ValidatingAdmissionPolicySpec{
		FailurePolicy: ptr.To(admissionregistrationv1.Fail),
		MatchConstraints: matchResources(rule("apiextensions.k8s.io",
			[]admissionregistrationv1.OperationType{admissionregistrationv1.Delete}, "customresourcedefinitions")),
		MatchConditions: []admissionregistrationv1.MatchCondition{{
			Name:       "nomothetes-crd",
			Expression: "oldObject.metadata.name in ['managedpolicies.policy.nomothetes.io', 'clustermanagedpolicies.policy.nomothetes.io']",
		}},
		Validations: []admissionregistrationv1.Validation{
			check("oldObject.metadata.?annotations[?'policy.nomothetes.io/allow-delete'].orValue('') == 'true'",
				"deleting a Nomothetes CRD deletes every policy object and child it holds; annotate it policy.nomothetes.io/allow-delete=true first (nomo uninstall --keep-enforcing does this safely)"),
		},
	}
}
