package admission

import (
	"slices"
	"strings"
	"testing"

	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

func TestCELLiterals(t *testing.T) {
	if got := celStringList(nil); got != "[]" {
		t.Fatalf("celStringList(nil) = %s", got)
	}
	if got := celStringList([]string{"a", `b"c`}); got != `["a","b\"c"]` {
		t.Fatalf("celStringList = %s", got)
	}
	if got := celString("a'b\"c"); got != `"a'b\"c"` {
		t.Fatalf("celString = %s", got)
	}
}

func TestKindMapLiteralCoversEveryKind(t *testing.T) {
	got := kindMapLiteral()
	want := `{"cilium.io/v2/CiliumNetworkPolicy": ["cilium.io","ciliumnetworkpolicies"], ` +
		`"cilium.io/v2/CiliumClusterwideNetworkPolicy": ["cilium.io","ciliumclusterwidenetworkpolicies"], `
	if !strings.HasPrefix(got, want) {
		t.Fatalf("kindMapLiteral = %s", got)
	}
	// Every kind, with its group and resource, and nothing after the last.
	for _, k := range kinds.All {
		entry := `"` + k.Group + "/" + k.Version + "/" + k.Kind + `": ["` + k.Group + `","` + k.Resource + `"]`
		if !strings.Contains(got, entry) {
			t.Errorf("kindMapLiteral lacks %s", entry)
		}
	}
	if n := strings.Count(got, `": [`); n != len(kinds.All) {
		t.Errorf("kindMapLiteral has %d entries, want %d", n, len(kinds.All))
	}
	if !strings.HasSuffix(got, `"]}`) {
		t.Errorf("kindMapLiteral does not end with the map's closing brace: %s", got)
	}
}

func TestEnabledResources(t *testing.T) {
	k := opconfig.Default().Kinds
	if got := enabledResources(k); !slices.Equal(got, []string{"cilium.io/ciliumnetworkpolicies"}) {
		t.Fatalf("default = %v", got)
	}
	k.CiliumClusterwide = true
	if got := enabledResources(k); !slices.Equal(got, []string{"cilium.io/ciliumnetworkpolicies", "cilium.io/ciliumclusterwidenetworkpolicies"}) {
		t.Fatalf("with clusterwide = %v", got)
	}
}

func TestLiteralsFor(t *testing.T) {
	cfg := opconfig.Default()
	l, err := literalsFor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if l.OperatorUser != `"system:serviceaccount:nomothetes-system:nomothetes-operator"` || l.GitOpsAppliers != "[]" ||
		l.ProtectedNamespaces != `["kube-system","nomothetes-system"]` ||
		l.SystemDeleters != `["system:serviceaccount:kube-system:generic-garbage-collector","system:serviceaccount:kube-system:namespace-controller"]` ||
		l.BreakGlassGroups != "[]" || l.EnabledResources != `["cilium.io/ciliumnetworkpolicies"]` {
		t.Fatalf("literals = %+v", l)
	}
	// Each configured list reaches its own literal.
	set := opconfig.Default()
	set.AdmissionPolicy.SystemDeleters = []string{"gc"}
	set.AdmissionPolicy.GitOpsAppliers = []string{"flux"}
	set.AdmissionPolicy.BreakGlassGroups = []string{"breakers"}
	set.Kinds.CiliumClusterwide = true
	if l, err = literalsFor(set); err != nil {
		t.Fatal(err)
	}
	if l.SystemDeleters != `["gc"]` || l.GitOpsAppliers != `["flux"]` || l.BreakGlassGroups != `["breakers"]` ||
		l.EnabledResources != `["cilium.io/ciliumnetworkpolicies","cilium.io/ciliumclusterwidenetworkpolicies"]` {
		t.Fatalf("configured literals = %+v", l)
	}
	cfg.Kinds.CiliumNamespaced = false // no family enabled: invalid
	if _, err := literalsFor(cfg); err == nil {
		t.Fatal("an invalid configuration must be an error")
	}
	if _, err := literalsFor(nil); err == nil {
		t.Fatal("a nil configuration must be an error")
	}
}
