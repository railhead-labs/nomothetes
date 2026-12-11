package admission

import (
	"slices"
	"strings"
	"testing"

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
	for _, k := range []string{`"gateway.networking.k8s.io/v1/HTTPRoute"`, `"cilium.io/v1alpha1/TracingPolicyNamespaced"`} {
		if !strings.Contains(got, k) {
			t.Errorf("kindMapLiteral lacks %s", k)
		}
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
		l.ProtectedNamespaces != `["kube-system","nomothetes-system"]` {
		t.Fatalf("literals = %+v", l)
	}
	cfg.Kinds.CiliumNamespaced = false // no family enabled: invalid
	if _, err := literalsFor(cfg); err == nil {
		t.Fatal("an invalid configuration must be an error")
	}
	if _, err := literalsFor(nil); err == nil {
		t.Fatal("a nil configuration must be an error")
	}
}
