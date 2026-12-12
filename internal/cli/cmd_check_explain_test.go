package cli

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCheckCommandExplainSelector(t *testing.T) {
	_, path := checkDocs(t, apiIngressMP)
	k := standardFixture(t).kube(t)
	_, out, _ := runCheckCommand(t, k, path, "--context", "c", "--explain-selector", "-o", "json")
	var env struct {
		Items []struct {
			Type     string `json:"type"`
			Matched  *bool  `json:"matched"`
			Rule     string `json:"rule"`
			Observed struct {
				Endpoint     string `json:"endpoint"`
				Policy       string `json:"policy"`
				Requirements []struct {
					Requirement string `json:"requirement"`
					Met         bool   `json:"met"`
				} `json:"requirements"`
			} `json:"observed"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	got := map[string]string{}
	for _, it := range env.Items {
		if it.Type != "selector" {
			continue
		}
		if it.Observed.Policy != "api-ingress" || it.Rule != "spec" || len(it.Observed.Requirements) != 2 {
			t.Fatalf("selector item = %+v", it)
		}
		r := it.Observed.Requirements
		got[it.Observed.Endpoint] = r[0].Requirement + "=" + boolWord(r[0].Met) + " " + r[1].Requirement + "=" + boolWord(r[1].Met)
		if *it.Matched != (r[0].Met && r[1].Met) {
			t.Fatalf("matched disagrees with requirements: %+v", it)
		}
	}
	want := map[string]string{
		"api-1": "any:app In [api]=met k8s:io.kubernetes.pod.namespace In [shop]=met",
		"web-1": "any:app In [api]=missed k8s:io.kubernetes.pod.namespace In [shop]=met",
	}
	if len(got) != len(want) || got["api-1"] != want["api-1"] || got["web-1"] != want["web-1"] {
		t.Fatalf("selector items = %v, want %v", got, want)
	}

	_, table, _ := runCheckCommand(t, k, path, "--context", "c", "--explain-selector", "-o", "table")
	for _, line := range []string{
		"Selector api-ingress spec on shop/api-1: matched",
		"    [x] any:app In [api]",
		"Selector api-ingress spec on shop/web-1: missed",
		"    [ ] any:app In [api]",
	} {
		if !strings.Contains(table, line) {
			t.Errorf("table lacks %q:\n%s", line, table)
		}
	}
}

func boolWord(b bool) string {
	if b {
		return "met"
	}
	return "missed"
}

// Analyze skips a child that parsePolicy refuses (SPEC-002) for any reason,
// here an egress entry that combines toEndpoints and toCIDR, which the
// cilium-agent refuses although the subject selector is valid. Such a child
// gets no selector items.
func TestCheckCommandExplainSelectorSkipsRefusedChild(t *testing.T) {
	const refused = `apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: api-mixed, namespace: shop}
spec:
  endpointSelector: {matchLabels: {app: api}}
  egress:
  - toEndpoints: [{matchLabels: {app: web}}]
    toCIDR: [10.0.0.0/8]
`
	_, path := checkDocs(t, refused)
	k := standardFixture(t).kube(t)
	_, out, _ := runCheckCommand(t, k, path, "--context", "c", "--explain-selector", "-o", "json")
	var env struct {
		Items []struct {
			Type string `json:"type"`
		} `json:"items"`
		Findings []struct {
			Code string `json:"code"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	codes := []string{}
	for _, f := range env.Findings {
		codes = append(codes, f.Code)
	}
	if len(codes) != 1 || codes[0] != "SPEC-002" {
		t.Fatalf("findings = %v, want only SPEC-002\n%s", codes, out)
	}
	for _, it := range env.Items {
		if it.Type == "selector" {
			t.Fatalf("a child Analyze skipped must get no selector items:\n%s", out)
		}
	}
}
