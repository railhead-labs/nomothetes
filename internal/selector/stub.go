package selector

import (
	"errors"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
)

// ErrNotImplemented is returned by the stubs until M0.06 lands.
var ErrNotImplemented = errors.New("selector: not implemented (work package M0.06)")

// EndpointFromCEP reads a cilium.io/v2 CiliumEndpoint object.
func EndpointFromCEP(cep *unstructured.Unstructured) (Endpoint, error) {
	return Endpoint{}, ErrNotImplemented
}

// ConfigFromInfo builds Config from nomothetes-info, applying Cilium's
// per-minor defaults for absent keys (policy-default-local-cluster defaults to
// false on 1.18 and true from 1.19). It returns EVAL-003 or EVAL-004 findings
// when evaluation is impossible.
func ConfigFromInfo(c nomoinfo.CiliumConfig, ciliumMinor int) (Config, []findings.Finding) {
	return Config{}, []findings.Finding{findings.New(findings.EVAL004, findings.Observed{Detail: ErrNotImplemented.Error()})}
}

// Evaluate computes default-deny per endpoint and direction for a policy set.
func Evaluate(p Policies, cfg Config, eps []Endpoint) ([]EndpointState, error) {
	return nil, ErrNotImplemented
}

// Analyze computes before and after states, flips, widening, L7 bypass and findings.
func Analyze(in AnalyzeInput) (*Analysis, error) {
	return nil, ErrNotImplemented
}
