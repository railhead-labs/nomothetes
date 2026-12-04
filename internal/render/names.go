package render

import (
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/types"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// Reserved name parts. The children-guard VAP lets only the operator create
// objects with these names, spec.log values or tags.
const (
	ReservedPrefix  = "nmt-"
	ReservedInfix   = "-nmt-"
	CandidateSuffix = "-nmt-c" // followed by 6 hex characters of the RenderedHash
	ProbeSuffix     = "-nmt-probe"
	LogPrefix       = "nmt:"   // reserved spec.log.value prefix
	CandidateLogTag = "nmt:c:" // candidate spec.log.value: CandidateLogTag + 8 characters of the owner uid
)

// IsReservedName reports whether name starts with ReservedPrefix or contains ReservedInfix.
func IsReservedName(name string) bool {
	return strings.HasPrefix(name, ReservedPrefix) || strings.Contains(name, ReservedInfix)
}

// CandidateName returns "<base>-nmt-c<h6>", where h6 is the first 6 hex
// characters of renderedHash ("sha256:<hex>").
func CandidateName(base, renderedHash string) (string, error) {
	if !v1alpha1.IsSHA256Ref(renderedHash) {
		return "", fmt.Errorf("render: %q is not a sha256 reference", renderedHash)
	}
	return base + CandidateSuffix + strings.TrimPrefix(renderedHash, "sha256:")[:6], nil
}

// ProbeName returns "<base>-nmt-probe".
func ProbeName(base string) string { return base + ProbeSuffix }

// CandidateLogValue returns the spec.log.value of a candidate: "nmt:c:" and the
// first 8 characters of the owner uid (14 characters; Cilium allows 32).
func CandidateLogValue(owner types.UID) string {
	u := string(owner)
	if len(u) > 8 {
		u = u[:8]
	}
	return CandidateLogTag + u
}
