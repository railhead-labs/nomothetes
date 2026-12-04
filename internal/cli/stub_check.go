package cli

import (
	"context"
	"errors"

	"github.com/nomothetes/nomothetes/internal/manifest"
	"github.com/nomothetes/nomothetes/internal/selector"
)

// errCheckNotImplemented is returned by the stub until M0.06 lands.
var errCheckNotImplemented = errors.New("check: not implemented (work package M0.06)")

// runCheck evaluates docs against the cluster behind k: it reads
// nomothetes-info from a.OperatorNamespace, the CiliumEndpoints, CNPs, CCNPs,
// NetworkPolicies and tiered-policy objects, renders each MP or CMP with
// render.Render and calls selector.Analyze. `check` (M0.06) and `plan`
// (M0.07) both call it. M0.06 implements it in cmd_check.go and deletes this file.
func runCheck(ctx context.Context, a *App, k *Kube, docs []manifest.Document) (*selector.Analysis, error) {
	return nil, errCheckNotImplemented
}

// Keeps the unused linter quiet until plan (M0.07) calls runCheck.
var _ = runCheck
