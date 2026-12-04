package planfile

import "errors"

// MaxSummaryBytes caps Summary's output.
const MaxSummaryBytes = 1024

// ErrSummaryNotImplemented is returned by the stub until M0.07 lands.
var ErrSummaryNotImplemented = errors.New("planfile: Summary not implemented (work package M0.07)")

// Summary is the text `apply` prints on a TTY and the gate hook uses as its
// ask reason, built only from objects[].desired: allow peers and ports added or
// removed, deny and enableDefaultDeny changes, the selector, every consent and
// gate-satisfying annotation, and workspaceName (the workspace name of the
// plan's cluster UID, or "UNKNOWN (prod)"). At most MaxSummaryBytes.
// M0.07 implements it in summary.go and deletes this file and summary_stub_test.go.
func Summary(p *Plan, workspaceName string) (string, error) {
	return "", ErrSummaryNotImplemented
}
