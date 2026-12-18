package controller

import (
	"context"
	"errors"
	"fmt"

	"github.com/nomothetes/nomothetes/internal/nomoinfo"
)

// InfoFacts is Facts for nomothetes-info (M0.04's publisher, through
// cmd/operator). It returns what Facts returns, except that the error also
// wraps nomoinfo.ErrCiliumConfigNotRead whenever Facts.Cilium.Config holds no
// value read from a cilium-config that exists, so that queryApiExposure is
// Unknown:
//   - there is no cilium-config (NotFound). Facts returns no error then: for
//     the reconciler, no cilium-config means candidates are unsafe, not a
//     reason to retry;
//   - cilium-config is unreadable (errCiliumConfigUnreadable: Forbidden, or
//     reads have failed for more than ciliumConfigGrace), and the config
//     returned is zeroed;
//   - a read failed while no last value read is kept (none has succeeded
//     yet, or the last one found no cilium-config).
//
// Within ciliumConfigGrace, the last value read, returned together with an
// error, counts as read, and so does a cilium-config without enable-policy.
// An error that leaves cilium-config read (a failed DaemonSet or Lease read)
// is returned as Facts returns it.
func (c *CiliumFacts) InfoFacts(ctx context.Context) (Facts, error) {
	f, read, err := c.facts(ctx)
	if read {
		return f, err
	}
	return f, errors.Join(err, fmt.Errorf("%w from namespace %s", nomoinfo.ErrCiliumConfigNotRead, c.namespace))
}
