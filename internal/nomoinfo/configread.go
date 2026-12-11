package nomoinfo

import "errors"

// ErrCiliumConfigNotRead marks, in the error a CiliumFunc returns, Cilium
// facts whose Config holds no value read from a cilium-config the operator
// found: there is no cilium-config in the Cilium namespace, it is unreadable,
// or no read of it has succeeded yet. Its enable-policy is then not known, so
// the publisher reports QueryAPIExposure as ExposureUnknown. cmd/operator
// passes it on from controller.CiliumFacts.InfoFacts (nomoinfo cannot import
// controller).
var ErrCiliumConfigNotRead = errors.New("cilium-config was not read")
