// Package verify is `nomo verify --changed BASE`, the required CI gate
// (design §6). It runs lint.Changed, then checks every label that needs
// measured evidence against the live cluster, with a read-only credential:
// the promotion record's cluster must be the one its layout directory names,
// and the live policy's status must be written by the operator for the
// current generation. In M0 no measured evidence exists, so such a label
// passes only through an `accepted` annotation that a gates.bypassApprovers
// member approved on the pull request.
//
// Ownership: M0.05. M2 replaces NoEvidenceYet with the real evaluation.
package verify
