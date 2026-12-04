package classify

import "errors"

// ErrNotImplemented is returned by the stub until M0.05 lands.
var ErrNotImplemented = errors.New("classify: not implemented (work package M0.05)")

// Classify labels one change. It never fails on content it cannot parse:
// such input is labelled Narrowing. It returns an error only for an Input
// with both Old and New nil.
func Classify(in Input) (Result, error) {
	return Result{}, ErrNotImplemented
}
