// Package exitcode defines nomo's exit codes (design §6) and an error type that
// carries one.
package exitcode

import (
	"errors"
	"fmt"
)

// Exit codes. They are a public contract: CI, the Action and the hook key on them.
const (
	Pass          = 0 // pass
	Blocking      = 1 // blocking finding or gate
	Usage         = 2 // bad flags or arguments
	Inconclusive  = 3 // cannot evaluate; never reported as pass
	Environment   = 4 // cluster, file or network problem
	PlanRefused   = 5 // apply refused the plan
	PartialFanOut = 6 // some contexts failed in a fan-out
)

var names = map[int]string{
	Pass: "pass", Blocking: "blocking", Usage: "usage", Inconclusive: "inconclusive",
	Environment: "environment", PlanRefused: "plan refused", PartialFanOut: "partial fan-out",
}

// Name returns the fixed name of an exit code, or "unknown".
func Name(code int) string {
	if n, ok := names[code]; ok {
		return n
	}
	return "unknown"
}

// Error carries an exit code. Printed is true when the command already wrote
// its result (an envelope), so the caller must not print anything else.
type Error struct {
	Code    int
	Err     error
	Printed bool
}

func (e *Error) Error() string {
	if e.Err == nil {
		return Name(e.Code)
	}
	return e.Err.Error()
}

func (e *Error) Unwrap() error { return e.Err }

// New wraps err with an exit code.
func New(code int, err error) *Error { return &Error{Code: code, Err: err} }

// Usagef returns a Usage error.
func Usagef(format string, args ...any) *Error {
	return &Error{Code: Usage, Err: fmt.Errorf(format, args...)}
}

// Printed returns an error that only carries code, for a result already
// printed. It returns nil for Pass.
func Printed(code int) error {
	if code == Pass {
		return nil
	}
	return &Error{Code: code, Printed: true}
}

// Code returns the exit code for err: Pass for nil, the carried code for an
// *Error anywhere in the chain, and Environment for any other error.
func Code(err error) int {
	if err == nil {
		return Pass
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return Environment
}
