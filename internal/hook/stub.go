package hook

import (
	"encoding/json"
	"io"
)

// PreToolUse reads one Input from stdin and writes one PreToolUseOutput to
// stdout. It never panics and never returns a non-nil error unless writing
// stdout fails. Until M0.08 lands it answers "ask" for every call.
func PreToolUse(stdin io.Reader, stdout io.Writer, opts Options) error {
	return json.NewEncoder(stdout).Encode(PreToolUseOutput{HookSpecificOutput: PreToolUseSpecific{
		HookEventName:            EventPreToolUse,
		PermissionDecision:       Ask,
		PermissionDecisionReason: "nomothetes hook not implemented yet (work package M0.08)",
	}})
}

// PostToolUse reads one Input from stdin and writes one PostToolUseOutput to
// stdout, replacing kubectl and helm output with its sanitized form. Until
// M0.08 lands it changes nothing.
func PostToolUse(stdin io.Reader, stdout io.Writer, opts Options) error {
	return json.NewEncoder(stdout).Encode(PostToolUseOutput{HookSpecificOutput: PostToolUseSpecific{HookEventName: EventPostToolUse}})
}
