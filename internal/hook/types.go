// Package hook implements `nomo hook claude-pretooluse` and
// `nomo hook claude-posttooluse`, the Claude Code plugin hooks (design §7).
// Hooks are friction, not a boundary.
//
// Contract with Claude Code (verified 2026-12-01 against 2.1.334): the hook
// reads one JSON object on stdin, writes exactly one JSON object on stdout and
// exits 0. Exit code 2 or a crash would block the call, so the entry points
// recover from panics and answer "ask" instead.
//
// Ownership: M0.01 owns types.go. M0.08 implements stub.go, deletes it and
// stub_test.go, and must keep every signature.
package hook

import (
	"encoding/json"
	"os"
	"time"

	"github.com/nomothetes/nomothetes/internal/planfile"
)

// Hook event names.
const (
	EventPreToolUse  = "PreToolUse"
	EventPostToolUse = "PostToolUse"
)

// MaxInputBytes caps the stdin a hook reads.
const MaxInputBytes = 1 << 20

// Input is the JSON Claude Code sends on stdin. Unknown fields are ignored:
// Claude Code adds fields over time.
type Input struct {
	SessionID      string          `json:"session_id"`
	TranscriptPath string          `json:"transcript_path,omitempty"`
	CWD            string          `json:"cwd"`
	PermissionMode string          `json:"permission_mode"`
	HookEventName  string          `json:"hook_event_name"`
	ToolName       string          `json:"tool_name"`
	ToolInput      json.RawMessage `json:"tool_input"`
	ToolUseID      string          `json:"tool_use_id,omitempty"`
	ToolResponse   json.RawMessage `json:"tool_response,omitempty"`
	AgentID        string          `json:"agent_id,omitempty"`
	AgentType      string          `json:"agent_type,omitempty"`
}

// BashToolInput is the Bash tool's tool_input. updatedInput replaces the
// whole tool_input, so the gate copies every field it received and changes
// only Command.
type BashToolInput struct {
	Command         string `json:"command"`
	Description     string `json:"description,omitempty"`
	Timeout         *int   `json:"timeout,omitempty"`
	RunInBackground *bool  `json:"run_in_background,omitempty"`
}

// Decision is a PreToolUse permission decision.
type Decision string

const (
	Allow Decision = "allow"
	Deny  Decision = "deny"
	Ask   Decision = "ask"
	Defer Decision = "defer"
)

// PreToolUseSpecific is hookSpecificOutput for PreToolUse.
type PreToolUseSpecific struct {
	HookEventName            string         `json:"hookEventName"` // EventPreToolUse
	PermissionDecision       Decision       `json:"permissionDecision,omitempty"`
	PermissionDecisionReason string         `json:"permissionDecisionReason,omitempty"`
	UpdatedInput             map[string]any `json:"updatedInput,omitempty"`
	AdditionalContext        string         `json:"additionalContext,omitempty"`
}

// PreToolUseOutput is the PreToolUse stdout object.
type PreToolUseOutput struct {
	HookSpecificOutput PreToolUseSpecific `json:"hookSpecificOutput"`
}

// BashToolOutput is the only updatedToolOutput shape Claude Code accepts for
// Bash. A value of another shape is ignored silently.
type BashToolOutput struct {
	Stdout      string `json:"stdout"`
	Stderr      string `json:"stderr"`
	Interrupted bool   `json:"interrupted"`
	IsImage     bool   `json:"isImage"`
}

// PostToolUseSpecific is hookSpecificOutput for PostToolUse.
type PostToolUseSpecific struct {
	HookEventName     string          `json:"hookEventName"` // EventPostToolUse
	UpdatedToolOutput *BashToolOutput `json:"updatedToolOutput,omitempty"`
	AdditionalContext string          `json:"additionalContext,omitempty"`
}

// PostToolUseOutput is the PostToolUse stdout object.
type PostToolUseOutput struct {
	HookSpecificOutput PostToolUseSpecific `json:"hookSpecificOutput"`
}

// Options are the hook's dependencies; tests replace them.
type Options struct {
	Getenv   func(string) string
	ReadPlan func(path string) ([]byte, error)
	Now      func() time.Time
}

// DefaultOptions uses the process environment, planfile.ReadRegular and the wall clock.
func DefaultOptions() Options {
	return Options{Getenv: os.Getenv, ReadPlan: planfile.ReadRegular, Now: time.Now}
}
