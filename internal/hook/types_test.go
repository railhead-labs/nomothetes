package hook

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestInputIgnoresUnknownFields(t *testing.T) {
	raw := `{"session_id":"s","cwd":"/w","permission_mode":"default","hook_event_name":"PreToolUse",` +
		`"tool_name":"Bash","tool_input":{"command":"nomo apply --plan p.json","description":"d"},"future_field":1}`
	var in Input
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		t.Fatal(err)
	}
	var bash BashToolInput
	if err := json.Unmarshal(in.ToolInput, &bash); err != nil {
		t.Fatal(err)
	}
	if in.ToolName != "Bash" || bash.Command != "nomo apply --plan p.json" {
		t.Fatalf("decoded %+v %+v", in, bash)
	}
}

func TestPreToolUseOutputShape(t *testing.T) {
	out := PreToolUseOutput{HookSpecificOutput: PreToolUseSpecific{
		HookEventName:            EventPreToolUse,
		PermissionDecision:       Ask,
		PermissionDecisionReason: "r",
		UpdatedInput:             map[string]any{"command": "nomo apply --plan p.json --expect-sha256 ab"},
	}}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"r","updatedInput":{"command":"nomo apply --plan p.json --expect-sha256 ab"}}}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
}

func TestPostToolUseOutputShape(t *testing.T) {
	out := PostToolUseOutput{HookSpecificOutput: PostToolUseSpecific{
		HookEventName:     EventPostToolUse,
		UpdatedToolOutput: &BashToolOutput{Stdout: "x"},
	}}
	b, _ := json.Marshal(out)
	if !strings.Contains(string(b), `"updatedToolOutput":{"stdout":"x","stderr":"","interrupted":false,"isImage":false}`) {
		t.Fatalf("bad shape: %s", b)
	}
}

func TestDefaultOptions(t *testing.T) {
	o := DefaultOptions()
	if o.Getenv == nil || o.ReadPlan == nil || o.Now == nil {
		t.Fatal("DefaultOptions must set every field")
	}
}
