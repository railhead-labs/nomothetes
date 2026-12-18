package hook

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// M0.08 deletes this file together with stub.go.
func TestStubAsks(t *testing.T) {
	var out bytes.Buffer
	if err := PreToolUse(strings.NewReader(`{}`), &out, DefaultOptions()); err != nil {
		t.Fatal(err)
	}
	var got PreToolUseOutput
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.HookSpecificOutput.PermissionDecision != Ask {
		t.Fatalf("stub decision = %q, want ask", got.HookSpecificOutput.PermissionDecision)
	}
}
