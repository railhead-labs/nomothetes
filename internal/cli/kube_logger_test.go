package cli

import (
	"os"
	"os/exec"
	"sync/atomic"
	"testing"

	"github.com/go-logr/logr"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"
)

// countingSink counts every use of the logger it is installed as.
type countingSink struct{ n *atomic.Int32 }

func (s countingSink) Init(logr.RuntimeInfo)          {}
func (s countingSink) Enabled(int) bool               { s.n.Add(1); return false }
func (s countingSink) Info(int, string, ...any)       { s.n.Add(1) }
func (s countingSink) Error(error, string, ...any)    { s.n.Add(1) }
func (s countingSink) WithValues(...any) logr.LogSink { s.n.Add(1); return s }
func (s countingSink) WithName(string) logr.LogSink   { s.n.Add(1); return s }

// controller-runtime's global logger prints a stack trace to stderr when it
// is first used 30 seconds after start without SetLogger, and nomo never
// calls SetLogger, so NewKube must not use it. The check runs in a child
// process, so the logger it installs does not leak into other tests.
func TestNewKubeDoesNotUseTheGlobalLogger(t *testing.T) {
	if os.Getenv("NOMO_TEST_GLOBAL_LOGGER_CHILD") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestNewKubeDoesNotUseTheGlobalLogger$")
		cmd.Env = append(os.Environ(), "NOMO_TEST_GLOBAL_LOGGER_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("child process: %v\n%s", err, out)
		}
		return
	}
	var n atomic.Int32
	ctrllog.SetLogger(logr.New(countingSink{n: &n}))
	before := n.Load()
	if _, err := NewKube(writeKubeconfig(t), "prod"); err != nil {
		t.Fatal(err)
	}
	if used := n.Load() - before; used != 0 {
		t.Fatalf("NewKube used controller-runtime's global logger %d times", used)
	}
}
