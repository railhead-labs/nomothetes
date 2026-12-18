// Package cli wires the nomo command tree.
//
// Conventions every command follows:
//   - One file per command, internal/cli/cmd_<name>.go, defining
//     func new<Name>Cmd(a *App) *cobra.Command. root.go registers it.
//   - RunE is always a.run(func(cmd *cobra.Command, args []string) error {...}).
//     An error that is not an *exitcode.Error becomes exit 4 (environment).
//   - A command builds an *envelope.Envelope, sets ExitCode (usually with
//     SetExitFromFindings) and returns a.Emit(env, table). Emit prints in the
//     chosen format and returns exitcode.Printed(env.ExitCode).
//   - Every string passes through internal/sanitize on output. Stderr carries
//     only fixed text.
//   - Cluster access goes through a.NewKube(context). There is no fallback to
//     the kubeconfig's current context.
package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/envelope"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/sanitize"
)

// Format is an output format (-o).
type Format string

const (
	FormatTable  Format = "table"
	FormatJSON   Format = "json"
	FormatGitHub Format = "github"
)

// TableFunc writes a command's table. Emit sanitizes what it writes.
type TableFunc func(w io.Writer) error

// App holds global flags and I/O for one nomo invocation.
type App struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer

	// Format is resolved before RunE: -o, or table on a TTY and JSON otherwise.
	Format Format
	// FailOn is --fail-on.
	FailOn findings.FailOn
	// Kubeconfig is --kubeconfig; "" uses KUBECONFIG and the default rules.
	Kubeconfig string
	// OperatorNamespace is --operator-namespace.
	OperatorNamespace string
	// IsTTY reports whether Out is a terminal.
	IsTTY bool
	// Now is the clock.
	Now func() time.Time
	// NewKube builds clients for a kubeconfig context. Tests replace it.
	NewKube func(contextName string) (*Kube, error)

	formatFlag string
	failOnFlag string
}

// NewApp returns an App with defaults. Out is treated as a TTY only when it
// is an *os.File attached to a character device.
func NewApp(in io.Reader, out, errOut io.Writer) *App {
	a := &App{
		In: in, Out: out, Err: errOut,
		Format:            FormatJSON,
		FailOn:            findings.FailOnBlocking,
		OperatorNamespace: v1alpha1.DefaultNamespace,
		Now:               time.Now,
	}
	if f, ok := out.(*os.File); ok {
		if info, err := f.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			a.IsTTY = true
		}
	}
	a.NewKube = func(contextName string) (*Kube, error) { return NewKube(a.Kubeconfig, contextName) }
	return a
}

// resolveFlags turns the raw global flags into Format and FailOn.
func (a *App) resolveFlags() error {
	switch Format(a.formatFlag) {
	case "":
		a.Format = FormatJSON
		if a.IsTTY {
			a.Format = FormatTable
		}
	case FormatTable, FormatJSON, FormatGitHub:
		a.Format = Format(a.formatFlag)
	default:
		return exitcode.Usagef("-o must be table, json or github, not %q", a.formatFlag)
	}
	f, err := findings.ParseFailOn(a.failOnFlag)
	if err != nil {
		return exitcode.New(exitcode.Usage, err)
	}
	a.FailOn = f
	return nil
}

// Emit prints env in a.Format and returns exitcode.Printed(env.ExitCode).
// table may be nil; findings and server messages are always printed.
func (a *App) Emit(env *envelope.Envelope, table TableFunc) error {
	var err error
	switch a.Format {
	case FormatGitHub:
		err = a.writeGitHub(env)
	case FormatTable:
		err = a.writeTable(env, table)
	default:
		err = a.writeJSON(env)
	}
	if err != nil {
		return exitcode.New(exitcode.Environment, err)
	}
	return exitcode.Printed(env.ExitCode)
}

func (a *App) writeJSON(env *envelope.Envelope) error {
	b, err := RenderJSON(env)
	if err != nil {
		return err
	}
	_, err = a.Out.Write(append(b, '\n'))
	return err
}

// RenderJSON returns the sanitized JSON of env. It sets env.Sanitized, and
// when the result exceeds envelope.MaxOutputChars it drops items, then the
// last server messages, then the last (lowest-severity) findings, setting
// Truncated and Omitted. Server messages go before findings because their
// caps alone allow more than MaxOutputChars.
func RenderJSON(env *envelope.Envelope) ([]byte, error) {
	droppable := func() int {
		return len(env.Items) + len(env.Observed.ServerMessages) + len(env.Findings)
	}
	for {
		b, err := sanitizedJSON(env)
		if err != nil {
			return nil, err
		}
		n := droppable()
		if len(b) <= envelope.MaxOutputChars || n == 0 {
			return b, nil
		}
		drop := max(1, n*(len(b)-envelope.MaxOutputChars)/len(b))
		for ; drop > 0 && droppable() > 0; drop-- {
			if len(env.Items) > 0 {
				env.Items = env.Items[:len(env.Items)-1]
			} else if len(env.Observed.ServerMessages) > 0 {
				env.Observed.ServerMessages = env.Observed.ServerMessages[:len(env.Observed.ServerMessages)-1]
			} else {
				env.Findings = env.Findings[:len(env.Findings)-1]
			}
			env.Omitted++
		}
		env.Truncated = true
	}
}

func sanitizedJSON(env *envelope.Envelope) ([]byte, error) {
	first, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	_, counts, err := sanitize.JSON(first)
	if err != nil {
		return nil, err
	}
	env.Sanitized = counts
	second, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	out, _, err := sanitize.JSON(second)
	return out, err
}

func (a *App) writeTable(env *envelope.Envelope, table TableFunc) error {
	var buf bytes.Buffer
	if table != nil {
		if err := table(&buf); err != nil {
			return err
		}
	}
	if len(env.Findings) > 0 {
		tw := tabwriter.NewWriter(&buf, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "SEVERITY\tCODE\tWHERE\tOBJECT\tMESSAGE")
		for _, f := range env.Findings {
			// clean, not just the final Text pass: Text keeps newline and tab,
			// which in an observed string would forge rows and columns.
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", severityLabel(f), f.Code, clean(where(f)), clean(object(f)), clean(message(f)))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	for _, m := range env.Observed.ServerMessages {
		fmt.Fprintf(&buf, "server: %s\n", clean(m))
	}
	if env.Truncated {
		fmt.Fprintf(&buf, "(output truncated: %d omitted)\n", env.Omitted)
	}
	fmt.Fprintf(&buf, "exit %d (%s)\n", env.ExitCode, exitcode.Name(env.ExitCode))
	text, _ := sanitize.Text(buf.String())
	_, err := io.WriteString(a.Out, text)
	return err
}

func (a *App) writeGitHub(env *envelope.Envelope) error {
	var buf bytes.Buffer
	for _, f := range env.Findings {
		props := []string{}
		if f.Observed.File != "" {
			props = append(props, "file="+ghProperty(clean(f.Observed.File)))
		}
		if f.Line > 0 {
			props = append(props, "line="+strconv.Itoa(f.Line))
		}
		props = append(props, "title="+ghProperty(string(f.Code)))
		fmt.Fprintf(&buf, "::%s %s::%s\n", ghLevel(f), strings.Join(props, ","), ghData(clean(message(f))))
	}
	for _, m := range env.Observed.ServerMessages {
		fmt.Fprintf(&buf, "::warning title=server::%s\n", ghData(clean(m)))
	}
	fmt.Fprintf(&buf, "nomo %s: exit %d (%s)\n", clean(env.Kind), env.ExitCode, exitcode.Name(env.ExitCode))
	_, err := a.Out.Write(buf.Bytes())
	return err
}

func clean(s string) string {
	out, _ := sanitize.String(s)
	return out
}

func severityLabel(f findings.Finding) string {
	if f.Consented {
		return string(f.Severity) + " (consented)"
	}
	return string(f.Severity)
}

func where(f findings.Finding) string {
	if f.Observed.File == "" {
		return "-"
	}
	if f.Line > 0 {
		return f.Observed.File + ":" + strconv.Itoa(f.Line)
	}
	return f.Observed.File
}

func object(f findings.Finding) string {
	switch {
	case f.Observed.Name == "":
		return "-"
	case f.Observed.Namespace == "":
		return f.Observed.Name
	}
	return f.Observed.Namespace + "/" + f.Observed.Name
}

func message(f findings.Finding) string {
	if f.Observed.Detail == "" {
		return f.Message
	}
	return f.Message + ": " + f.Observed.Detail
}

func ghLevel(f findings.Finding) string {
	switch f.Severity {
	case findings.Blocking:
		if f.Consented {
			return "warning"
		}
		return "error"
	case findings.Info:
		return "notice"
	}
	return "warning"
}

// ghData escapes a workflow-command message.
func ghData(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

// ghProperty escapes a workflow-command property value.
func ghProperty(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C").Replace(s)
}
