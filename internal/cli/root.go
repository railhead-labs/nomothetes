package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/nomothetes/nomothetes/internal/envelope"
	"github.com/nomothetes/nomothetes/internal/exitcode"
)

// NewRootCommand builds the nomo command tree. Each subcommand lives in its
// own cmd_<name>.go file; only this function registers them.
func NewRootCommand(a *App) *cobra.Command {
	root := &cobra.Command{
		Use:           "nomo",
		Short:         "Nomothetes: declarative Cilium policy with evidence, for people, CI and Claude Code",
		SilenceErrors: true,
		SilenceUsage:  true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			return a.resolveFlags()
		},
	}
	pf := root.PersistentFlags()
	pf.StringVarP(&a.formatFlag, "output", "o", "", "output format: table, json or github (default: table on a terminal, json otherwise)")
	pf.StringVar(&a.failOnFlag, "fail-on", "blocking", "lowest severity that fails: blocking or warning")
	pf.StringVar(&a.Kubeconfig, "kubeconfig", "", "path to the kubeconfig file (default: KUBECONFIG, then ~/.kube/config)")
	pf.StringVar(&a.OperatorNamespace, "operator-namespace", a.OperatorNamespace, "namespace of the Nomothetes operator")

	root.AddCommand(
		newVersionCmd(a),
		newLintCmd(a),
		newVerifyCmd(a),
		newCheckCmd(a),
		newPlanCmd(a),
		newApplyCmd(a),
		newGitopsCmd(a),
		newStatusCmd(a),
		newDoctorCmd(a),
		newExplainCmd(a),
		newWrapCmd(a),
		newRollbackCmd(a),
		newDiffCmd(a),
		newUninstallCmd(a),
		newInitCmd(a),
		newHookCmd(a),
		newSanitizeCmd(a),
	)
	return root
}

// run wraps a command body. Errors that are not *exitcode.Error become exit 4.
func (a *App) run(fn func(cmd *cobra.Command, args []string) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		err := fn(cmd, args)
		if err == nil {
			return nil
		}
		var e *exitcode.Error
		if errors.As(err, &e) {
			return err
		}
		return exitcode.New(exitcode.Environment, err)
	}
}

// stubCommand is a placeholder until the owning work package replaces the file.
func stubCommand(a *App, use, short, workPackage string) *cobra.Command {
	return &cobra.Command{
		Use:                use,
		Short:              short,
		DisableFlagParsing: true,
		RunE: a.run(func(cmd *cobra.Command, args []string) error {
			return fmt.Errorf("nomo %s is not implemented yet (work package %s)", cmd.Name(), workPackage)
		}),
	}
}

// Execute runs nomo and returns the process exit code.
func Execute(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer) int {
	a := NewApp(in, out, errOut)
	root := NewRootCommand(a)
	root.SetArgs(args)
	root.SetIn(in)
	root.SetOut(out)
	root.SetErr(errOut)
	err := root.ExecuteContext(ctx)
	if err == nil {
		return exitcode.Pass
	}
	var e *exitcode.Error
	if errors.As(err, &e) {
		if !e.Printed {
			a.emitError(e)
		}
		fmt.Fprintf(errOut, "nomo: exit %d (%s)\n", e.Code, exitcode.Name(e.Code))
		return e.Code
	}
	// Errors cobra returns itself: unknown command or flag, wrong arguments.
	fmt.Fprintf(errOut, "nomo: usage error: %s\nRun 'nomo --help' for usage.\n", clean(err.Error()))
	return exitcode.Usage
}

// emitError prints an Error envelope for an error no command printed.
func (a *App) emitError(e *exitcode.Error) {
	env := envelope.New("Error", envelope.Static, envelope.DataPathOffline)
	env.Complete = false
	env.ExitCode = e.Code
	if e.Err != nil {
		env.AddServerMessage(e.Err.Error())
	}
	_ = a.Emit(env, nil)
}
