package cli

import (
	"strings"

	"github.com/spf13/cobra"

	"github.com/nomothetes/nomothetes/internal/envelope"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/lint"
)

// newLintCmd is `nomo lint FILE|DIR... [--changed BASE]`: offline and advisory
// (design §6). With --changed it reads the workspace and the ignore file from
// BASE, so a change cannot loosen its own lint.
func newLintCmd(a *App) *cobra.Command {
	var base, repoRoot string
	var minor int
	cmd := &cobra.Command{
		Use:   "lint [FILE|DIR...] [--changed BASE]",
		Short: "Lint policy files offline (advisory)",
		RunE: a.run(func(cmd *cobra.Command, args []string) error {
			if base == "" && len(args) == 0 {
				return exitcode.Usagef("give FILE or DIR arguments, or --changed BASE")
			}
			if strings.HasPrefix(base, "-") {
				return exitcode.Usagef("--changed takes a Git revision, not an option")
			}
			if err := checkCiliumMinor(minor); err != nil {
				return err
			}
			root, err := resolveRepoRoot(cmd.Context(), repoRoot, base != "")
			if err != nil {
				return err
			}
			opts := lint.Options{RepoRoot: root, Now: a.Now(), CiliumMinor: minor}
			env := envelope.New("LintResult", envelope.Static, envelope.DataPathOffline)
			var fs []findings.Finding
			var table TableFunc
			if base != "" {
				res, err := lint.Changed(cmd.Context(), lint.ChangedOptions{Options: opts, Base: base})
				if err != nil {
					return err
				}
				paths, err := repoRelative(root, args)
				if err != nil {
					return err
				}
				var changes []lint.Change
				fs, changes = underPaths(res.Findings, res.Changes, paths)
				env.Items = changeItems(changes)
				table = changesTable(changes)
			} else {
				if opts.Workspace, opts.Ignore, err = loadLocal(root); err != nil {
					return err
				}
				if fs, err = lint.Paths(args, opts); err != nil {
					return err
				}
			}
			env.Findings = append(env.Findings, fs...)
			env.SetExitFromFindings(a.FailOn)
			if err := writeBypassBanner(a, env); err != nil {
				return err
			}
			return a.Emit(env, table)
		}),
	}
	cmd.Flags().StringVar(&base, "changed", "", "lint only what changed since this Git revision, reading nomothetes.yaml and .nomo/ignore.yaml from it")
	cmd.Flags().StringVar(&repoRoot, "repo-root", "", "repository root (default: the Git top level of the working directory)")
	cmd.Flags().IntVar(&minor, "cilium-minor", 0, "Cilium minor whose CNP schema to use: 18, 19 or 20 (default: the newest)")
	return cmd
}
