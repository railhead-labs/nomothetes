package cli

import "github.com/spf13/cobra"

// newCheckCmd is a placeholder. Work package M0.06 replaces this whole file.
func newCheckCmd(a *App) *cobra.Command {
	return stubCommand(a, "check FILE... --context C", "Evaluate policies against a live cluster (read-only)", "M0.06")
}
