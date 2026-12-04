package cli

import "github.com/spf13/cobra"

// newDiffCmd is a placeholder. Work package M0.07 replaces this whole file.
func newDiffCmd(a *App) *cobra.Command {
	return stubCommand(a, "diff NAME --repo DIR", "Show per-cluster divergence of one policy", "M0.07")
}
