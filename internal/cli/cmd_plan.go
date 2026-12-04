package cli

import "github.com/spf13/cobra"

// newPlanCmd is a placeholder. Work package M0.07 replaces this whole file.
func newPlanCmd(a *App) *cobra.Command {
	return stubCommand(a, "plan FILE... --context C", "Plan a change and write a plan file", "M0.07")
}
