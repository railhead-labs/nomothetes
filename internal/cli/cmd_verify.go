package cli

import "github.com/spf13/cobra"

// newVerifyCmd is a placeholder. Work package M0.05 replaces this whole file.
func newVerifyCmd(a *App) *cobra.Command {
	return stubCommand(a, "verify --changed BASE", "Verify changed policies against live clusters (the CI gate)", "M0.05")
}
