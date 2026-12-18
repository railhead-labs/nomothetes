package cli

import "github.com/spf13/cobra"

// newUninstallCmd is a placeholder. Work package M0.07 replaces this whole file.
func newUninstallCmd(a *App) *cobra.Command {
	return stubCommand(a, "uninstall --keep-enforcing --context C", "Remove Nomothetes and leave children enforcing", "M0.07")
}
