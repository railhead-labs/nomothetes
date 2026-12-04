package cli

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/nomothetes/nomothetes/internal/envelope"
	"github.com/nomothetes/nomothetes/internal/version"
)

// newVersionCmd prints build information. The plugin's skill runs
// `nomo version -o json` first and stops if nomo is missing or too old.
func newVersionCmd(a *App) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the nomo version",
		Args:  cobra.NoArgs,
		RunE: a.run(func(cmd *cobra.Command, args []string) error {
			info := version.Get()
			env := envelope.New("Version", envelope.Static, envelope.DataPathOffline)
			env.Items = []any{info}
			return a.Emit(env, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "nomo %s\n", info.String())
				return err
			})
		}),
	}
}
