// Command genchart writes the generated chart templates (see internal/chartgen).
// Run it from the repository root: go run ./hack/genchart
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/nomothetes/nomothetes/internal/chartgen"
)

func main() {
	files, err := chartgen.Generate(".")
	if err != nil {
		fmt.Fprintln(os.Stderr, "genchart:", err)
		os.Exit(1)
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			fmt.Fprintln(os.Stderr, "genchart:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(p, files[p], 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "genchart:", err)
			os.Exit(1)
		}
		fmt.Println("wrote", p)
	}
}
