// Command nomothetes-operator is the per-cluster Nomothetes operator.
// Work package M0.03 replaces this placeholder.
package main

import (
	"fmt"
	"os"

	"github.com/nomothetes/nomothetes/internal/version"
)

func main() {
	fmt.Fprintf(os.Stderr, "nomothetes-operator %s: not implemented yet (work package M0.03)\n", version.Get())
	os.Exit(1)
}
