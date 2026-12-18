// Package version holds build information for nomo and the operator.
// The release build sets the variables with -ldflags "-X".
package version

import "runtime"

// These are set at build time, for example:
//
//	-ldflags "-X github.com/nomothetes/nomothetes/internal/version.version=v0.1.0"
var (
	version = "dev"
	commit  = "unknown"
	date    = "unknown"
)

// Info describes one build.
type Info struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Date    string `json:"date"`
	Go      string `json:"go"`
}

// Get returns the build information of the running binary.
func Get() Info {
	return Info{Version: version, Commit: commit, Date: date, Go: runtime.Version()}
}

// String formats the build information on one line.
func (i Info) String() string {
	return i.Version + " (commit " + i.Commit + ", built " + i.Date + ", " + i.Go + ")"
}
