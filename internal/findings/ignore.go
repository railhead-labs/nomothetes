package findings

import (
	"fmt"
	"time"

	"sigs.k8s.io/yaml"
)

// IgnorePath is the ignore file's path relative to the repository root.
// `lint --changed` and `verify` read it from BASE, never from the PR head.
const IgnorePath = ".nomo/ignore.yaml"

// IgnoreEntry hides one non-blocking finding until it expires.
type IgnoreEntry struct {
	Code Code `json:"code"`
	// Target is "<namespace>/<name>" of a ManagedPolicy, "<name>" of a
	// ClusterManagedPolicy, or a repository-relative file path.
	Target string `json:"target"`
	Reason string `json:"reason"`
	// Expires is a date, YYYY-MM-DD. The entry applies up to the end of that day (UTC).
	Expires string `json:"expires"`
}

// IgnoreFile is the parsed .nomo/ignore.yaml.
type IgnoreFile struct {
	Entries []IgnoreEntry `json:"ignore"`
}

// ParseIgnore parses and checks an ignore file. Unknown fields, unknown codes,
// blocking or inconclusive codes, and missing target, reason or expiry are errors.
func ParseIgnore(data []byte) (*IgnoreFile, error) {
	var f IgnoreFile
	if err := yaml.UnmarshalStrict(data, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", IgnorePath, err)
	}
	for i, e := range f.Entries {
		entry, ok := Lookup(e.Code)
		switch {
		case !ok:
			return nil, fmt.Errorf("%s: entry %d: unknown code %q", IgnorePath, i, e.Code)
		case entry.Severity == Blocking || entry.Severity == Inconclusive:
			return nil, fmt.Errorf("%s: entry %d: %s is %s and cannot be ignored", IgnorePath, i, e.Code, entry.Severity)
		case e.Target == "" || e.Reason == "":
			return nil, fmt.Errorf("%s: entry %d: target and reason are required", IgnorePath, i)
		}
		if _, err := time.Parse(time.DateOnly, e.Expires); err != nil {
			return nil, fmt.Errorf("%s: entry %d: expires must be YYYY-MM-DD: %w", IgnorePath, i, err)
		}
	}
	return &f, nil
}

// Apply splits fs into findings to keep and findings an unexpired entry hides.
// Blocking and inconclusive findings are always kept. A nil file keeps all.
func (f *IgnoreFile) Apply(fs []Finding, now time.Time) (kept, ignored []Finding) {
	for _, fd := range fs {
		if f != nil && fd.Severity != Blocking && fd.Severity != Inconclusive && f.matches(fd, now) {
			ignored = append(ignored, fd)
			continue
		}
		kept = append(kept, fd)
	}
	return kept, ignored
}

func (f *IgnoreFile) matches(fd Finding, now time.Time) bool {
	ref := fd.Observed.Name
	if fd.Observed.Namespace != "" {
		ref = fd.Observed.Namespace + "/" + fd.Observed.Name
	}
	for _, e := range f.Entries {
		if e.Code != fd.Code || (e.Target != ref && e.Target != fd.Observed.File) {
			continue
		}
		day, err := time.Parse(time.DateOnly, e.Expires)
		if err != nil {
			continue
		}
		if now.UTC().Before(day.Add(24 * time.Hour)) {
			return true
		}
	}
	return false
}
