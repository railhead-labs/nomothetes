package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/nomothetes/nomothetes/internal/bundles"
	"github.com/nomothetes/nomothetes/internal/classify"
	"github.com/nomothetes/nomothetes/internal/envelope"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/gitenv"
	"github.com/nomothetes/nomothetes/internal/lint"
	"github.com/nomothetes/nomothetes/internal/manifest"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

// changeItem is one changed policy in a LintResult or VerifyResult.
type changeItem struct {
	Labels   []classify.Label `json:"labels"`
	Index    int              `json:"index"`
	Observed changeObserved   `json:"observed"`
}

// changeObserved holds the strings of a change that nomo did not compute.
type changeObserved struct {
	File      string `json:"file"`
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

func changeItems(changes []lint.Change) []any {
	out := []any{}
	for _, c := range changes {
		obj := c.New
		if obj == nil {
			obj = c.Base
		}
		labels := c.Labels
		if labels == nil {
			labels = []classify.Label{}
		}
		out = append(out, changeItem{Labels: labels, Index: c.Index, Observed: changeObserved{
			File: c.Path, Kind: obj.PolicyKind(), Namespace: obj.GetNamespace(), Name: obj.GetName(),
		}})
	}
	return out
}

// changesTable lists changes and their labels. Each observed field is
// cleaned here, as writeTable does for findings: Emit's final Text pass keeps
// newline and tab, which in a file path or object name would forge rows and
// columns. The labels are computed by nomo.
func changesTable(changes []lint.Change) TableFunc {
	return func(w io.Writer) error {
		if len(changes) == 0 {
			_, err := fmt.Fprintln(w, "No ManagedPolicy changes.")
			return err
		}
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "FILE\tOBJECT\tLABELS")
		for _, it := range changeItems(changes) {
			c := it.(changeItem)
			obj := c.Observed.Name
			if c.Observed.Namespace != "" {
				obj = c.Observed.Namespace + "/" + obj
			}
			labels := "-"
			if len(c.Labels) > 0 {
				parts := make([]string, len(c.Labels))
				for i, l := range c.Labels {
					parts[i] = string(l)
				}
				labels = strings.Join(parts, ",")
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\n", clean(c.Observed.File), clean(obj), labels)
		}
		return tw.Flush()
	}
}

// writeBypassBanner prints each BYPASS-001 finding as a top line, before the
// result, in table and github formats (design §6). JSON carries the finding.
// The line is M0's one bypass form, shared with M0.07 and M0.08:
// "GATE BYPASSED BY ANNOTATION: <text> (<object>)".
func writeBypassBanner(a *App, env *envelope.Envelope) error {
	if a.Format == FormatJSON {
		return nil
	}
	var b strings.Builder
	for _, f := range env.Findings {
		if f.Code != findings.BYPASS001 {
			continue
		}
		line := clean("GATE BYPASSED BY ANNOTATION: "+f.Observed.Detail) + " (" + clean(object(f)) + ")"
		if a.Format == FormatGitHub {
			props := "title=" + ghProperty("GATE BYPASSED")
			if f.Observed.File != "" {
				props = "file=" + ghProperty(clean(f.Observed.File)) + "," + props
			}
			fmt.Fprintf(&b, "::warning %s::%s\n", props, ghData(line))
			continue
		}
		fmt.Fprintln(&b, line)
	}
	_, err := io.WriteString(a.Out, b.String())
	return err
}

// resolveRepoRoot returns --repo-root, else the Git top level of the working
// directory. Without Git it returns "." unless requireGit is set. The
// repository comes from the working directory only: gitenv.Environ removes
// GIT_DIR (which Git exports to hooks) and the other variables that would
// point git at another repository, as for every git command lint runs.
func resolveRepoRoot(ctx context.Context, flag string, requireGit bool) (string, error) {
	if flag != "" {
		return flag, nil
	}
	cmd := exec.CommandContext(ctx, "git", "rev-parse", "--show-toplevel")
	cmd.Env = gitenv.Environ(os.Environ())
	out, err := cmd.Output()
	if err == nil {
		return strings.TrimSpace(string(out)), nil
	}
	if requireGit {
		return "", exitcode.New(exitcode.Environment, errors.New("not inside a Git repository; --changed needs one (or pass --repo-root)"))
	}
	return ".", nil
}

// loadLocal reads nomothetes.yaml and .nomo/ignore.yaml from the working tree
// for plain `nomo lint`. Missing files give nil. A symlink anywhere between
// root and the file is refused (os.Lstat follows the directories above the
// last component), and a file over manifest.MaxFileBytes is refused.
func loadLocal(root string) (*workspace.Workspace, *findings.IgnoreFile, error) {
	read := func(rel string) ([]byte, error) {
		parts := strings.Split(rel, "/")
		p := root
		var info os.FileInfo
		for i, part := range parts {
			p = filepath.Join(p, part)
			var err error
			info, err = os.Lstat(p)
			if errors.Is(err, os.ErrNotExist) {
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			if i < len(parts)-1 && !info.IsDir() {
				return nil, fmt.Errorf("%s is not a directory (symlinks are never followed)", strings.Join(parts[:i+1], "/"))
			}
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file", rel)
		}
		if info.Size() > manifest.MaxFileBytes {
			return nil, fmt.Errorf("%s is larger than %d bytes", rel, manifest.MaxFileBytes)
		}
		f, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		// The read is capped too, so a file that grows after Lstat cannot pass.
		data, err := io.ReadAll(io.LimitReader(f, manifest.MaxFileBytes+1))
		if err != nil {
			return nil, err
		}
		if len(data) > manifest.MaxFileBytes {
			return nil, fmt.Errorf("%s is larger than %d bytes", rel, manifest.MaxFileBytes)
		}
		return data, nil
	}
	var ws *workspace.Workspace
	var ign *findings.IgnoreFile
	data, err := read(workspace.FileName)
	if err != nil {
		return nil, nil, err
	}
	if data != nil {
		if ws, err = workspace.Parse(data); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", workspace.FileName, err)
		}
	}
	if data, err = read(findings.IgnorePath); err != nil {
		return nil, nil, err
	}
	if data != nil {
		if ign, err = findings.ParseIgnore(data); err != nil {
			return nil, nil, err
		}
	}
	return ws, ign, nil
}

// checkCiliumMinor validates --cilium-minor.
func checkCiliumMinor(m int) error {
	if m != 0 && !slices.Contains(bundles.CiliumMinors, m) {
		return exitcode.Usagef("--cilium-minor must be one of %v", bundles.CiliumMinors)
	}
	return nil
}

// underPaths keeps findings and changes whose file is one of paths or below
// one of them. paths are repository-relative; none keeps everything.
func underPaths(fs []findings.Finding, changes []lint.Change, paths []string) ([]findings.Finding, []lint.Change) {
	if len(paths) == 0 {
		return fs, changes
	}
	match := func(file string) bool {
		for _, p := range paths {
			if p == "." || file == p || strings.HasPrefix(file, strings.TrimSuffix(p, "/")+"/") {
				return true
			}
		}
		return false
	}
	keptF := []findings.Finding{}
	for _, f := range fs {
		if match(f.Observed.File) {
			keptF = append(keptF, f)
		}
	}
	var keptC []lint.Change
	for _, c := range changes {
		if match(c.Path) {
			keptC = append(keptC, c)
		}
	}
	return keptF, keptC
}

// repoRelative turns command-line paths into repository-relative ones.
func repoRelative(root string, args []string) ([]string, error) {
	var out []string
	for _, a := range args {
		rel, ok := lint.RepoRelative(root, a)
		if !ok {
			return nil, exitcode.Usagef("%s is outside the repository", a)
		}
		out = append(out, rel)
	}
	return out, nil
}
