package lint

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/gitenv"
	"github.com/nomothetes/nomothetes/internal/manifest"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

// Base is what `lint --changed` and `verify` read from the base revision.
// A pull request cannot loosen its own gate, because none of this comes from
// the working tree.
type Base struct {
	// Rev is the resolved commit SHA of the base revision.
	Rev string
	// Workspace is nomothetes.yaml at Rev; nil when Rev has none.
	Workspace *workspace.Workspace
	// Ignore is .nomo/ignore.yaml at Rev; nil when Rev has none.
	Ignore *findings.IgnoreFile
}

// ReadBase resolves base in the Git repository at repoRoot and reads the
// workspace and ignore files from that commit.
func ReadBase(ctx context.Context, repoRoot, base string) (*Base, error) {
	if base == "" || strings.HasPrefix(base, "-") {
		return nil, fmt.Errorf("invalid base revision %q", base)
	}
	out, err := git(ctx, repoRoot, nil, "rev-parse", "--verify", "--quiet", "--end-of-options", base+"^{commit}")
	if err != nil {
		return nil, fmt.Errorf("resolve base %q: %w", base, err)
	}
	b := &Base{Rev: strings.TrimSpace(string(out))}
	files, err := readRevFiles(ctx, repoRoot, b.Rev, []string{workspace.FileName, findings.IgnorePath})
	if err != nil {
		return nil, err
	}
	if data, ok := files[workspace.FileName]; ok {
		if b.Workspace, err = workspace.Parse(data); err != nil {
			return nil, fmt.Errorf("%s at %s: %w", workspace.FileName, base, err)
		}
	}
	if data, ok := files[findings.IgnorePath]; ok {
		if b.Ignore, err = findings.ParseIgnore(data); err != nil {
			return nil, fmt.Errorf("at %s: %w", base, err)
		}
	}
	return b, nil
}

// git runs git in root and returns its standard output. Every pathspec is
// literal (--literal-pathspecs): a path from the diff, such as the one
// resourceHistory passes to git log, matches only that file even when its
// name holds *, ? or [. git refuses --literal-pathspecs together with any
// other global pathspec setting, so those environment variables are cleared.
// gitenv.Environ removes GIT_DIR and the other variables that would point git
// at another repository than root, and turns off refs/replace.
func git(ctx context.Context, root string, stdin io.Reader, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"--literal-pathspecs", "-C", root}, args...)...)
	cmd.Env = append(gitenv.Environ(os.Environ()), "GIT_TERMINAL_PROMPT=0", "LC_ALL=C",
		"GIT_GLOB_PATHSPECS=0", "GIT_NOGLOB_PATHSPECS=0", "GIT_ICASE_PATHSPECS=0")
	cmd.Stdin = stdin
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return nil, fmt.Errorf("git %s: %w: %s", args[0], err, msg)
	}
	return out, nil
}

// readRevFiles reads paths at rev with one `git cat-file --batch`. Paths that
// do not exist at rev, or are not files, are absent from the result. A file
// over manifest.MaxFileBytes is an error.
func readRevFiles(ctx context.Context, root, rev string, paths []string) (map[string][]byte, error) {
	specs := make([]string, len(paths))
	for i, p := range paths {
		specs[i] = rev + ":" + p
	}
	blobs, err := catFileBatch(ctx, root, specs)
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for i, b := range blobs {
		if b != nil {
			out[paths[i]] = b
		}
	}
	return out, nil
}

// catFileBatch returns the blob for each "rev:path" spec, or nil when it is
// missing or not a blob.
func catFileBatch(ctx context.Context, root string, specs []string) ([][]byte, error) {
	var in bytes.Buffer
	for _, s := range specs {
		if strings.ContainsAny(s, "\n\r") {
			return nil, fmt.Errorf("path %q contains a line break", s)
		}
		in.WriteString(s + "\n")
	}
	out, err := git(ctx, root, &in, "cat-file", "--batch")
	if err != nil {
		return nil, err
	}
	r := bufio.NewReader(bytes.NewReader(out))
	blobs := make([][]byte, len(specs))
	for i := range specs {
		header, err := r.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("git cat-file: short output: %w", err)
		}
		// git echoes the spec as sent, so a path with a space must not be
		// split into fields before this check.
		if line := strings.TrimSuffix(header, "\n"); line == specs[i]+" missing" || line == specs[i]+" ambiguous" {
			continue
		}
		fields := strings.Fields(header)
		if len(fields) != 3 {
			continue
		}
		size, err := strconv.Atoi(fields[2])
		if err != nil {
			return nil, fmt.Errorf("git cat-file: bad header %q", header)
		}
		body := make([]byte, size+1) // contents and the trailing newline
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, fmt.Errorf("git cat-file: short body: %w", err)
		}
		if fields[1] != "blob" {
			continue
		}
		if size > manifest.MaxFileBytes {
			return nil, fmt.Errorf("%s: file is larger than %d bytes", specs[i], manifest.MaxFileBytes)
		}
		blobs[i] = body[:size]
	}
	return blobs, nil
}
