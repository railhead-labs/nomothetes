package lint

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/nomothetes/nomothetes/internal/manifest"
)

// fileChange is one path that differs between the base and the working tree.
type fileChange struct {
	Path   string // repository-relative, forward slashes
	Status byte   // 'A' added, 'M' modified, 'D' deleted, 'T' type changed
}

// changedFiles lists paths that differ between rev and the working tree,
// including untracked files. Renames appear as a delete and an add.
func changedFiles(ctx context.Context, root, rev string) ([]fileChange, error) {
	out, err := git(ctx, root, nil, "diff", "--name-status", "-z", "--no-renames", rev, "--")
	if err != nil {
		return nil, err
	}
	var files []fileChange
	parts := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	for i := 0; i+1 < len(parts); i += 2 {
		if parts[i] == "" {
			continue
		}
		files = append(files, fileChange{Path: parts[i+1], Status: parts[i][0]})
	}
	out, err = git(ctx, root, nil, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return nil, err
	}
	for _, p := range strings.Split(string(out), "\x00") {
		if p != "" {
			files = append(files, fileChange{Path: p, Status: 'A'})
		}
	}
	return files, nil
}

// errSymlink is returned for a working-tree path that is not a regular file.
var errSymlink = errors.New("not a regular file (symlinks are never followed)")

// readWorkingFile reads a regular file of at most manifest.MaxFileBytes. It
// never follows a symlink: in CI the pull request controls the tree, and a
// link could point at the runner's kubeconfig.
func readWorkingFile(path string) ([]byte, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, true, errSymlink
	}
	if info.Size() > manifest.MaxFileBytes {
		return nil, true, fmt.Errorf("file is larger than %d bytes", manifest.MaxFileBytes)
	}
	data, err := os.ReadFile(path)
	return data, true, err
}

// resourceHistory returns the commits on rev that touched path, newest first,
// at most limit of them. It follows first parents only, so it lists the
// states the base branch itself had, never the intermediate commits of a
// branch merged into it: nobody reviewed those as a state of the base branch,
// and a Revert to one of them would skip the Narrowing and DenyOrL7 gates.
func resourceHistory(ctx context.Context, root, rev, path string, limit int) ([]string, error) {
	out, err := git(ctx, root, nil, "log", "--first-parent", "-n", strconv.Itoa(limit), "--format=%H", rev, "--", path)
	if err != nil {
		return nil, err
	}
	return strings.Fields(string(out)), nil
}
