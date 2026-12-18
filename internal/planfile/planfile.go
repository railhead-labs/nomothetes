// Package planfile reads and writes the file `nomo plan` produces and
// `nomo apply` and the gate hook consume (design §6). Anyone can rewrite a plan
// file, so its findings and hash are informational: apply recomputes them.
package planfile

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	sigsjson "sigs.k8s.io/json"

	"github.com/nomothetes/nomothetes/internal/canon"
	"github.com/nomothetes/nomothetes/internal/findings"
)

// Schema identifies the plan format.
const Schema = "nomothetes.io/plan/v1"

// TTL is how long a plan stays valid.
const TTL = time.Hour

// MaxBytes caps a plan file.
const MaxBytes = 4 << 20

// GVK names an object's group, version and kind.
type GVK struct {
	Group   string `json:"group"`
	Version string `json:"version"`
	Kind    string `json:"kind"`
}

// Object is one MP or CMP the plan writes.
type Object struct {
	GVK       GVK    `json:"gvk"`
	Namespace string `json:"ns,omitempty"`
	Name      string `json:"name"`
	// Desired is the full MP or CMP object to write, as JSON.
	Desired json.RawMessage `json:"desired"`
	// Live* describe the object when the plan was made. All are empty when it did not exist.
	LiveUID             string `json:"liveUID,omitempty"`
	LiveResourceVersion string `json:"liveResourceVersion,omitempty"`
	LiveGeneration      int64  `json:"liveGeneration,omitempty"`
	LiveSpecHash        string `json:"liveSpecHash,omitempty"`
	// Diff lists changed paths between live and desired (render.DiffPaths).
	Diff []string `json:"diff"`
	// Labels are the classify labels of the change.
	Labels []string `json:"labels"`
}

// Plan is the plan file.
type Plan struct {
	Schema     string             `json:"schema"`
	Context    string             `json:"context"`
	Server     string             `json:"server"`
	ClusterUID string             `json:"clusterUID"`
	User       string             `json:"user"`
	CreatedAt  time.Time          `json:"createdAt"`
	ExpiresAt  time.Time          `json:"expiresAt"`
	Objects    []Object           `json:"objects"`
	Findings   []findings.Finding `json:"findings"`
	// Consents are the `--accept` consents, the only consents plan and apply
	// take: never an entry of a policy file's consents annotation. apply binds
	// them to each object's render.DesiredSpecHash when it writes the consents
	// annotation as a record, replacing any existing value.
	Consents []findings.Consent `json:"consents"`
	// Hash is canon.SHA256 of the plan with Hash empty. Informational only.
	Hash string `json:"hash"`
}

// ComputeHash returns canon.SHA256 of p with Hash cleared.
func (p *Plan) ComputeHash() (string, error) {
	c := *p
	c.Hash = ""
	return canon.SHA256(&c)
}

// Expired reports whether the plan is expired at now.
func (p *Plan) Expired(now time.Time) bool { return !now.Before(p.ExpiresAt) }

// Encode sets p.Hash and returns the file bytes: indented JSON and a newline.
func Encode(p *Plan) ([]byte, error) {
	h, err := p.ComputeHash()
	if err != nil {
		return nil, err
	}
	p.Hash = h
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Decode parses plan bytes strictly and checks the schema.
func Decode(b []byte) (*Plan, error) {
	// encoding/json matches keys to fields without regard to case, lets a
	// duplicate key overwrite the first value and, through a Decoder, ignores
	// data after the plan, so the bytes --expect-sha256 binds could show a
	// reviewer one plan and apply another. sigs.k8s.io/json matches
	// case-sensitively, reports duplicates and rejects trailing data. It does
	// not look inside json.RawMessage: whoever parses Desired decodes it strictly.
	var p Plan
	strict, err := sigsjson.UnmarshalStrict(b, &p, sigsjson.DisallowDuplicateFields, sigsjson.DisallowUnknownFields)
	if err == nil && len(strict) > 0 {
		// One line, not errors.Join: findings sanitize newlines away, which
		// would run the messages together.
		msgs := make([]string, len(strict))
		for i, e := range strict {
			msgs[i] = e.Error()
		}
		err = errors.New(strings.Join(msgs, "; "))
	}
	if err != nil {
		return nil, fmt.Errorf("plan: %w", err)
	}
	if p.Schema != Schema {
		return nil, fmt.Errorf("plan: schema is %q, want %q", p.Schema, Schema)
	}
	return &p, nil
}

// Write encodes p and writes it to path with mode 0600, through a temporary
// file and a rename. It returns the lowercase hex sha256 of the written bytes,
// the value `apply --expect-sha256` takes.
func Write(path string, p *Plan) (string, error) {
	b, err := Encode(p)
	if err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".plan-*.json")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return "", err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return "", err
	}
	return canon.HexSHA256(b), nil
}

// ReadRegular reads a regular file of at most MaxBytes. It refuses symlinks,
// FIFOs (process substitution, /dev/fd), devices and directories, and checks
// that the opened file is the one it inspected.
func ReadRegular(path string) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	if before.Size() > MaxBytes {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, MaxBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(before, after) {
		return nil, fmt.Errorf("%s: file changed while opening", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxBytes {
		return nil, errors.New(path + ": grew past the size limit")
	}
	return b, nil
}

// Read reads a plan with ReadRegular and decodes it. It returns the exact
// bytes too, so the caller hashes what it decoded.
func Read(path string) (*Plan, []byte, error) {
	b, err := ReadRegular(path)
	if err != nil {
		return nil, nil, err
	}
	p, err := Decode(b)
	if err != nil {
		return nil, nil, err
	}
	return p, b, nil
}

// SpecHash is the "spec-and-annotations hash" of a live or desired MP or CMP:
// canon.SHA256 of {"annotations": metadata.annotations, "spec": spec}.
// apply compares it with Object.LiveSpecHash.
func SpecHash(obj map[string]any) (string, error) {
	var annotations any
	if md, ok := obj["metadata"].(map[string]any); ok {
		annotations = md["annotations"]
	}
	return canon.SHA256(map[string]any{"annotations": annotations, "spec": obj["spec"]})
}
