// Package manifest reads policy files: multi-document YAML or JSON holding
// ManagedPolicy and ClusterManagedPolicy objects, and any other objects.
// lint, check, plan, wrap and gitops all read files through it.
package manifest

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	goyaml "go.yaml.in/yaml/v2"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	sigsjson "sigs.k8s.io/json"
	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// MaxFileBytes caps one policy file.
const MaxFileBytes = 4 << 20

// Document is one YAML document of a file.
type Document struct {
	Path  string // the path as given or found
	Index int    // 0-based index among the file's documents, comment-only ones included
	Line  int    // 1-based line of the document's first content line
	JSON  []byte // the document as JSON; nil when it does not parse
	// Object is the generic form; nil when the document does not parse.
	Object *unstructured.Unstructured
	// Policy is set for policy.nomothetes.io/v1alpha1 ManagedPolicy and
	// ClusterManagedPolicy documents that decode strictly; nil otherwise.
	Policy v1alpha1.PolicyObject
	// Err is this document's parse or decode error.
	Err error
}

var separatorRE = regexp.MustCompile(`^---(\s.*)?$`)

// Parse splits data into documents and decodes each one. Comment-only and
// empty documents are skipped. Errors are per document, in Document.Err.
func Parse(path string, data []byte) []Document {
	var docs []Document
	lines := strings.SplitAfter(string(data), "\n")
	var cur []string
	var sepErr error
	start, index := 1, 0
	flush := func() {
		if sepErr != nil {
			docs = append(docs, Document{Path: path, Index: index, Line: start - 1, Err: sepErr})
			sepErr = nil
		} else if d, ok := decode(path, index, start, cur); ok {
			docs = append(docs, d)
		}
		index++
	}
	for i, l := range lines {
		if t := strings.TrimRight(l, "\r\n"); separatorRE.MatchString(t) {
			if i > 0 {
				flush()
			}
			cur, start = nil, i+2
			// YAML allows content after "---", such as "--- {kind: ...}".
			// Skipping it would hide a document from the reviewer, so it is
			// an error, as in apimachinery's YAML reader, which kubectl uses.
			if rest := strings.TrimSpace(t[3:]); rest != "" && !strings.HasPrefix(rest, "#") {
				sepErr = fmt.Errorf("document %d: content after the --- separator", index)
			}
			continue
		}
		cur = append(cur, l)
	}
	flush()
	return docs
}

func decode(path string, index, start int, lines []string) (Document, bool) {
	first := -1
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if t != "" && !strings.HasPrefix(t, "#") {
			first = i
			break
		}
	}
	if first < 0 {
		return Document{}, false
	}
	d := Document{Path: path, Index: index, Line: start + first}
	raw := strings.Join(lines, "")
	j, err := yaml.YAMLToJSONStrict([]byte(raw))
	if err != nil {
		d.Err = fmt.Errorf("document %d: %w", index, err)
		return d, true
	}
	// YAMLToJSONStrict converts only the first object and drops the rest,
	// but kubectl reads "{...}{...}", or JSON followed by YAML, as several
	// objects. Skipping them would hide them from the reviewer.
	if n := countObjects(raw); n > 1 {
		d.Err = fmt.Errorf("document %d: %d objects without a --- separator", index, n)
		return d, true
	}
	obj := &unstructured.Unstructured{}
	if err := obj.UnmarshalJSON(j); err != nil {
		// apimachinery's missing-kind error quotes the whole document, and
		// lint prints Err as finding text: a kind-less file of credentials
		// would be echoed into the output and CI logs.
		if runtime.IsMissingKind(err) {
			err = errors.New("kind is missing or not a string")
		}
		d.Err = fmt.Errorf("document %d: %w", index, err)
		return d, true
	}
	// The strict YAML check compares typed keys, so 1 and "1", or true and
	// "true", both pass it. The JSON conversion then keeps one of them, chosen
	// by Go map order, and kubectl may keep the other. Any such collision
	// leaves fewer map entries in the JSON than in the YAML.
	var y any
	if goyaml.UnmarshalStrict([]byte(raw), &y) != nil || entries(y) != entries(obj.Object) {
		d.Err = fmt.Errorf("document %d: two keys convert to the same JSON key, such as 1 and \"1\"", index)
		return d, true
	}
	// kubectl applies each item of a list, which checks of the list itself
	// would never see.
	if obj.IsList() {
		d.Err = fmt.Errorf("document %d: list objects are not supported; put each object in its own document", index)
		return d, true
	}
	d.JSON, d.Object = j, obj
	gvk := obj.GroupVersionKind()
	if gvk.Group != v1alpha1.GroupVersion.Group {
		return d, true
	}
	if gvk.Version != v1alpha1.GroupVersion.Version {
		d.Err = fmt.Errorf("document %d: unsupported apiVersion %q", index, obj.GetAPIVersion())
		return d, true
	}
	p := v1alpha1.NewPolicyObject(gvk.Kind)
	if p == nil {
		d.Err = fmt.Errorf("document %d: unknown kind %q in %s", index, gvk.Kind, v1alpha1.GroupVersion.Group)
		return d, true
	}
	// encoding/json matches keys to fields without regard to case, so a
	// "Spec" or "metadata.Namespace" key would reach the typed policy while
	// Object and the API server ignore it. sigs.k8s.io/json matches
	// case-sensitively and reports such keys as unknown fields.
	strict, err := sigsjson.UnmarshalStrict(j, p, sigsjson.DisallowDuplicateFields, sigsjson.DisallowUnknownFields)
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
		d.Err = fmt.Errorf("document %d: %w", index, err)
		return d, true
	}
	d.Policy = p
	return d, true
}

// countObjects counts the non-null objects that kubectl's decoder reads from
// s, up to the first decoding error.
func countObjects(s string) int {
	dec := utilyaml.NewYAMLOrJSONDecoder(strings.NewReader(s), 4096)
	n := 0
	for {
		var v any
		if dec.Decode(&v) != nil {
			return n
		}
		if v != nil {
			n++
		}
	}
}

// entries counts the map entries in v, nested ones included.
func entries(v any) int {
	n := 0
	switch v := v.(type) {
	case map[any]any:
		for _, e := range v {
			n += 1 + entries(e)
		}
	case map[string]any:
		for _, e := range v {
			n += 1 + entries(e)
		}
	case []any:
		for _, e := range v {
			n += entries(e)
		}
	}
	return n
}

// ReadFile reads and parses one regular file of at most MaxFileBytes.
// Symlinks to regular files are followed. FIFOs and devices can report a
// small size and then never end, so they are refused, as are directories.
func ReadFile(path string) ([]Document, error) {
	// Stat before opening: opening a FIFO blocks until a writer appears.
	before, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	if before.Size() > MaxFileBytes {
		return nil, fmt.Errorf("%s: file is larger than %d bytes", path, MaxFileBytes)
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
	// The read is capped too, so a file that grows after Stat cannot pass.
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("%s: file is larger than %d bytes", path, MaxFileBytes)
	}
	return Parse(path, data), nil
}

// ReadPaths reads files and directories. Directories are walked recursively
// for *.yaml, *.yml and *.json files. Files are read in lexical path order.
func ReadPaths(paths []string) ([]Document, error) {
	var files []string
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			files = append(files, p)
			continue
		}
		// WalkDir lstats its root, so a symlinked directory would be walked
		// as a lone symlink and yield nothing. A trailing separator makes the
		// root resolve through the symlink; the paths found stay under p.
		err = filepath.WalkDir(p+string(filepath.Separator), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			switch strings.ToLower(filepath.Ext(path)) {
			case ".yaml", ".yml", ".json":
				if !d.IsDir() {
					files = append(files, path)
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	slices.Sort(files)
	files = slices.Compact(files)
	var docs []Document
	for _, f := range files {
		ds, err := ReadFile(f)
		if err != nil {
			return nil, err
		}
		docs = append(docs, ds...)
	}
	return docs, nil
}
