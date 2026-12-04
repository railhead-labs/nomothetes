// Package manifest reads policy files: multi-document YAML or JSON holding
// ManagedPolicy and ClusterManagedPolicy objects, and any other objects.
// lint, check, plan, wrap and gitops all read files through it.
package manifest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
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
	start, index := 1, 0
	flush := func() {
		if d, ok := decode(path, index, start, cur); ok {
			docs = append(docs, d)
		}
		index++
	}
	for i, l := range lines {
		if separatorRE.MatchString(strings.TrimRight(l, "\r\n")) {
			if i > 0 {
				flush()
			}
			cur, start = nil, i+2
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
	j, err := yaml.YAMLToJSONStrict([]byte(strings.Join(lines, "")))
	if err != nil {
		d.Err = fmt.Errorf("document %d: %w", index, err)
		return d, true
	}
	obj := &unstructured.Unstructured{}
	if err := obj.UnmarshalJSON(j); err != nil {
		d.Err = fmt.Errorf("document %d: %w", index, err)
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
	dec := json.NewDecoder(bytes.NewReader(j))
	dec.DisallowUnknownFields()
	if err := dec.Decode(p); err != nil {
		d.Err = fmt.Errorf("document %d: %w", index, err)
		return d, true
	}
	d.Policy = p
	return d, true
}

// ReadFile reads and parses one file of at most MaxFileBytes.
func ReadFile(path string) ([]Document, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > MaxFileBytes {
		return nil, fmt.Errorf("%s: file is larger than %d bytes", path, MaxFileBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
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
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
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
