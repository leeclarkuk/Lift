package ingest

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	k8syaml "k8s.io/apimachinery/pkg/util/yaml"

	"github.com/leeclarkuk/Lift/internal/model"
)

// manifestExts are the file extensions read when walking a directory.
var manifestExts = map[string]bool{".yaml": true, ".yml": true, ".json": true}

// LoadFiles reads Kubernetes manifests from the given paths and builds a
// snapshot. Each path may be a file, a directory (walked recursively for
// .yaml/.yml/.json, skipping hidden directories; symlinks inside it are not
// followed) or "-" for stdin. A directory with no manifests is an error. Files may
// hold multiple YAML documents, JSON, or List objects such as
// `kubectl get -o yaml` output.
func LoadFiles(paths []string, opts Options) (*model.Snapshot, error) {
	if len(paths) == 0 {
		return nil, errors.New("no input paths given")
	}
	b := NewBuilder(opts)
	read := map[string]bool{} // files already read, by resolved absolute path
	for _, p := range paths {
		if p == "-" {
			if err := b.AddReader(os.Stdin, "<stdin>"); err != nil {
				return nil, err
			}
			continue
		}
		files, err := expand(p)
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			// Overlapping inputs (a directory and a file inside it) would
			// otherwise look like conflicting redefinitions.
			id := f
			if abs, err := filepath.Abs(f); err == nil {
				id = abs
			}
			if resolved, err := filepath.EvalSymlinks(id); err == nil {
				id = resolved
			}
			if read[id] {
				continue
			}
			read[id] = true
			if err := addFile(b, f); err != nil {
				return nil, err
			}
		}
	}
	return b.Snapshot(), nil
}

func expand(p string) ([]string, error) {
	info, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{p}, nil
	}
	// WalkDir does not follow a symlinked root, so resolve it first.
	root, err := filepath.EvalSymlinks(p)
	if err != nil {
		return nil, err
	}
	var files []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if manifestExts[strings.ToLower(filepath.Ext(path))] {
			// Report paths as the user wrote them, not the resolved target.
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			files = append(files, filepath.Join(p, rel))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%s: no .yaml, .yml or .json files found", p)
	}
	sort.Strings(files)
	return files, nil
}

func addFile(b *Builder, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return b.AddReader(f, path)
}

// AddReader decodes every YAML or JSON document in r and adds it.
func (b *Builder) AddReader(r io.Reader, origin string) error {
	dec := k8syaml.NewYAMLOrJSONDecoder(r, 4096)
	for doc := 1; ; doc++ {
		var obj map[string]any
		if err := dec.Decode(&obj); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("%s: document %d: %w", origin, doc, err)
		}
		if err := b.AddObject(obj, origin); err != nil {
			return err
		}
	}
}
