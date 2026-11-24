package ingest

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/leeclarkuk/Lift/internal/model"
)

// manifestExts are the file extensions read when walking a directory.
var manifestExts = map[string]bool{".yaml": true, ".yml": true, ".json": true}

// inputFile is one file to read. walked is true when it was found by walking
// a directory rather than named explicitly.
type inputFile struct {
	path   string
	walked bool
}

// LoadFiles reads Kubernetes manifests from the given paths and builds a
// snapshot. Each path may be a file, a directory or "-" for stdin. Files may
// hold multiple YAML documents, JSON, or List objects such as
// `kubectl get -o yaml` output.
//
// Directories are walked recursively for .yaml/.yml/.json files, skipping
// hidden files and directories. Symlinks to files are followed; symlinks to
// directories and broken symlinks are skipped with a warning. A file found
// this way that is not a Kubernetes manifest (a Helm values file, CI config)
// is skipped with a warning; a file named explicitly must parse. A directory
// with no manifests is an error.
func LoadFiles(paths []string, opts Options) (*model.Snapshot, error) {
	if len(paths) == 0 {
		return nil, errors.New("no input paths given")
	}
	b := NewBuilder(opts)
	if err := b.AddPaths(paths); err != nil {
		return nil, err
	}
	return b.Snapshot(), nil
}

// AddPaths adds the manifests at the given paths, as LoadFiles describes.
func (b *Builder) AddPaths(paths []string) error {
	read := map[string]bool{} // files already read, by resolved absolute path
	for _, p := range paths {
		if p == "-" {
			if err := b.AddReader(os.Stdin, "<stdin>"); err != nil {
				return err
			}
			continue
		}
		files, err := b.expand(p)
		if err != nil {
			return err
		}
		for _, f := range files {
			// Overlapping inputs (a directory and a file inside it) would
			// otherwise look like conflicting redefinitions.
			id := f.path
			if abs, err := filepath.Abs(id); err == nil {
				id = abs
			}
			if resolved, err := filepath.EvalSymlinks(id); err == nil {
				id = resolved
			}
			if read[id] {
				continue
			}
			read[id] = true
			if err := b.addFile(f); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *Builder) expand(p string) ([]inputFile, error) {
	info, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []inputFile{{path: p}}, nil
	}
	// WalkDir does not follow a symlinked root, so resolve it first.
	root, err := filepath.EvalSymlinks(p)
	if err != nil {
		return nil, err
	}
	var files []inputFile
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path != root && strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() || !manifestExts[strings.ToLower(filepath.Ext(path))] {
			return nil
		}
		// Report paths as the user wrote them, not the resolved target.
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		display := filepath.Join(p, rel)
		if d.Type()&fs.ModeSymlink != 0 {
			target, err := os.Stat(path)
			switch {
			case err != nil:
				b.warnf("%s: skipping broken symlink", display)
				return nil
			case target.IsDir():
				b.warnf("%s: skipping symlink to a directory (not followed)", display)
				return nil
			case !target.Mode().IsRegular():
				b.warnf("%s: skipping symlink to a non-regular file", display)
				return nil
			}
		} else if !d.Type().IsRegular() {
			return nil // sockets, pipes, devices
		}
		files = append(files, inputFile{path: display, walked: true})
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%s: no .yaml, .yml or .json files found", p)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	return files, nil
}

func (b *Builder) addFile(f inputFile) error {
	fh, err := os.Open(f.path)
	if err != nil {
		return err
	}
	defer fh.Close()
	b.pos.file = f.path
	err = b.AddReader(fh, f.path)
	b.pos = position{item: -1}
	if err != nil && f.walked {
		b.warnf("skipping the rest of %s: not a Kubernetes manifest (%v)", f.path, err)
		return nil
	}
	return err
}

// AddReader decodes every YAML or JSON document in r and adds it.
// Documents are split on "---" and each is parsed as YAML, which also
// accepts JSON and YAML flow mappings such as {kind: List, items: []}.
func (b *Builder) AddReader(r io.Reader, origin string) error {
	doc := 0
	return splitDocuments(r, origin, func(lines []string, start int) error {
		doc++
		raw := []byte(strings.Join(lines, ""))
		var obj map[string]any
		if err := yaml.Unmarshal(raw, &obj); err != nil {
			return fmt.Errorf("%s: document %d: %w", origin, doc, err)
		}
		b.pos.start, b.pos.first, b.pos.raw, b.pos.items, b.pos.item = start, firstContentLine(lines, start), raw, nil, -1
		if b.resolve != nil {
			b.pos.file, b.pos.lineless = b.resolve(lines, obj), true
		}
		return b.AddObject(obj, origin)
	})
}

// splitDocuments calls fn with the lines (newlines kept) of each YAML
// document in r and the 1-based line number of its first line. Documents
// are separated, as by the Kubernetes YAML reader, by lines that start with
// "---" followed only by whitespace or a comment; "---" followed by anything
// else is an error, as it is there. Empty documents are skipped.
func splitDocuments(r io.Reader, origin string, fn func(lines []string, start int) error) error {
	br := bufio.NewReader(r)
	var lines []string
	start, n := 1, 0
	flush := func() error {
		defer func() { lines = nil }()
		if len(lines) == 0 {
			return nil
		}
		return fn(lines, start)
	}
	for {
		line, err := br.ReadString('\n')
		if line != "" {
			n++
			if rest, ok := strings.CutPrefix(line, "---"); ok {
				if t := strings.TrimSpace(rest); t != "" && !strings.HasPrefix(t, "#") {
					return fmt.Errorf("%s: line %d: only a comment may follow the document separator ---", origin, n)
				}
				if ferr := flush(); ferr != nil {
					return ferr
				}
				start = n + 1
			} else {
				lines = append(lines, line)
			}
		}
		if errors.Is(err, io.EOF) {
			return flush()
		}
		if err != nil {
			return err
		}
	}
}

// firstContentLine returns the line number of the first line that is not
// blank or a comment, or start if there is none.
func firstContentLine(lines []string, start int) int {
	for i, l := range lines {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			return start + i
		}
	}
	return start
}
