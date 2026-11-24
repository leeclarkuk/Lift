package ingest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"sigs.k8s.io/yaml"
)

// Helm and Kustomize input is rendered by their own command-line tools,
// which users of either already have, rather than by embedding their
// libraries: they would multiply Lift's size and dependencies.

// HelmOptions render one chart with `helm template`.
type HelmOptions struct {
	// Chart is a chart directory, packaged chart, or repo/chart reference.
	Chart     string
	Release   string   // default "lift"
	Namespace string   // default "default"
	Values    []string // values files (-f)
	Set       []string // --set overrides
	// Binary is the helm executable; default "helm" on PATH.
	Binary string
}

// KustomizeOptions render one kustomization with `kustomize build`, or
// `kubectl kustomize` when kustomize is not installed.
type KustomizeOptions struct {
	Dir string
	// Binary is the kustomize executable; default "kustomize", falling
	// back to "kubectl kustomize".
	Binary string
}

// run executes a renderer and returns its stdout, or an error carrying the
// end of its stderr.
func run(ctx context.Context, name string, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		shown := filepath.Base(name) + " " + strings.Join(redactSets(args), " ")
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 2000 {
			cut := len(msg) - 2000
			for cut < len(msg) && !utf8.RuneStart(msg[cut]) {
				cut++
			}
			msg = "…" + msg[cut:]
		}
		if msg != "" {
			return nil, fmt.Errorf("%s: %w: %s", shown, err, msg)
		}
		return nil, fmt.Errorf("%s: %w", shown, err)
	}
	return stdout.Bytes(), nil
}

// redactSets hides --set values, which often hold secrets, from error
// messages.
func redactSets(args []string) []string {
	out := append([]string(nil), args...)
	for i := 1; i < len(out); i++ {
		if out[i-1] == "--set" {
			out[i] = "…"
		}
	}
	return out
}

func (o HelmOptions) namespace() string {
	if o.Namespace == "" {
		return "default"
	}
	return o.Namespace
}

func (o HelmOptions) args() []string {
	release := o.Release
	if release == "" {
		release = "lift"
	}
	args := []string{"template", release, o.Chart, "--namespace", o.namespace()}
	for _, v := range o.Values {
		args = append(args, "--values", v)
	}
	for _, s := range o.Set {
		args = append(args, "--set", s)
	}
	return args
}

// AddHelm renders the chart and adds its objects. Objects from a local
// chart directory are located at the template file helm names in its
// "# Source:" comments (without a line: it is a template).
func (b *Builder) AddHelm(ctx context.Context, o HelmOptions) error {
	bin := o.Binary
	if bin == "" {
		bin = "helm"
	}
	if _, err := exec.LookPath(bin); err != nil {
		return fmt.Errorf("--helm needs the helm command: %w", err)
	}
	out, err := run(ctx, bin, o.args()...)
	if err != nil {
		return err
	}
	var resolve func([]string, map[string]any) string
	if info, err := os.Stat(o.Chart); err == nil && info.IsDir() {
		resolve = func(lines []string, _ map[string]any) string { return helmSource(o.Chart, lines) }
	}
	// Objects with no namespace go in the release namespace, as helm
	// install would put them; other inputs keep the builder's default.
	saved := b.opts.DefaultNamespace
	b.opts.DefaultNamespace = o.namespace()
	defer func() { b.opts.DefaultNamespace = saved }()
	return b.addRendered(bytes.NewReader(out), "helm:"+o.Chart, resolve)
}

// helmSource maps "# Source: CHART/templates/x.yaml" (or a subchart's
// "CHART/charts/SUB/templates/x.yaml") to the file in the chart directory.
func helmSource(chartDir string, lines []string) string {
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		src, ok := strings.CutPrefix(t, "# Source: ")
		if !ok {
			return ""
		}
		_, rel, ok := strings.Cut(src, "/")
		if !ok {
			return ""
		}
		file := filepath.Join(chartDir, filepath.FromSlash(rel))
		if _, err := os.Stat(file); err != nil {
			return "" // e.g. a packaged subchart
		}
		return file
	}
	return ""
}

// AddKustomize builds the kustomization and adds its objects. Objects are
// located at their origin file when the kustomization records origins
// (buildMetadata: [originAnnotations]).
func (b *Builder) AddKustomize(ctx context.Context, o KustomizeOptions) error {
	var out []byte
	var err error
	switch {
	case o.Binary != "":
		out, err = run(ctx, o.Binary, "build", o.Dir)
	default:
		if _, lerr := exec.LookPath("kustomize"); lerr == nil {
			out, err = run(ctx, "kustomize", "build", o.Dir)
		} else if _, lerr := exec.LookPath("kubectl"); lerr == nil {
			out, err = run(ctx, "kubectl", "kustomize", o.Dir)
		} else {
			return errors.New("--kustomize needs the kustomize or kubectl command on PATH")
		}
	}
	if err != nil {
		return err
	}
	return b.addRendered(bytes.NewReader(out), "kustomize:"+o.Dir, func(_ []string, obj map[string]any) string {
		return kustomizeSource(o.Dir, obj)
	})
}

// originAnnotation is set by kustomize's originAnnotations build option.
const originAnnotation = "config.kubernetes.io/origin"

// kustomizeSource reads the origin annotation's path, relative to the
// kustomization directory, when it names a local file.
func kustomizeSource(dir string, obj map[string]any) string {
	meta, _ := obj["metadata"].(map[string]any)
	ann, _ := meta["annotations"].(map[string]any)
	raw, _ := ann[originAnnotation].(string)
	if raw == "" {
		return ""
	}
	var origin struct {
		Path    string `json:"path"`
		RepoURL string `json:"repo"`
	}
	if yaml.Unmarshal([]byte(raw), &origin) != nil || origin.Path == "" || origin.RepoURL != "" {
		return ""
	}
	file := filepath.Join(dir, filepath.FromSlash(origin.Path))
	if _, err := os.Stat(file); err != nil {
		return ""
	}
	return file
}

// addRendered adds rendered manifests. resolve, when set, names each
// document's source file (empty for none); rendered objects carry no line.
func (b *Builder) addRendered(r *bytes.Reader, origin string, resolve func(lines []string, obj map[string]any) string) error {
	b.resolve = resolve
	defer func() { b.resolve, b.pos = nil, position{item: -1} }()
	return b.AddReader(r, origin)
}
