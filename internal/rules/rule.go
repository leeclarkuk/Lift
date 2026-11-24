// Package rules loads Lift's declarative risk rules (YAML with optional CEL
// conditions) and evaluates them against an access graph.
package rules

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/leeclarkuk/Lift/internal/findings"
)

// Targets a rule can evaluate.
const (
	// TargetEffective evaluates every subject's effective access,
	// including access gained by escalation.
	TargetEffective = "effective"
	// TargetDirect is TargetEffective restricted to plain RBAC grants.
	TargetDirect = "direct"
	// TargetRole evaluates the rules each Role and ClusterRole contains.
	TargetRole = "role"
	// TargetBinding evaluates each RoleBinding and ClusterRoleBinding.
	TargetBinding = "binding"
)

// Scopes for subject rules.
const (
	ScopeAny       = "any"       // cluster-wide if held cluster-wide, else per namespace
	ScopeCluster   = "cluster"   // only access held cluster-wide
	ScopeNamespace = "namespace" // only access held in some namespaces, not cluster-wide
)

// MatchSpec describes access a rule looks for. A grant matches when it
// allows any of Verbs on any of APIGroups × Resources (or NonResourceURLs).
type MatchSpec struct {
	Verbs []string `json:"verbs"`
	// APIGroups defaults to the core group [""].
	APIGroups       []string `json:"apiGroups,omitempty"`
	Resources       []string `json:"resources,omitempty"`
	NonResourceURLs []string `json:"nonResourceURLs,omitempty"`
	// AnyName also counts grants limited to specific objects by
	// resourceNames (by default only unrestricted grants count).
	AnyName bool `json:"anyName,omitempty"`
}

// Test is an inline fixture: manifests and the findings the rule must
// produce from them, as "TARGET" or "TARGET@NAMESPACE".
type Test struct {
	Name      string   `json:"name"`
	Manifests string   `json:"manifests"`
	Expect    []string `json:"expect"`
}

// Rule is one risk rule.
type Rule struct {
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	Severity    findings.Severity `json:"severity"`
	Category    string            `json:"category,omitempty"`
	Description string            `json:"description,omitempty"`
	Remediation string            `json:"remediation,omitempty"`
	Target      string            `json:"target,omitempty"`
	Match       []MatchSpec       `json:"match,omitempty"`
	Scope       string            `json:"scope,omitempty"`
	// When is an optional CEL condition that must also hold.
	When string `json:"when,omitempty"`
	// IncludeSystem also evaluates system subjects, Kubernetes default and
	// vendor-managed roles, and default bindings, which are skipped by
	// default.
	IncludeSystem bool `json:"includeSystem,omitempty"`
	// Params are values the When expression reads as params.NAME.
	Params   map[string]any `json:"params,omitempty"`
	Disabled bool           `json:"disabled,omitempty"`
	Tests    []Test         `json:"tests,omitempty"`

	// Source is the file the rule was loaded from.
	Source string `json:"-"`
}

type ruleFile struct {
	Rules []Rule `json:"rules"`
}

var idPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*$`)

// normalize applies defaults.
func (r *Rule) normalize() {
	if r.Target == "" {
		r.Target = TargetEffective
	}
	if r.Scope == "" && (r.Target == TargetEffective || r.Target == TargetDirect) {
		r.Scope = ScopeAny
	}
	for i := range r.Match {
		if len(r.Match[i].APIGroups) == 0 && len(r.Match[i].NonResourceURLs) == 0 {
			r.Match[i].APIGroups = []string{""}
		}
	}
}

// Validate checks the rule's shape (CEL is checked when compiled).
func (r *Rule) Validate() error {
	fail := func(format string, args ...any) error {
		return fmt.Errorf("rule %s: %s", r.ID, fmt.Sprintf(format, args...))
	}
	if !idPattern.MatchString(r.ID) {
		return fmt.Errorf("rule id %q must start with a letter and use letters, digits, '.', '_' or '-'", r.ID)
	}
	if r.Disabled && r.Title == "" {
		return nil // an override that only disables a rule
	}
	if strings.TrimSpace(r.Title) == "" {
		return fail("title is required")
	}
	if r.Severity == 0 {
		return fail("severity is required")
	}
	subject := r.Target == TargetEffective || r.Target == TargetDirect
	switch r.Target {
	case TargetEffective, TargetDirect, TargetRole:
		if len(r.Match) == 0 && r.When == "" {
			return fail("needs match, when, or both")
		}
	case TargetBinding:
		if len(r.Match) > 0 {
			return fail("binding rules use when, not match")
		}
		if r.When == "" {
			return fail("binding rules need when")
		}
	default:
		return fail("unknown target %q (want effective, direct, role or binding)", r.Target)
	}
	if r.Scope != "" && !subject {
		return fail("scope only applies to effective and direct rules")
	}
	switch r.Scope {
	case "", ScopeAny, ScopeCluster, ScopeNamespace:
	default:
		return fail("unknown scope %q (want any, cluster or namespace)", r.Scope)
	}
	for i, m := range r.Match {
		if len(m.Verbs) == 0 {
			return fail("match[%d] needs verbs", i)
		}
		if (len(m.Resources) == 0) == (len(m.NonResourceURLs) == 0) {
			return fail("match[%d] needs exactly one of resources or nonResourceURLs", i)
		}
	}
	for i, t := range r.Tests {
		if strings.TrimSpace(t.Manifests) == "" {
			return fail("tests[%d] has no manifests", i)
		}
	}
	return nil
}

// Parse reads a rule file ({"rules": [...]} in YAML or JSON). Unknown fields
// are errors, so typos in rule files do not silently change behaviour.
func Parse(data []byte, source string) ([]Rule, error) {
	var f ruleFile
	if err := yaml.UnmarshalStrict(data, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	seen := map[string]bool{}
	for i := range f.Rules {
		r := &f.Rules[i]
		r.Source = source
		r.normalize()
		if err := r.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", source, err)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("%s: rule %s defined twice", source, r.ID)
		}
		seen[r.ID] = true
	}
	return f.Rules, nil
}

//go:embed builtin/*.yaml
var builtinFS embed.FS

// Builtin returns Lift's built-in rule pack.
func Builtin() ([]Rule, error) {
	return loadFS(builtinFS, "builtin", "builtin:")
}

func loadFS(fsys fs.FS, dir, prefix string) ([]Rule, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	var out []Rule
	for _, e := range entries {
		data, err := fs.ReadFile(fsys, dir+"/"+e.Name())
		if err != nil {
			return nil, err
		}
		rs, err := Parse(data, prefix+e.Name())
		if err != nil {
			return nil, err
		}
		out = append(out, rs...)
	}
	return out, nil
}

// LoadPaths reads rule files, or every .yaml/.yml/.json file in a directory
// (not recursive), in path order.
func LoadPaths(paths []string) ([]Rule, error) {
	var out []Rule
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		files := []string{p}
		if info.IsDir() {
			files = nil
			entries, err := os.ReadDir(p)
			if err != nil {
				return nil, err
			}
			for _, e := range entries {
				ext := strings.ToLower(filepath.Ext(e.Name()))
				if !e.IsDir() && (ext == ".yaml" || ext == ".yml" || ext == ".json") {
					files = append(files, filepath.Join(p, e.Name()))
				}
			}
			sort.Strings(files)
		}
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			rs, err := Parse(data, f)
			if err != nil {
				return nil, err
			}
			out = append(out, rs...)
		}
	}
	return out, nil
}

// Merge overlays rules onto base by ID: a rule with a known ID replaces the
// earlier one (an entry with only id and disabled: true just disables it),
// and new IDs are appended. Disabled rules are dropped from the result.
func Merge(base []Rule, overlays ...[]Rule) []Rule {
	byID := map[string]int{}
	out := append([]Rule(nil), base...)
	for i, r := range out {
		byID[r.ID] = i
	}
	for _, layer := range overlays {
		for _, r := range layer {
			if i, ok := byID[r.ID]; ok {
				if r.Disabled && r.Title == "" {
					out[i].Disabled = true
					continue
				}
				out[i] = r
				continue
			}
			byID[r.ID] = len(out)
			out = append(out, r)
		}
	}
	enabled := out[:0]
	for _, r := range out {
		if !r.Disabled {
			enabled = append(enabled, r)
		}
	}
	return enabled
}
