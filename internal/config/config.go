// Package config loads Lift's project configuration file, .lift.yaml.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"sigs.k8s.io/yaml"

	"github.com/leeclarkuk/Lift/internal/findings"
	"github.com/leeclarkuk/Lift/internal/rules"
)

// DefaultFile is read from the working directory when --config is not given.
const DefaultFile = ".lift.yaml"

// Config tunes a scan.
type Config struct {
	// Rules are extra rule files or directories, relative to the config
	// file. They add rules or override built-in ones by id.
	Rules []string `json:"rules,omitempty"`
	// Disable turns rules off by id.
	Disable []string `json:"disable,omitempty"`
	// Severity overrides rule severities by id.
	Severity map[string]findings.Severity `json:"severity,omitempty"`
	// Params override rule params by id, key by key.
	Params map[string]map[string]any `json:"params,omitempty"`
	// Suppressions silence accepted findings.
	Suppressions []findings.Suppression `json:"suppressions,omitempty"`

	dir string
}

// Load reads a config file. Unknown fields are errors.
func Load(file string) (*Config, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.UnmarshalStrict(raw, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	for _, s := range c.Suppressions {
		if err := s.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
	}
	c.dir = filepath.Dir(file)
	return &c, nil
}

// LoadOrDefault reads file when given; otherwise .lift.yaml in the working
// directory if it exists, else an empty config.
func LoadOrDefault(file string) (*Config, error) {
	if file != "" {
		return Load(file)
	}
	c, err := Load(DefaultFile)
	if errors.Is(err, os.ErrNotExist) {
		return &Config{dir: "."}, nil
	}
	return c, err
}

// RulePaths returns Rules resolved against the config file's directory.
func (c *Config) RulePaths() []string {
	out := make([]string, len(c.Rules))
	for i, p := range c.Rules {
		if filepath.IsAbs(p) {
			out[i] = p
		} else {
			out[i] = filepath.Join(c.dir, p)
		}
	}
	return out
}

// Apply turns the config's disables, severity and param overrides into the
// final rule set. Unknown rule ids are errors, so typos are caught; ids in
// alsoKnown (rules a rule file already disabled) are not.
func (c *Config) Apply(rs []rules.Rule, alsoKnown ...string) ([]rules.Rule, error) {
	known := map[string]bool{}
	for _, r := range rs {
		known[r.ID] = true
	}
	for _, id := range alsoKnown {
		known[id] = true
	}
	check := func(what, id string) error {
		if !known[id] {
			return fmt.Errorf("config %s: unknown rule %s", what, id)
		}
		return nil
	}
	disabled := map[string]bool{}
	for _, id := range c.Disable {
		if err := check("disable", id); err != nil {
			return nil, err
		}
		disabled[id] = true
	}
	out := make([]rules.Rule, 0, len(rs))
	for _, r := range rs {
		if disabled[r.ID] {
			continue
		}
		if sev, ok := c.Severity[r.ID]; ok {
			r.Severity = sev
		}
		if over, ok := c.Params[r.ID]; ok {
			merged := map[string]any{}
			for k, v := range r.Params {
				merged[k] = v
			}
			for k, v := range over {
				merged[k] = v
			}
			r.Params = merged
		}
		out = append(out, r)
	}
	for id := range c.Severity {
		if err := check("severity", id); err != nil {
			return nil, err
		}
	}
	for id := range c.Params {
		if err := check("params", id); err != nil {
			return nil, err
		}
	}
	return out, nil
}
