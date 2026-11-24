package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leeclarkuk/Lift/internal/findings"
	"github.com/leeclarkuk/Lift/internal/rules"
)

func write(t *testing.T, body string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "lift.yaml")
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestApply(t *testing.T) {
	c, err := Load(write(t, `
rules: [./policy, /abs/rules.yaml]
disable: [B]
severity: {A: low}
params: {A: {groups: [x], extra: 1}}
`))
	if err != nil {
		t.Fatal(err)
	}
	rs := []rules.Rule{
		{ID: "A", Severity: findings.High, Params: map[string]any{"groups": []any{"y"}, "keep": true}},
		{ID: "B"},
	}
	out, err := c.Apply(rs)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].Severity != findings.Low {
		t.Fatalf("out = %+v", out)
	}
	p := out[0].Params
	if p["keep"] != true || p["extra"] == nil || p["groups"].([]any)[0] != "x" {
		t.Errorf("params = %v", p)
	}
	if rs[0].Params["groups"].([]any)[0] != "y" {
		t.Error("Apply must not modify the input rule's params")
	}
	paths := c.RulePaths()
	if paths[0] != filepath.Join(c.dir, "policy") || paths[1] != "/abs/rules.yaml" {
		t.Errorf("paths = %v", paths)
	}
}

func TestApplyUnknownIDs(t *testing.T) {
	for _, body := range []string{"disable: [Z]", "severity: {Z: low}", "params: {Z: {a: 1}}"} {
		c, err := Load(write(t, body))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Apply([]rules.Rule{{ID: "A"}}); err == nil || !strings.Contains(err.Error(), "unknown rule Z") {
			t.Errorf("%s: err = %v", body, err)
		}
	}
}

func TestLoadErrors(t *testing.T) {
	for _, body := range []string{
		"colour: red",
		"severity: {A: urgent}",
		"suppressions: [{rule: A}]", // no reason
	} {
		if _, err := Load(write(t, body)); err == nil {
			t.Errorf("%q should fail", body)
		}
	}
}

func TestLoadOrDefault(t *testing.T) {
	t.Chdir(t.TempDir())
	c, err := LoadOrDefault("")
	if err != nil || len(c.Rules) != 0 {
		t.Fatalf("no file: %+v, %v", c, err)
	}
	if err := os.WriteFile(DefaultFile, []byte("disable: [A]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err = LoadOrDefault(""); err != nil || len(c.Disable) != 1 {
		t.Errorf(".lift.yaml not read: %+v, %v", c, err)
	}
	if _, err := LoadOrDefault("missing.yaml"); err == nil {
		t.Error("an explicit missing file is an error")
	}
}
