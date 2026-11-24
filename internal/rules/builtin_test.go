package rules

import (
	"strings"
	"testing"
)

// TestBuiltinRules runs every built-in rule's inline tests.
func TestBuiltinRules(t *testing.T) {
	rs, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) < 25 {
		t.Errorf("built-in pack has %d rules, expected at least 25", len(rs))
	}
	results, err := RunTests(rs)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d rules, %d inline tests", len(rs), len(results))
	tested := map[string]bool{}
	for _, r := range results {
		tested[r.Rule] = true
		if r.Error != "" {
			t.Errorf("%s / %s: %s", r.Rule, r.Test, r.Error)
			continue
		}
		if !r.Passed {
			t.Errorf("%s / %s:\n  want %s\n  got  %s", r.Rule, r.Test, strings.Join(r.Want, ", "), strings.Join(r.Got, ", "))
		}
	}
	for _, r := range rs {
		if !tested[r.ID] {
			t.Errorf("built-in rule %s has no inline tests", r.ID)
		}
	}
}
