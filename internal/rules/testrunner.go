package rules

import (
	"fmt"
	"sort"
	"strings"

	"github.com/leeclarkuk/Lift/internal/graph"
	"github.com/leeclarkuk/Lift/internal/ingest"
)

// TestResult is the outcome of one inline rule test.
type TestResult struct {
	Rule   string   `json:"rule"`
	Test   string   `json:"test"`
	Passed bool     `json:"passed"`
	Want   []string `json:"want"`
	Got    []string `json:"got"`
	Error  string   `json:"error,omitempty"`
}

// findingKey renders a finding as a test expectation: TARGET or
// TARGET@NAMESPACE.
func findingKey(target, namespace string) string {
	if namespace == "" {
		return target
	}
	return target + "@" + namespace
}

// RunTests runs every inline test of the given rules. Each test evaluates
// only its own rule, against only its own manifests.
func RunTests(rs []Rule) ([]TestResult, error) {
	var out []TestResult
	for _, r := range rs {
		if len(r.Tests) == 0 {
			continue
		}
		e, err := Compile([]Rule{r})
		if err != nil {
			return nil, err
		}
		for i, t := range r.Tests {
			name := t.Name
			if name == "" {
				name = fmt.Sprintf("test %d", i+1)
			}
			res := TestResult{Rule: r.ID, Test: name, Want: append([]string{}, t.Expect...), Got: []string{}}
			sort.Strings(res.Want)

			b := ingest.NewBuilder(ingest.Options{})
			if err := b.AddReader(strings.NewReader(t.Manifests), r.ID+": "+name); err != nil {
				res.Error = err.Error()
				out = append(out, res)
				continue
			}
			fs, err := e.Evaluate(graph.Build(b.Snapshot()))
			if err != nil {
				res.Error = err.Error()
				out = append(out, res)
				continue
			}
			for _, f := range fs {
				res.Got = append(res.Got, findingKey(f.Target, f.Namespace))
			}
			sort.Strings(res.Got)
			res.Passed = strings.Join(res.Got, "\n") == strings.Join(res.Want, "\n")
			out = append(out, res)
		}
	}
	return out, nil
}
