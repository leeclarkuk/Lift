// Package analysis runs Lift's rules over a snapshot and assembles the
// report. It is shared by `lift scan` and `lift serve`.
package analysis

import (
	"sort"
	"time"

	"github.com/leeclarkuk/Lift/internal/findings"
	"github.com/leeclarkuk/Lift/internal/graph"
	"github.com/leeclarkuk/Lift/internal/model"
	"github.com/leeclarkuk/Lift/internal/output"
	"github.com/leeclarkuk/Lift/internal/rules"
	"github.com/leeclarkuk/Lift/internal/version"
)

// Result is one analysed snapshot.
type Result struct {
	Snapshot *model.Snapshot
	Graph    *graph.Graph
	Report   *output.Report
	// Rules are the rules that ran, by id.
	Rules []rules.Rule
	// At is when the analysis finished, and Took how long it took,
	// including loading the input when measured by the caller.
	At   time.Time
	Took time.Duration
}

// Run evaluates the engine's rules against the snapshot and applies the
// suppressions. The report is summarised without a baseline.
func Run(snap *model.Snapshot, engine *rules.Engine, sups []findings.Suppression, now time.Time) (*Result, error) {
	g := graph.Build(snap)
	fs, err := engine.Evaluate(g)
	if err != nil {
		return nil, err
	}
	if fs == nil {
		fs = []findings.Finding{} // "findings": [] in JSON, not null
	}
	report := &output.Report{Cluster: snap.Cluster, Findings: fs, Version: version.Version}
	report.Warnings = append(report.Warnings, snap.Warnings...)
	rs := engine.Rules()
	sort.Slice(rs, func(i, j int) bool { return rs[i].ID < rs[j].ID })
	for _, r := range rs {
		report.Rules = append(report.Rules, output.Rule{ID: r.ID, Title: r.Title, Severity: r.Severity,
			Category: r.Category, Description: r.Description, Remediation: r.Remediation})
	}
	report.Warnings = append(report.Warnings, findings.Apply(fs, sups, now)...)
	report.Summarize(nil)
	return &Result{Snapshot: snap, Graph: g, Report: report, Rules: rs, At: now}, nil
}
