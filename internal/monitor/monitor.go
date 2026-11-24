// Package monitor follows the analyses that `lift serve` runs: it records
// each in the history, updates the metrics and notifies about changes.
package monitor

import (
	"log/slog"
	"time"

	"github.com/leeclarkuk/Lift/internal/analysis"
	"github.com/leeclarkuk/Lift/internal/history"
	"github.com/leeclarkuk/Lift/internal/metrics"
	"github.com/leeclarkuk/Lift/internal/notify"
)

// Monitor observes analyses. History is required; Metrics and Notify may
// be nil.
type Monitor struct {
	History *history.Store
	Metrics *metrics.Metrics
	Notify  *notify.Dispatcher
	// Dashboard is the dashboard's URL for notifications, if known.
	Dashboard string
	Log       *slog.Logger
}

// Analysed records a successful analysis. The first one a history sees
// only sets what later ones are compared with, so starting Lift does not
// announce every finding already there.
func (m *Monitor) Analysed(res *analysis.Result) {
	fs := res.Report.Findings
	change, first, err := m.History.Record(res.Snapshot.Cluster, res.At, fs)
	if err != nil {
		m.log().Error("recording history failed", "error", err)
	}
	if m.Metrics != nil {
		m.Metrics.Analysed(fs, change, res.At, res.Took)
	}
	switch {
	case first:
		m.log().Info("first analysis recorded; later ones are compared with it")
	case !change.Empty():
		m.log().Info("findings changed", "new", len(change.New), "resolved", len(change.Resolved))
		if m.Notify != nil {
			m.Notify.Send(notify.Event{Cluster: res.Snapshot.Cluster, At: res.At,
				New: change.New, Resolved: change.Resolved, Dashboard: m.Dashboard})
		}
	}
}

// Failed records a failed analysis.
func (m *Monitor) Failed(_ error, took time.Duration) {
	if m.Metrics != nil {
		m.Metrics.Failed(took)
	}
}

func (m *Monitor) log() *slog.Logger {
	if m.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return m.Log
}
