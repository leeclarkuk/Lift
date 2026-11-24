// Package metrics exposes Lift's findings and its own health to Prometheus.
package metrics

import (
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/leeclarkuk/Lift/internal/findings"
	"github.com/leeclarkuk/Lift/internal/history"
	"github.com/leeclarkuk/Lift/internal/version"
)

// Metrics holds Lift's collectors, in a registry of its own.
type Metrics struct {
	reg *prometheus.Registry

	findings     *findingsCollector
	changes      *prometheus.CounterVec
	analyses     *prometheus.CounterVec
	duration     prometheus.Histogram
	lastSuccess  prometheus.Gauge
	watchEvents  *prometheus.CounterVec
	watchErrors  *prometheus.CounterVec
	notification *prometheus.CounterVec
}

// New registers Lift's metrics, with Go and process metrics.
func New() *Metrics {
	m := &Metrics{reg: prometheus.NewRegistry()}
	m.findings = newFindingsCollector()
	m.changes = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "lift_finding_changes_total", Help: "Findings that appeared (change=new) or went away (change=resolved) between analyses.",
	}, []string{"change", "severity"})
	m.analyses = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "lift_analyses_total", Help: "Analyses run, by result (success or failure).",
	}, []string{"result"})
	m.duration = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name: "lift_analysis_duration_seconds", Help: "How long an analysis took, reading the input included.",
		Buckets: []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120},
	})
	m.lastSuccess = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "lift_analysis_last_success_timestamp_seconds", Help: "When the latest successful analysis finished, as a Unix time.",
	})
	m.watchEvents = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "lift_watch_events_total", Help: "Changes seen while watching the cluster, by resource.",
	}, []string{"resource"})
	m.watchErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "lift_watch_errors_total", Help: "Watches of the cluster that dropped with an error, by resource.",
	}, []string{"resource"})
	m.notification = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "lift_notifications_total", Help: "Notifications delivered, by notifier and result (success or failure).",
	}, []string{"notifier", "result"})
	info := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "lift_build_info", Help: "Always 1; labelled with Lift's version.",
		ConstLabels: prometheus.Labels{"version": version.Version},
	})
	info.Set(1)
	m.reg.MustRegister(m.findings, m.changes, m.analyses, m.duration, m.lastSuccess,
		m.watchEvents, m.watchErrors, m.notification, info,
		collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	// Start the counters at zero, so that rate() and alerts see them
	// before the first increment.
	for _, r := range []string{"success", "failure"} {
		m.analyses.WithLabelValues(r)
	}
	return m
}

// Handler serves the metrics.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{Registry: m.reg})
}

// Analysed records a successful analysis and what changed since the one
// before.
func (m *Metrics) Analysed(fs []findings.Finding, change history.Change, at time.Time, took time.Duration) {
	m.findings.set(fs)
	for _, b := range change.New {
		m.changes.WithLabelValues("new", b.Severity.String()).Inc()
	}
	for _, b := range change.Resolved {
		m.changes.WithLabelValues("resolved", b.Severity.String()).Inc()
	}
	m.analyses.WithLabelValues("success").Inc()
	m.duration.Observe(took.Seconds())
	m.lastSuccess.Set(float64(at.Unix()))
}

// Failed records a failed analysis.
func (m *Metrics) Failed(took time.Duration) {
	m.analyses.WithLabelValues("failure").Inc()
	m.duration.Observe(took.Seconds())
}

// WatchEvent counts a change seen in the cluster.
func (m *Metrics) WatchEvent(resource string) { m.watchEvents.WithLabelValues(resource).Inc() }

// WatchError counts a dropped watch.
func (m *Metrics) WatchError(resource string) { m.watchErrors.WithLabelValues(resource).Inc() }

// Notification counts a delivery.
func (m *Metrics) Notification(notifier string, err error) {
	result := "success"
	if err != nil {
		result = "failure"
	}
	m.notification.WithLabelValues(notifier, result).Inc()
}

// findingsCollector serves the latest analysis's finding counts. They are
// swapped whole, so a scrape sees one analysis or the next, never a mix,
// and rules that no longer match drop out.
type findingsCollector struct {
	active, suppressed *prometheus.Desc

	mu   sync.Mutex
	byRS map[[2]string]int // by rule and severity
	supp map[string]int    // by rule
}

func newFindingsCollector() *findingsCollector {
	return &findingsCollector{
		active: prometheus.NewDesc("lift_findings",
			"Findings of the latest analysis that are not suppressed, by rule and severity.", []string{"rule", "severity"}, nil),
		suppressed: prometheus.NewDesc("lift_findings_suppressed",
			"Suppressed findings of the latest analysis, by rule.", []string{"rule"}, nil),
		byRS: map[[2]string]int{}, supp: map[string]int{},
	}
}

func (c *findingsCollector) set(fs []findings.Finding) {
	byRS, supp := map[[2]string]int{}, map[string]int{}
	for _, f := range fs {
		if f.Suppressed != nil {
			supp[f.RuleID]++
			continue
		}
		byRS[[2]string{f.RuleID, f.Severity.String()}]++
	}
	c.mu.Lock()
	c.byRS, c.supp = byRS, supp
	c.mu.Unlock()
}

func (c *findingsCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.active
	ch <- c.suppressed
}

func (c *findingsCollector) Collect(ch chan<- prometheus.Metric) {
	c.mu.Lock()
	byRS, supp := c.byRS, c.supp
	c.mu.Unlock()
	for k, n := range byRS {
		ch <- prometheus.MustNewConstMetric(c.active, prometheus.GaugeValue, float64(n), k[0], k[1])
	}
	for rule, n := range supp {
		ch <- prometheus.MustNewConstMetric(c.suppressed, prometheus.GaugeValue, float64(n), rule)
	}
}
