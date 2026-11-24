package server

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/leeclarkuk/Lift/internal/analysis"
	"github.com/leeclarkuk/Lift/internal/findings"
	"github.com/leeclarkuk/Lift/internal/graph"
	"github.com/leeclarkuk/Lift/internal/history"
	"github.com/leeclarkuk/Lift/internal/model"
	"github.com/leeclarkuk/Lift/internal/output"
	"github.com/leeclarkuk/Lift/internal/rules"
	"github.com/leeclarkuk/Lift/internal/version"
)

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"user": principalFrom(r.Context()), "auth": s.opts.Auth.Info()})
}

// ---- overview ------------------------------------------------------------------

type ruleCount struct {
	ID       string            `json:"id"`
	Title    string            `json:"title"`
	Severity findings.Severity `json:"severity"`
	Count    int               `json:"count"`
}

type targetCount struct {
	Target   string            `json:"target"`
	Severity findings.Severity `json:"severity"` // the worst
	Count    int               `json:"count"`
}

type overview struct {
	Cluster    string         `json:"cluster"`
	Version    string         `json:"version"`
	AnalysedAt time.Time      `json:"analysedAt"`
	TookMS     int64          `json:"tookMs"`
	Summary    output.Summary `json:"summary"`
	Counts     map[string]int `json:"counts"`
	TopRules   []ruleCount    `json:"topRules"`
	TopTargets []targetCount  `json:"topTargets"`
	Warnings   []string       `json:"warnings"`
	LastError  *loadError     `json:"lastError,omitempty"`
	// Follow says how the analysis keeps up with its input.
	Follow Follow `json:"follow"`
}

const topN = 10

func (s *Server) handleOverview(w http.ResponseWriter, _ *http.Request) {
	res := s.result(w)
	if res == nil {
		return
	}
	snap := res.Snapshot
	o := overview{
		Cluster: snap.Cluster, Version: version.Version, AnalysedAt: res.At, TookMS: res.Took.Milliseconds(),
		Summary: res.Report.Summary, Warnings: nonNilStrings(res.Report.Warnings), LastError: s.lastErr.Load(),
		Counts: map[string]int{
			"subjects": len(res.Graph.Identities()), "roles": len(snap.Roles), "bindings": len(snap.Bindings),
			"serviceAccounts": len(snap.ServiceAccounts), "workloads": len(snap.Workloads),
			"namespaces": len(res.Graph.Namespaces()), "rules": len(res.Rules),
		},
		TopRules: []ruleCount{}, TopTargets: []targetCount{}, Follow: s.follow(),
	}
	byRule, byTarget := map[string]*ruleCount{}, map[string]*targetCount{}
	for _, f := range res.Report.Findings {
		if f.Suppressed != nil {
			continue
		}
		rc := byRule[f.RuleID]
		if rc == nil {
			rc = &ruleCount{ID: f.RuleID, Title: f.Title, Severity: f.Severity}
			byRule[f.RuleID] = rc
		}
		rc.Count++
		tc := byTarget[f.Target]
		if tc == nil {
			tc = &targetCount{Target: f.Target}
			byTarget[f.Target] = tc
		}
		tc.Count++
		tc.Severity = max(tc.Severity, f.Severity)
	}
	for _, rc := range byRule {
		o.TopRules = append(o.TopRules, *rc)
	}
	sort.Slice(o.TopRules, func(i, j int) bool {
		a, b := o.TopRules[i], o.TopRules[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.ID < b.ID
	})
	for _, tc := range byTarget {
		o.TopTargets = append(o.TopTargets, *tc)
	}
	sort.Slice(o.TopTargets, func(i, j int) bool {
		a, b := o.TopTargets[i], o.TopTargets[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.Target < b.Target
	})
	o.TopRules = o.TopRules[:min(len(o.TopRules), topN)]
	o.TopTargets = o.TopTargets[:min(len(o.TopTargets), topN)]
	writeJSON(w, http.StatusOK, o)
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ---- findings ------------------------------------------------------------------

const (
	defaultLimit = 1000
	maxLimit     = 5000
)

// paging reads limit and offset.
func paging(r *http.Request) (limit, offset int, ok bool) {
	limit, offset = defaultLimit, 0
	if v := trimmed(r, "limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return 0, 0, false
		}
		limit = min(n, maxLimit)
	}
	if v := trimmed(r, "offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return 0, 0, false
		}
		offset = n
	}
	return limit, offset, true
}

func page[T any](items []T, limit, offset int) []T {
	if offset >= len(items) {
		return []T{}
	}
	return items[offset:min(len(items), offset+limit)]
}

// handleFindings lists findings, worst first. Filters: severity (at
// least), rule, target, namespace, q (text in rule, title, target or
// paths), suppressed (exclude, include or only; default exclude).
func (s *Server) handleFindings(w http.ResponseWriter, r *http.Request) {
	res := s.result(w)
	if res == nil {
		return
	}
	var minSev findings.Severity
	if v := trimmed(r, "severity"); v != "" {
		var err error
		if minSev, err = findings.ParseSeverity(v); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	suppressed := trimmed(r, "suppressed")
	switch suppressed {
	case "":
		suppressed = "exclude"
	case "exclude", "include", "only":
	default:
		writeError(w, http.StatusBadRequest, "suppressed: want exclude, include or only")
		return
	}
	limit, offset, ok := paging(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "limit and offset must be non-negative numbers")
		return
	}
	rule, target, ns, q := trimmed(r, "rule"), trimmed(r, "target"), trimmed(r, "namespace"), strings.ToLower(trimmed(r, "q"))
	out := []findings.Finding{}
	for _, f := range res.Report.Findings {
		switch {
		case f.Severity < minSev,
			rule != "" && f.RuleID != rule,
			target != "" && f.Target != target,
			ns != "" && f.Namespace != ns,
			suppressed == "exclude" && f.Suppressed != nil,
			suppressed == "only" && f.Suppressed == nil,
			q != "" && !findingMentions(f, q):
			continue
		}
		out = append(out, f)
	}
	writeJSON(w, http.StatusOK, map[string]any{"total": len(out), "findings": page(out, limit, offset)})
}

func findingMentions(f findings.Finding, q string) bool {
	for _, s := range append([]string{f.RuleID, f.Title, f.Target, f.Namespace}, f.Paths...) {
		if strings.Contains(strings.ToLower(s), q) {
			return true
		}
	}
	return false
}

// findingsFor returns the unsuppressed findings about a target.
func findingsFor(res *analysis.Result, target string) []findings.Finding {
	out := []findings.Finding{}
	for _, f := range res.Report.Findings {
		if f.Target == target && f.Suppressed == nil {
			out = append(out, f)
		}
	}
	return out
}

// worst returns, per target, the number of unsuppressed findings and the
// worst severity.
func worst(res *analysis.Result) map[string]targetCount {
	m := map[string]targetCount{}
	for _, f := range res.Report.Findings {
		if f.Suppressed != nil {
			continue
		}
		tc := m[f.Target]
		tc.Target = f.Target
		tc.Count++
		tc.Severity = max(tc.Severity, f.Severity)
		m[f.Target] = tc
	}
	return m
}

// ---- subjects ------------------------------------------------------------------

type subjectSummary struct {
	Subject   model.SubjectRef   `json:"subject"`
	Key       string             `json:"key"`
	System    bool               `json:"system"`
	Bindings  int                `json:"bindings"`
	Workloads int                `json:"workloads"`
	Findings  int                `json:"findings"`
	Severity  *findings.Severity `json:"severity,omitempty"` // worst finding
}

// handleSubjects lists every known subject. Filters: kind (User, Group,
// ServiceAccount), q (text in the name), system (include system subjects;
// default false).
func (s *Server) handleSubjects(w http.ResponseWriter, r *http.Request) {
	res := s.result(w)
	if res == nil {
		return
	}
	kind, q, system := trimmed(r, "kind"), strings.ToLower(trimmed(r, "q")), trimmed(r, "system") == "true"
	ws := worst(res)
	out := []subjectSummary{}
	for _, id := range res.Graph.Identities() {
		key := id.String()
		sys := rules.IsSystemSubject(id)
		if (kind != "" && !strings.EqualFold(kind, id.Kind)) || (q != "" && !strings.Contains(strings.ToLower(key), q)) ||
			(sys && !system) {
			continue
		}
		ss := subjectSummary{Subject: id, Key: key, System: sys, Bindings: len(res.Graph.BindingsFor(id)),
			Workloads: len(res.Graph.WorkloadsFor(id))}
		if tc, ok := ws[key]; ok {
			sev := tc.Severity
			ss.Findings, ss.Severity = tc.Count, &sev
		}
		out = append(out, ss)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.Severity == nil) != (b.Severity == nil) {
			return a.Severity != nil
		}
		if a.Severity != nil && *a.Severity != *b.Severity {
			return *a.Severity > *b.Severity
		}
		return a.Key < b.Key
	})
	writeJSON(w, http.StatusOK, out)
}

type bindingRef struct {
	Key       string             `json:"key"`
	Role      string             `json:"role"`
	Namespace string             `json:"namespace,omitempty"`
	Source    *model.Source      `json:"source,omitempty"`
	Subjects  []model.SubjectRef `json:"subjects,omitempty"`
}

func bindingRefs(g *graph.Graph, bs []*model.Binding, withSubjects bool) []bindingRef {
	out := []bindingRef{}
	for _, b := range bs {
		br := bindingRef{Key: b.Key(), Role: g.RoleRefKey(b), Namespace: b.Namespace, Source: b.Source}
		if withSubjects {
			br.Subjects = b.Subjects
		}
		out = append(out, br)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func subjectParam(w http.ResponseWriter, r *http.Request) (model.SubjectRef, bool) {
	ref, err := graph.ParseSubject(trimmed(r, "subject"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return model.SubjectRef{}, false
	}
	return ref, true
}

// handleSubject explains one subject: what it can do and become, how,
// what runs as it and what was found about it.
func (s *Server) handleSubject(w http.ResponseWriter, r *http.Request) {
	res := s.result(w)
	if res == nil {
		return
	}
	ref, ok := subjectParam(w, r)
	if !ok {
		return
	}
	known := false
	for _, id := range res.Graph.Identities() {
		if id == ref {
			known = true
			break
		}
	}
	e := res.Graph.Effective(ref)
	workloads := res.Graph.WorkloadsFor(ref)
	if workloads == nil {
		workloads = []model.Workload{}
	}
	reaches := e.Reaches
	if reaches == nil {
		reaches = []graph.Reach{}
	}
	grants := e.Grants
	if grants == nil {
		grants = []graph.Grant{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"subject": ref, "key": ref.String(), "known": known, "system": rules.IsSystemSubject(ref),
		"bindings":  bindingRefs(res.Graph, res.Graph.BindingsFor(ref), false),
		"workloads": workloads, "grants": grants, "reaches": reaches,
		"findings": findingsFor(res, ref.String()),
	})
}

// ---- roles ---------------------------------------------------------------------

type roleSummary struct {
	Key        string             `json:"key"`
	Kind       string             `json:"kind"`
	Name       string             `json:"name"`
	Namespace  string             `json:"namespace,omitempty"`
	Rules      int                `json:"rules"`
	Bindings   int                `json:"bindings"`
	Aggregates bool               `json:"aggregates"`
	Aggregated bool               `json:"aggregated"`
	Default    bool               `json:"default"`
	Vendor     bool               `json:"vendor"`
	Findings   int                `json:"findings"`
	Severity   *findings.Severity `json:"severity,omitempty"`
}

// handleRoles lists roles. Filters: q (text in the key), system (include
// Kubernetes default and vendor roles; default false).
func (s *Server) handleRoles(w http.ResponseWriter, r *http.Request) {
	res := s.result(w)
	if res == nil {
		return
	}
	q, system := strings.ToLower(trimmed(r, "q")), trimmed(r, "system") == "true"
	ws := worst(res)
	out := []roleSummary{}
	for i := range res.Snapshot.Roles {
		ro := &res.Snapshot.Roles[i]
		key := ro.Key()
		def, vendor := rules.IsDefaultRole(ro), rules.IsVendorManaged(ro.Name, ro.Labels)
		if (q != "" && !strings.Contains(strings.ToLower(key), q)) || ((def || vendor) && !system) {
			continue
		}
		rs := roleSummary{Key: key, Kind: ro.Kind, Name: ro.Name, Namespace: ro.Namespace,
			Rules: len(res.Graph.RoleRules(key)), Bindings: len(res.Graph.BindingsTo(key)),
			Aggregates: len(ro.AggregationSelectors) > 0, Aggregated: res.Graph.AggregatedInto(key),
			Default: def, Vendor: vendor}
		if tc, ok := ws[key]; ok {
			sev := tc.Severity
			rs.Findings, rs.Severity = tc.Count, &sev
		}
		out = append(out, rs)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.Severity == nil) != (b.Severity == nil) {
			return a.Severity != nil
		}
		if a.Severity != nil && *a.Severity != *b.Severity {
			return *a.Severity > *b.Severity
		}
		return a.Key < b.Key
	})
	writeJSON(w, http.StatusOK, out)
}

// handleRole shows one role: its own and aggregated rules, the bindings
// to it and its findings.
func (s *Server) handleRole(w http.ResponseWriter, r *http.Request) {
	res := s.result(w)
	if res == nil {
		return
	}
	key := trimmed(r, "role")
	ro := res.Graph.Role(key)
	if ro == nil {
		writeError(w, http.StatusNotFound, "no role "+key)
		return
	}
	effective := res.Graph.RoleRules(key)
	if effective == nil {
		effective = []model.PolicyRule{}
	}
	findingsAbout := findingsFor(res, key)
	writeJSON(w, http.StatusOK, map[string]any{
		"key": key, "role": ro, "effectiveRules": effective,
		"default": rules.IsDefaultRole(ro), "vendor": rules.IsVendorManaged(ro.Name, ro.Labels),
		"aggregated": res.Graph.AggregatedInto(key),
		"bindings":   bindingRefs(res.Graph, res.Graph.BindingsTo(key), true),
		"findings":   findingsAbout,
	})
}

// ---- access questions --------------------------------------------------------------

// request reads verb, resource, group, name, namespace and url (true for
// a non-resource URL) into a graph request.
func request(w http.ResponseWriter, r *http.Request) (graph.Request, []string, bool) {
	verb, resource := trimmed(r, "verb"), trimmed(r, "resource")
	if verb == "" || resource == "" {
		writeError(w, http.StatusBadRequest, "verb and resource are required")
		return graph.Request{}, nil, false
	}
	if trimmed(r, "url") == "true" {
		return graph.Request{Verb: verb, NonResourceURL: resource}, nil, true
	}
	_, groupSet := r.URL.Query()["group"]
	group, res, guessed := graph.ParseResource(resource, trimmed(r, "group"), groupSet)
	var warnings []string
	if guessed {
		base, _, _ := strings.Cut(res, "/")
		warnings = append(warnings, "unknown resource "+strconv.Quote(base)+"; assumed the core API group")
	}
	return graph.Request{Verb: verb, APIGroup: group, Resource: res, Name: trimmed(r, "name"),
		Namespace: trimmed(r, "namespace")}, warnings, true
}

// maxGrantsShown bounds the grants returned per who-can answer.
const maxGrantsShown = 3

// handleWhoCan answers who can make a request, directly or by escalation.
// direct=true leaves out answers that need escalation.
func (s *Server) handleWhoCan(w http.ResponseWriter, r *http.Request) {
	res := s.result(w)
	if res == nil {
		return
	}
	req, warnings, ok := request(w, r)
	if !ok {
		return
	}
	directOnly := trimmed(r, "direct") == "true"
	type answer struct {
		graph.Answer
		System      bool `json:"system"`
		TotalGrants int  `json:"totalGrants"`
	}
	out := []answer{}
	for _, a := range res.Graph.WhoCan(req) {
		if directOnly && !a.Direct {
			continue
		}
		n := len(a.Grants)
		a.Grants = a.Grants[:min(n, maxGrantsShown)]
		out = append(out, answer{Answer: a, System: rules.IsSystemSubject(a.Subject), TotalGrants: n})
	}
	writeJSON(w, http.StatusOK, map[string]any{"request": req, "answers": out, "warnings": nonNilStrings(warnings)})
}

// handleCan answers whether one subject can make a request, and why.
func (s *Server) handleCan(w http.ResponseWriter, r *http.Request) {
	res := s.result(w)
	if res == nil {
		return
	}
	ref, ok := subjectParam(w, r)
	if !ok {
		return
	}
	req, warnings, ok := request(w, r)
	if !ok {
		return
	}
	grants := res.Graph.Effective(ref).Covering(req)
	if grants == nil {
		grants = []graph.Grant{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"subject": ref, "request": req, "allowed": len(grants) > 0,
		"grants": grants, "warnings": nonNilStrings(warnings)})
}

// ---- rules -----------------------------------------------------------------------

func (s *Server) handleRules(w http.ResponseWriter, _ *http.Request) {
	res := s.result(w)
	if res == nil {
		return
	}
	counts := map[string]int{}
	for _, f := range res.Report.Findings {
		if f.Suppressed == nil {
			counts[f.RuleID]++
		}
	}
	type ruleInfo struct {
		rules.Rule
		Findings int `json:"findings"`
	}
	out := []ruleInfo{}
	for _, ru := range res.Rules {
		ru.Tests = nil // fixtures are for `lift rules test`
		out = append(out, ruleInfo{Rule: ru, Findings: counts[ru.ID]})
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- history ---------------------------------------------------------------------

// handleHistory returns the trend of finding counts, oldest first.
func (s *Server) handleHistory(w http.ResponseWriter, _ *http.Request) {
	entries := []history.Entry{}
	if s.opts.History != nil {
		entries = s.opts.History.Entries()
	}
	writeJSON(w, http.StatusOK, entries)
}

// ---- refresh ---------------------------------------------------------------------

// refreshTimeout bounds each analysis, once it has its turn. A reload from
// the dashboard is not tied to the request, so closing the page does not
// abandon it.
var refreshTimeout = 5 * time.Minute

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	// The server's write timeout is shorter than a reload may take, and
	// this one may first wait for another reload to finish.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(2*refreshTimeout + time.Minute))
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), refreshTimeout)
	defer cancel()
	if err := s.Refresh(ctx); err != nil {
		writeError(w, http.StatusBadGateway, "reloading failed: "+err.Error())
		return
	}
	res := s.current.Load()
	writeJSON(w, http.StatusOK, map[string]any{"analysedAt": res.At, "summary": res.Report.Summary})
}
