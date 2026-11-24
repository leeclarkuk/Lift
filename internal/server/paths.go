package server

import (
	"net/http"
	"sort"
	"strings"

	"github.com/leeclarkuk/Lift/internal/graph"
)

// pathNode and pathEdge describe a subject's access paths as a graph:
// subjects, bindings and roles are nodes; each hop is an edge.
type pathNode struct {
	ID   string `json:"id"`
	Kind string `json:"kind"` // User, Group, ServiceAccount, RoleBinding, ClusterRole, ...
	// Root marks the subject asked about.
	Root bool `json:"root,omitempty"`
}

type pathEdge struct {
	Source string `json:"source"`
	Target string `json:"target"`
	// Kind is the step kind; Label adds the technique and namespace of
	// escalation steps.
	Kind      graph.StepKind `json:"kind"`
	Label     string         `json:"label,omitempty"`
	Escalated bool           `json:"escalated,omitempty"`
}

// maxGraphPaths bounds the paths drawn, shortest first.
const maxGraphPaths = 300

// autoAllReaches is the most identities a subject can act as for the
// graph to draw their roles too, unless asked.
const autoAllReaches = 8

// handleGraph returns the access paths of a subject: how it reaches every
// identity it can act as, and the roles it holds directly. With all=true
// it also draws the roles it holds through those identities; by default it
// does so unless they are many, as for a cluster admin who can act as
// anyone.
func (s *Server) handleGraph(w http.ResponseWriter, r *http.Request) {
	res := s.result(w)
	if res == nil {
		return
	}
	ref, ok := subjectParam(w, r)
	if !ok {
		return
	}
	e := res.Graph.Effective(ref)
	all := len(e.Reaches) <= autoAllReaches
	if v := trimmed(r, "all"); v != "" {
		all = v == "true"
	}
	var paths []graph.Path
	for _, rc := range e.Reaches {
		paths = append(paths, rc.Path)
	}
	hidden := 0
	for _, gr := range e.Grants {
		if !all && gr.Path.Escalated() {
			hidden++
			continue
		}
		paths = append(paths, gr.Path)
	}
	sort.SliceStable(paths, func(i, j int) bool { return len(paths[i]) < len(paths[j]) })

	root := ref.String()
	nodes := map[string]*pathNode{root: {ID: root, Kind: ref.Kind, Root: true}}
	edges := map[string]pathEdge{}
	seen := map[string]bool{}
	drawn, truncated := 0, false
	for _, p := range paths {
		k := p.String()
		if seen[k] {
			continue
		}
		seen[k] = true
		if drawn == maxGraphPaths {
			truncated = true
			break
		}
		drawn++
		prev := root
		for _, st := range p {
			if st.Kind == graph.StepAggregated {
				// Shown as the source of the role's rule, not as a hop.
				addNode(nodes, st.Ref)
				addEdge(edges, pathEdge{Source: st.Ref, Target: prev, Kind: st.Kind, Label: "aggregated into"})
				continue
			}
			addNode(nodes, st.Ref)
			e := pathEdge{Source: prev, Target: st.Ref, Kind: st.Kind}
			if st.Kind == graph.StepActAs || st.Kind == graph.StepDerived {
				e.Escalated = true
				e.Label = string(st.Technique)
				if st.Namespace != "" {
					e.Label += " in " + st.Namespace
				}
			}
			addEdge(edges, e)
			prev = st.Ref
		}
	}
	outNodes := make([]pathNode, 0, len(nodes))
	for _, n := range nodes {
		outNodes = append(outNodes, *n)
	}
	sort.Slice(outNodes, func(i, j int) bool { return outNodes[i].ID < outNodes[j].ID })
	outEdges := make([]pathEdge, 0, len(edges))
	for _, e := range edges {
		outEdges = append(outEdges, e)
	}
	sort.Slice(outEdges, func(i, j int) bool {
		if outEdges[i].Source != outEdges[j].Source {
			return outEdges[i].Source < outEdges[j].Source
		}
		return outEdges[i].Target < outEdges[j].Target
	})
	writeJSON(w, http.StatusOK, map[string]any{"subject": ref, "nodes": outNodes, "edges": outEdges,
		"truncated": truncated, "all": all, "escalatedGrantsHidden": hidden})
}

func addNode(nodes map[string]*pathNode, ref string) {
	if _, ok := nodes[ref]; ok {
		return
	}
	kind, _, isObject := strings.Cut(ref, "/")
	if !isObject {
		kind = "built-in" // API server behaviour, such as system:masters
	}
	nodes[ref] = &pathNode{ID: ref, Kind: kind}
}

func addEdge(edges map[string]pathEdge, e pathEdge) {
	k := e.Source + "\x00" + e.Target + "\x00" + string(e.Kind) + "\x00" + e.Label
	edges[k] = e
}
