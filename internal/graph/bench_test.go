package graph

import (
	"fmt"
	"testing"

	"github.com/leeclarkuk/Lift/internal/model"
)

// syntheticSnapshot builds a cluster with nsCount namespaces, each holding
// saPer service accounts (one with a workload), a namespace-admin
// RoleBinding for a team user, and a few cluster admins.
func syntheticSnapshot(nsCount, saPer int) *model.Snapshot {
	s := &model.Snapshot{}
	s.Roles = append(s.Roles,
		model.Role{Kind: model.KindClusterRole, Name: "cluster-admin", Rules: []model.PolicyRule{allResources}},
		model.Role{Kind: model.KindClusterRole, Name: "edit", Rules: []model.PolicyRule{
			{APIGroups: []string{"", "apps", "batch"}, Resources: []string{"pods", "deployments", "jobs", "secrets", "configmaps"}, Verbs: []string{"get", "list", "create", "update", "delete"}},
		}},
	)
	for a := 0; a < 5; a++ {
		s.Bindings = append(s.Bindings, model.Binding{Kind: model.KindClusterRoleBinding, Name: fmt.Sprintf("admin-%d", a),
			RoleRef:  model.RoleRef{Kind: model.KindClusterRole, Name: "cluster-admin"},
			Subjects: []model.SubjectRef{{Kind: model.SubjectUser, Name: fmt.Sprintf("admin-%d", a)}}})
	}
	for n := 0; n < nsCount; n++ {
		ns := fmt.Sprintf("ns-%d", n)
		s.Bindings = append(s.Bindings, model.Binding{Kind: model.KindRoleBinding, Name: "team", Namespace: ns,
			RoleRef:  model.RoleRef{Kind: model.KindClusterRole, Name: "edit"},
			Subjects: []model.SubjectRef{{Kind: model.SubjectUser, Name: "team-" + ns}, saRef(ns, "sa-0")}})
		for i := 0; i < saPer; i++ {
			s.ServiceAccounts = append(s.ServiceAccounts, model.ServiceAccount{Name: fmt.Sprintf("sa-%d", i), Namespace: ns})
		}
		s.Workloads = append(s.Workloads, model.Workload{Kind: "Deployment", Name: "app", Namespace: ns, ServiceAccount: "sa-0"})
	}
	return s
}

func BenchmarkWhoCanLargeCluster(b *testing.B) {
	snap := syntheticSnapshot(300, 10) // ~3,300 identities
	for b.Loop() {
		g := Build(snap)
		_ = g.WhoCan(req("get", "", "secrets", "ns-7"))
	}
}

func TestLargeClusterCompletes(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	g := Build(syntheticSnapshot(300, 10))
	ans := g.WhoCan(req("get", "", "secrets", "ns-7"))
	// 5 admins + system:masters + team user + the bound sa-0. The other SAs
	// in ns-7 hold no permissions of their own.
	if len(ans) != 8 {
		t.Errorf("answers = %d, want 8", len(ans))
	}
}
