package ingest

import (
	"bytes"
	_ "embed"
	"sort"
	"strings"

	"github.com/leeclarkuk/Lift/internal/model"
)

//go:embed defaults.yaml
var defaultRolesYAML []byte

// defaultRoles returns Kubernetes' built-in user-facing ClusterRoles
// (cluster-admin, admin, edit, view), by name.
func defaultRoles() map[string]model.Role {
	b := NewBuilder(Options{})
	if err := b.AddReader(bytes.NewReader(defaultRolesYAML), "built-in roles"); err != nil {
		panic("ingest: bad defaults.yaml: " + err.Error()) // covered by tests
	}
	out := map[string]model.Role{}
	for _, r := range b.roles {
		out[r.Name] = r
	}
	return out
}

// AddDefaultRoles adds Kubernetes' built-in cluster-admin, admin, edit
// and view ClusterRoles where a binding references one that the input
// does not define. Every cluster has them, so manifests bind them without
// shipping them; without this, such bindings would grant nothing. A
// warning names the roles assumed. Not for live input, which has the
// cluster's own definitions.
func (b *Builder) AddDefaultRoles() {
	defaults := defaultRoles()
	var assumed []string
	for _, bd := range b.bindings {
		if bd.RoleRef.Kind != model.KindClusterRole {
			continue
		}
		r, known := defaults[bd.RoleRef.Name]
		if !known {
			continue
		}
		if _, defined := b.roles[r.Key()]; defined {
			continue
		}
		b.roles[r.Key()] = r
		assumed = append(assumed, r.Name)
	}
	if len(assumed) > 0 {
		sort.Strings(assumed)
		b.warnf("assumed Kubernetes' built-in definitions of %s, which the input binds but does not define",
			"ClusterRole "+strings.Join(assumed, ", "))
	}
}
