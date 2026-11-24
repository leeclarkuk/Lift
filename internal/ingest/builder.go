// Package ingest turns Kubernetes objects from any source into a
// model.Snapshot.
package ingest

import (
	"encoding/json"
	"fmt"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/leeclarkuk/Lift/internal/model"
)

// Options control how objects are normalised.
type Options struct {
	// DefaultNamespace is applied to namespaced objects that have none, as
	// `kubectl apply` would. Empty means "default".
	DefaultNamespace string
	// Cluster labels the resulting snapshot.
	Cluster string
}

func (o Options) defaultNamespace() string {
	if o.DefaultNamespace == "" {
		return "default"
	}
	return o.DefaultNamespace
}

// podSpecPaths maps workload kinds to the location of their pod spec.
var podSpecPaths = map[string][]string{
	"Pod":                   {"spec"},
	"Deployment":            {"spec", "template", "spec"},
	"StatefulSet":           {"spec", "template", "spec"},
	"DaemonSet":             {"spec", "template", "spec"},
	"ReplicaSet":            {"spec", "template", "spec"},
	"ReplicationController": {"spec", "template", "spec"},
	"Job":                   {"spec", "template", "spec"},
	"CronJob":               {"spec", "jobTemplate", "spec", "template", "spec"},
}

type workloadEntry struct {
	w model.Workload
	// ownerKey is the key of the controlling owner, if any. Owned workloads
	// are dropped when their owner is also present, so a Deployment is not
	// reported three times (Deployment, ReplicaSet, Pod).
	ownerKey string
}

// Builder accumulates objects into a Snapshot, de-duplicating by object key
// (the last definition of an object wins, with a warning).
type Builder struct {
	opts      Options
	roles     map[string]model.Role
	bindings  map[string]model.Binding
	sas       map[string]model.ServiceAccount
	workloads map[string]workloadEntry
	nss       map[string]model.Namespace
	origins   map[string]string
	warnings  []string
}

// NewBuilder returns an empty Builder.
func NewBuilder(opts Options) *Builder {
	return &Builder{
		opts:      opts,
		roles:     map[string]model.Role{},
		bindings:  map[string]model.Binding{},
		sas:       map[string]model.ServiceAccount{},
		workloads: map[string]workloadEntry{},
		nss:       map[string]model.Namespace{},
		origins:   map[string]string{},
	}
}

func (b *Builder) warnf(format string, args ...any) {
	b.warnings = append(b.warnings, fmt.Sprintf(format, args...))
}

func (b *Builder) seen(key, origin string) {
	if prev, ok := b.origins[key]; ok {
		b.warnf("%s defined more than once (%s, %s); using the last definition", key, prev, origin)
	}
	b.origins[key] = origin
}

// AddObject adds one decoded Kubernetes object. List objects (kind "List",
// "*List", or a bare {"items": [...]}) are expanded. Kinds Lift does not use
// are ignored. origin is used in warnings and errors.
func (b *Builder) AddObject(obj map[string]any, origin string) error {
	if len(obj) == 0 {
		return nil
	}
	kind, _ := obj["kind"].(string)
	if items, ok := obj["items"].([]any); ok && (kind == "" || strings.HasSuffix(kind, "List")) {
		for i, it := range items {
			m, ok := it.(map[string]any)
			if !ok {
				return fmt.Errorf("%s: items[%d] is not an object", origin, i)
			}
			if err := b.AddObject(m, origin); err != nil {
				return err
			}
		}
		return nil
	}
	u := &unstructured.Unstructured{Object: obj}
	apiVersion := u.GetAPIVersion()
	isRBAC := strings.HasPrefix(apiVersion, rbacv1.GroupName+"/")

	switch {
	case isRBAC && (kind == model.KindRole || kind == model.KindClusterRole):
		return b.addRole(u, origin)
	case isRBAC && (kind == model.KindRoleBinding || kind == model.KindClusterRoleBinding):
		return b.addBinding(u, origin)
	case apiVersion == "v1" && kind == model.KindServiceAccount:
		b.addServiceAccount(u, origin)
	case apiVersion == "v1" && kind == model.KindNamespace:
		key := "Namespace/" + u.GetName()
		b.seen(key, origin)
		b.nss[key] = model.Namespace{Name: u.GetName(), Labels: u.GetLabels()}
	default:
		if _, ok := podSpecPaths[kind]; ok && isWorkloadAPIVersion(kind, apiVersion) {
			b.addWorkload(u, origin)
		}
	}
	return nil
}

func isWorkloadAPIVersion(kind, apiVersion string) bool {
	switch kind {
	case "Pod", "ReplicationController":
		return apiVersion == "v1"
	case "Job", "CronJob":
		return strings.HasPrefix(apiVersion, "batch/")
	default:
		return strings.HasPrefix(apiVersion, "apps/") || strings.HasPrefix(apiVersion, "extensions/")
	}
}

func decodeInto(u *unstructured.Unstructured, out any) error {
	raw, err := json.Marshal(u.Object)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

func (b *Builder) addRole(u *unstructured.Unstructured, origin string) error {
	var cr rbacv1.ClusterRole // Role has the same shape minus aggregationRule
	if err := decodeInto(u, &cr); err != nil {
		return fmt.Errorf("%s: decoding %s %q: %w", origin, u.GetKind(), u.GetName(), err)
	}
	r := model.Role{Kind: u.GetKind(), Name: cr.Name, Labels: cr.Labels}
	if r.Kind == model.KindRole {
		r.Namespace = cr.Namespace
		if r.Namespace == "" {
			r.Namespace = b.opts.defaultNamespace()
		}
	}
	for _, pr := range cr.Rules {
		r.Rules = append(r.Rules, model.PolicyRule{
			APIGroups:       pr.APIGroups,
			Resources:       pr.Resources,
			ResourceNames:   pr.ResourceNames,
			Verbs:           pr.Verbs,
			NonResourceURLs: pr.NonResourceURLs,
		})
	}
	if r.Kind == model.KindClusterRole && cr.AggregationRule != nil {
		r.AggregationSelectors = cr.AggregationRule.ClusterRoleSelectors
	}
	b.seen(r.Key(), origin)
	b.roles[r.Key()] = r
	return nil
}

func (b *Builder) addBinding(u *unstructured.Unstructured, origin string) error {
	var rb rbacv1.RoleBinding // ClusterRoleBinding has the same shape
	if err := decodeInto(u, &rb); err != nil {
		return fmt.Errorf("%s: decoding %s %q: %w", origin, u.GetKind(), u.GetName(), err)
	}
	bd := model.Binding{
		Kind:    u.GetKind(),
		Name:    rb.Name,
		Labels:  rb.Labels,
		RoleRef: model.RoleRef{Kind: rb.RoleRef.Kind, Name: rb.RoleRef.Name},
	}
	if bd.Kind == model.KindRoleBinding {
		bd.Namespace = rb.Namespace
		if bd.Namespace == "" {
			bd.Namespace = b.opts.defaultNamespace()
		}
	}
	for _, s := range rb.Subjects {
		ref := model.SubjectRef{Kind: s.Kind, Name: s.Name}
		if s.Kind == model.SubjectServiceAccount {
			ref.Namespace = s.Namespace
			if ref.Namespace == "" {
				// The API server rejects this, but hand-written manifests
				// often omit it inside a RoleBinding; assume the binding's
				// namespace as most people intend.
				ref.Namespace = bd.Namespace
				if ref.Namespace == "" {
					ref.Namespace = b.opts.defaultNamespace()
				}
				b.warnf("%s: %s subject ServiceAccount %q has no namespace; assuming %q",
					origin, bd.Key(), s.Name, ref.Namespace)
			}
		}
		bd.Subjects = append(bd.Subjects, ref)
	}
	b.seen(bd.Key(), origin)
	b.bindings[bd.Key()] = bd
	return nil
}

func (b *Builder) addServiceAccount(u *unstructured.Unstructured, origin string) {
	sa := model.ServiceAccount{Name: u.GetName(), Namespace: u.GetNamespace(), Labels: u.GetLabels()}
	if sa.Namespace == "" {
		sa.Namespace = b.opts.defaultNamespace()
	}
	if v, found, err := unstructured.NestedBool(u.Object, "automountServiceAccountToken"); found && err == nil {
		sa.AutomountToken = &v
	}
	b.seen(sa.Key(), origin)
	b.sas[sa.Key()] = sa
}

func (b *Builder) addWorkload(u *unstructured.Unstructured, origin string) {
	w := model.Workload{Kind: u.GetKind(), Name: u.GetName(), Namespace: u.GetNamespace()}
	if w.Namespace == "" {
		w.Namespace = b.opts.defaultNamespace()
	}
	path := podSpecPaths[w.Kind]
	sa, _, _ := unstructured.NestedString(u.Object, append(append([]string{}, path...), "serviceAccountName")...)
	if sa == "" {
		// Deprecated alias still honoured by the API server.
		sa, _, _ = unstructured.NestedString(u.Object, append(append([]string{}, path...), "serviceAccount")...)
	}
	if sa == "" {
		sa = "default"
	}
	w.ServiceAccount = sa
	if v, found, err := unstructured.NestedBool(u.Object, append(append([]string{}, path...), "automountServiceAccountToken")...); found && err == nil {
		w.AutomountToken = &v
	}
	entry := workloadEntry{w: w}
	for _, ref := range u.GetOwnerReferences() {
		if ref.Controller != nil && *ref.Controller {
			entry.ownerKey = ref.Kind + "/" + w.Namespace + "/" + ref.Name
		}
	}
	b.seen(w.Key(), origin)
	b.workloads[w.Key()] = entry
}

// Snapshot returns the accumulated, sorted snapshot.
func (b *Builder) Snapshot() *model.Snapshot {
	s := &model.Snapshot{Cluster: b.opts.Cluster, Warnings: append([]string(nil), b.warnings...)}
	for _, r := range b.roles {
		s.Roles = append(s.Roles, r)
	}
	for _, bd := range b.bindings {
		s.Bindings = append(s.Bindings, bd)
	}
	for _, sa := range b.sas {
		s.ServiceAccounts = append(s.ServiceAccounts, sa)
	}
	for _, e := range b.workloads {
		if e.ownerKey != "" {
			if _, ownerPresent := b.workloads[e.ownerKey]; ownerPresent {
				continue
			}
		}
		s.Workloads = append(s.Workloads, e.w)
	}
	for _, ns := range b.nss {
		s.Namespaces = append(s.Namespaces, ns)
	}
	s.Sort()
	return s
}
