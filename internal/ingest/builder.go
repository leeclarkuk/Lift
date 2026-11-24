// Package ingest turns Kubernetes objects from any source into a
// model.Snapshot.
package ingest

import (
	"encoding/json"
	"fmt"
	"strings"

	yamlv3 "go.yaml.in/yaml/v3"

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
	// ownerKey is the key of the controlling owner, if any. An owned
	// workload is dropped when its owner is present and runs pods the same
	// way, so a Deployment is not reported three times (Deployment,
	// ReplicaSet, Pod). It is kept when they differ, e.g. pods from an old
	// ReplicaSet still running as a previous service account mid-rollout.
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
	unnamed   int
	pos       position
	// resolve, while adding rendered manifests, names each document's
	// source file (see addRendered).
	resolve func(lines []string, obj map[string]any) string
}

// position tracks where in a file the document being added is, so roles
// and bindings can record their source line.
type position struct {
	file  string // set only while reading a named file
	start int    // line number of the document's first line
	first int    // first content line of the document (not blank or a comment)
	raw   []byte // the current document
	items []int  // in a List: each item's line, computed on first use
	item  int    // index of the List item being added; -1 outside a List
	// lineless is set for rendered manifests: the file is a template, so
	// lines in the rendered output do not correspond to it.
	lineless bool
}

// source returns where the object being added was defined: a single
// object at its document's first line, an item of a List at its
// metadata.name line (or its own first line).
func (b *Builder) source() *model.Source {
	p := &b.pos
	if p.file == "" {
		return nil
	}
	if p.lineless {
		return &model.Source{File: p.file}
	}
	if p.item >= 0 {
		if p.items == nil {
			p.items = listItemLines(p.raw)
		}
		if p.item < len(p.items) {
			return &model.Source{File: p.file, Line: p.start + p.items[p.item] - 1}
		}
	}
	return &model.Source{File: p.file, Line: p.first}
}

// listItemLines parses a List document for positions and returns, for each
// entry of its items, the 1-based line of metadata.name within the
// document, or of the entry itself. JSON parses as YAML here too.
func listItemLines(raw []byte) []int {
	var doc yamlv3.Node
	if err := yamlv3.Unmarshal(raw, &doc); err != nil || len(doc.Content) == 0 {
		return []int{}
	}
	items := mappingValue(doc.Content[0], "items")
	if items == nil || items.Kind != yamlv3.SequenceNode {
		return []int{}
	}
	out := make([]int, len(items.Content))
	for i, it := range items.Content {
		out[i] = it.Line
		if name := mappingValue(mappingValue(it, "metadata"), "name"); name != nil {
			out[i] = name.Line
		}
	}
	return out
}

// mappingValue returns the value of key in a YAML mapping node, or nil.
func mappingValue(n *yamlv3.Node, key string) *yamlv3.Node {
	if n == nil || n.Kind != yamlv3.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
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
		pos:       position{item: -1},
	}
}

// Warn adds a warning to the snapshot.
func (b *Builder) Warn(msg string) { b.warnings = append(b.warnings, msg) }

func (b *Builder) warnf(format string, args ...any) {
	b.warnings = append(b.warnings, fmt.Sprintf(format, args...))
}

func (b *Builder) seen(key, origin string) {
	if prev, ok := b.origins[key]; ok {
		b.warnf("%s defined more than once (%s, %s); using the last definition", key, prev, origin)
	}
	b.origins[key] = origin
}

// AddObject adds one decoded Kubernetes object. List objects (kind "List" or
// "*List") are expanded, as is a bare {"items": [...]} whose entries are all
// Kubernetes objects. Kinds Lift does not use are ignored. origin is used in
// warnings and errors.
func (b *Builder) AddObject(obj map[string]any, origin string) error {
	if len(obj) == 0 {
		return nil
	}
	kind, _ := obj["kind"].(string)
	if items, ok := obj["items"].([]any); ok && (strings.HasSuffix(kind, "List") || (kind == "" && allObjects(items))) {
		// Items of the document's top-level List are located by index; a
		// List nested in an item keeps that item's position.
		outer := b.pos.item < 0
		defer func() {
			if outer {
				b.pos.item = -1
			}
		}()
		for i, it := range items {
			m, ok := it.(map[string]any)
			if !ok {
				return fmt.Errorf("%s: %s items[%d] is not an object", origin, kind, i)
			}
			if outer {
				b.pos.item = i
			}
			if err := b.AddObject(m, origin); err != nil {
				return err
			}
		}
		return nil
	}
	u := &unstructured.Unstructured{Object: obj}
	apiVersion, _ := obj["apiVersion"].(string)
	isRBAC := strings.HasPrefix(apiVersion, rbacv1.GroupName+"/")
	b.checkAPIVersion(kind, apiVersion, origin)

	switch {
	case isRBAC && (kind == model.KindRole || kind == model.KindClusterRole):
		return b.addRole(u, origin)
	case isRBAC && (kind == model.KindRoleBinding || kind == model.KindClusterRoleBinding):
		return b.addBinding(u, origin)
	case apiVersion == "v1" && kind == model.KindServiceAccount:
		b.addServiceAccount(u, origin)
	case apiVersion == "v1" && kind == model.KindNamespace:
		name := b.objectName(u, origin)
		key := "Namespace/" + name
		b.seen(key, origin)
		b.nss[key] = model.Namespace{Name: name, Labels: b.labels(u, origin, key)}
	default:
		if _, ok := podSpecPaths[kind]; ok && isWorkloadAPIVersion(kind, apiVersion) {
			b.addWorkload(u, origin)
		}
	}
	return nil
}

// allObjects reports whether every entry of a bare items list looks like a
// Kubernetes object, so that unrelated YAML such as a Helm values file with
// an "items" key is not mistaken for a List.
func allObjects(items []any) bool {
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			return false
		}
		if _, ok := m["kind"].(string); !ok {
			return false
		}
	}
	return true
}

// rbacKinds must have apiVersion rbac.authorization.k8s.io/<version>.
var rbacKinds = map[string]bool{
	model.KindRole: true, model.KindClusterRole: true,
	model.KindRoleBinding: true, model.KindClusterRoleBinding: true,
}

// checkAPIVersion warns about an object Lift would analyse whose apiVersion
// cannot be right (missing, or the RBAC group without a version), instead of
// silently dropping it. Other groups that reuse these kind names, such as
// CRDs, are ignored quietly.
func (b *Builder) checkAPIVersion(kind, apiVersion, origin string) {
	_, isWorkload := podSpecPaths[kind]
	known := rbacKinds[kind] || isWorkload || kind == model.KindServiceAccount || kind == model.KindNamespace
	if !known {
		return
	}
	bad := apiVersion == ""
	if rbacKinds[kind] {
		bad = bad || !strings.Contains(apiVersion, "/") ||
			(strings.HasPrefix(apiVersion, rbacv1.GroupName) && !strings.HasPrefix(apiVersion, rbacv1.GroupName+"/"))
	}
	if bad {
		if apiVersion == "" {
			apiVersion = "<missing>"
		}
		b.warnf("%s: ignoring %s with apiVersion %s", origin, kind, apiVersion)
	}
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

// decodeInto converts u into a typed object. Labels and annotations are
// left out (Builder.labels reads labels for every kind) so that a malformed
// label value is a warning instead of failing the whole load.
func decodeInto(u *unstructured.Unstructured, out any) error {
	c := u.DeepCopy()
	unstructured.RemoveNestedField(c.Object, "metadata", "labels")
	unstructured.RemoveNestedField(c.Object, "metadata", "annotations")
	raw, err := json.Marshal(c.Object)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// objectName returns the object's name. Objects created with
// metadata.generateName (or with no name at all) get a unique placeholder so
// they do not overwrite each other.
func (b *Builder) objectName(u *unstructured.Unstructured, origin string) string {
	if n := u.GetName(); n != "" {
		return n
	}
	b.unnamed++
	if gn := u.GetGenerateName(); gn != "" {
		return fmt.Sprintf("%s<generated-%d>", gn, b.unnamed)
	}
	b.warnf("%s: %s has no metadata.name; calling it <unnamed-%d>", origin, u.GetKind(), b.unnamed)
	return fmt.Sprintf("<unnamed-%d>", b.unnamed)
}

// labels reads metadata.labels the same way for every kind, converting
// non-string values (which the API server would reject) with a warning.
func (b *Builder) labels(u *unstructured.Unstructured, origin, what string) map[string]string {
	raw, found, err := unstructured.NestedFieldNoCopy(u.Object, "metadata", "labels")
	if err != nil {
		b.warnf("%s: %s has malformed metadata; ignoring its labels", origin, what)
		return nil
	}
	if !found || raw == nil {
		return nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		b.warnf("%s: %s metadata.labels is not a map; ignoring it", origin, what)
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		s, ok := v.(string)
		if !ok {
			s = fmt.Sprint(v)
			b.warnf("%s: %s label %q has a non-string value; using %q", origin, what, k, s)
		}
		out[k] = s
	}
	return out
}

// automount reads an optional automountServiceAccountToken field from m,
// warning when it is present but not a boolean.
func (b *Builder) automount(m map[string]any, origin, what string) *bool {
	raw, found := m["automountServiceAccountToken"]
	if !found || raw == nil {
		return nil
	}
	v, ok := raw.(bool)
	if !ok {
		b.warnf("%s: %s has a non-boolean automountServiceAccountToken; treating it as unset (Kubernetes defaults to true)", origin, what)
		return nil
	}
	return &v
}

func (b *Builder) addRole(u *unstructured.Unstructured, origin string) error {
	var cr rbacv1.ClusterRole // Role has the same shape minus aggregationRule
	if err := decodeInto(u, &cr); err != nil {
		return fmt.Errorf("%s: decoding %s %q: %w", origin, u.GetKind(), u.GetName(), err)
	}
	r := model.Role{Kind: u.GetKind(), Name: b.objectName(u, origin)}
	r.Labels = b.labels(u, origin, r.Kind+"/"+r.Name)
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
	r.Source = b.source()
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
		Name:    b.objectName(u, origin),
		RoleRef: model.RoleRef{Kind: rb.RoleRef.Kind, Name: rb.RoleRef.Name},
	}
	bd.Labels = b.labels(u, origin, bd.Kind+"/"+bd.Name)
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
				if bd.Kind == model.KindRoleBinding {
					// Valid: the authorizer uses the binding's namespace.
					ref.Namespace = bd.Namespace
				} else {
					// The API server rejects this in a ClusterRoleBinding.
					ref.Namespace = b.opts.defaultNamespace()
					b.warnf("%s: %s subject ServiceAccount %q has no namespace, which the API server rejects; assuming %q",
						origin, bd.Key(), s.Name, ref.Namespace)
				}
			}
		}
		bd.Subjects = append(bd.Subjects, ref)
	}
	bd.Source = b.source()
	b.seen(bd.Key(), origin)
	b.bindings[bd.Key()] = bd
	return nil
}

func (b *Builder) addServiceAccount(u *unstructured.Unstructured, origin string) {
	sa := model.ServiceAccount{Name: b.objectName(u, origin), Namespace: u.GetNamespace()}
	if sa.Namespace == "" {
		sa.Namespace = b.opts.defaultNamespace()
	}
	sa.Labels = b.labels(u, origin, sa.Key())
	sa.AutomountToken = b.automount(u.Object, origin, sa.Key())
	b.seen(sa.Key(), origin)
	b.sas[sa.Key()] = sa
}

func (b *Builder) addWorkload(u *unstructured.Unstructured, origin string) {
	w := model.Workload{Kind: u.GetKind(), Name: b.objectName(u, origin), Namespace: u.GetNamespace()}
	if w.Namespace == "" {
		w.Namespace = b.opts.defaultNamespace()
	}
	path := podSpecPaths[w.Kind]
	spec := map[string]any{}
	if raw, found, err := unstructured.NestedFieldNoCopy(u.Object, path...); err != nil {
		b.warnf("%s: %s has a malformed pod template at %s; assuming service account %q",
			origin, w.Key(), strings.Join(path, "."), "default")
	} else if found {
		if m, ok := raw.(map[string]any); ok {
			spec = m
		} else {
			b.warnf("%s: %s %s is not an object; assuming service account %q",
				origin, w.Key(), strings.Join(path, "."), "default")
		}
	}
	// serviceAccount is the deprecated alias, still honoured by the API server.
	w.ServiceAccount = "default"
	for _, field := range []string{"serviceAccountName", "serviceAccount"} {
		raw, found := spec[field]
		if !found || raw == nil {
			continue
		}
		name, ok := raw.(string)
		if !ok {
			b.warnf("%s: %s %s is not a string; ignoring it", origin, w.Key(), field)
			continue
		}
		if name != "" {
			w.ServiceAccount = name
			break
		}
	}
	w.AutomountToken = b.automount(spec, origin, w.Key())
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
	s := &model.Snapshot{
		Cluster:         b.opts.Cluster,
		Roles:           []model.Role{},
		Bindings:        []model.Binding{},
		ServiceAccounts: []model.ServiceAccount{},
		Workloads:       []model.Workload{},
		Namespaces:      []model.Namespace{},
		Warnings:        append([]string(nil), b.warnings...),
	}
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
		if owner, ok := b.workloads[e.ownerKey]; ok && sameIdentity(owner.w, e.w) {
			continue
		}
		s.Workloads = append(s.Workloads, e.w)
	}
	for _, ns := range b.nss {
		s.Namespaces = append(s.Namespaces, ns)
	}
	s.Sort()
	return s
}

// sameIdentity reports whether two workloads run pods with the same service
// account and token-mount setting.
func sameIdentity(a, b model.Workload) bool {
	if a.ServiceAccount != b.ServiceAccount {
		return false
	}
	if (a.AutomountToken == nil) != (b.AutomountToken == nil) {
		return false
	}
	return a.AutomountToken == nil || *a.AutomountToken == *b.AutomountToken
}
