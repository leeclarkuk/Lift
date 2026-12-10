// Package model defines Lift's normalised, source-independent view of a
// cluster's RBAC configuration and the workloads that consume it.
//
// Every ingestion source (live cluster, manifest files, Helm, Kustomize)
// produces a Snapshot; everything downstream (graph, rules, output) consumes
// only these types.
package model

import (
	"fmt"
	"sort"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Kubernetes object kinds Lift understands.
const (
	KindRole               = "Role"
	KindClusterRole        = "ClusterRole"
	KindRoleBinding        = "RoleBinding"
	KindClusterRoleBinding = "ClusterRoleBinding"
	KindServiceAccount     = "ServiceAccount"
	KindNamespace          = "Namespace"
)

// Subject kinds, as used in RBAC bindings.
const (
	SubjectUser           = "User"
	SubjectGroup          = "Group"
	SubjectServiceAccount = "ServiceAccount"
)

// SubjectRef identifies a user, group or service account. Namespace is only
// meaningful for service accounts.
type SubjectRef struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

// String renders the subject as Kind/name or ServiceAccount/ns/name.
func (s SubjectRef) String() string {
	if s.Kind == SubjectServiceAccount {
		return fmt.Sprintf("%s/%s/%s", s.Kind, s.Namespace, s.Name)
	}
	return fmt.Sprintf("%s/%s", s.Kind, s.Name)
}

// PolicyRule mirrors rbac/v1 PolicyRule.
type PolicyRule struct {
	APIGroups       []string `json:"apiGroups,omitempty"`
	Resources       []string `json:"resources,omitempty"`
	ResourceNames   []string `json:"resourceNames,omitempty"`
	Verbs           []string `json:"verbs"`
	NonResourceURLs []string `json:"nonResourceURLs,omitempty"`
}

// Source is where an object was defined, for objects read from files.
type Source struct {
	File string `json:"file"`
	// Line is the 1-based line the object starts on; 0 when unknown.
	Line int `json:"line,omitempty"`
}

// Role is a Role or ClusterRole (distinguished by Kind).
type Role struct {
	Kind      string            `json:"kind"`
	Name      string            `json:"name"`
	Namespace string            `json:"namespace,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
	Rules     []PolicyRule      `json:"rules,omitempty"`
	// AggregationSelectors is set for aggregated ClusterRoles; their effective
	// rules are the union of all ClusterRoles matching any selector.
	AggregationSelectors []metav1.LabelSelector `json:"aggregationSelectors,omitempty"`
	Source               *Source                `json:"source,omitempty"`
}

// Key uniquely identifies the role within a snapshot.
func (r Role) Key() string { return objectKey(r.Kind, r.Namespace, r.Name) }

// RoleRef is the role a binding points at.
type RoleRef struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// Binding is a RoleBinding or ClusterRoleBinding (distinguished by Kind).
type Binding struct {
	Kind      string            `json:"kind"`
	Name      string            `json:"name"`
	Namespace string            `json:"namespace,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
	RoleRef   RoleRef           `json:"roleRef"`
	Subjects  []SubjectRef      `json:"subjects,omitempty"`
	Source    *Source           `json:"source,omitempty"`
}

// Key uniquely identifies the binding within a snapshot.
func (b Binding) Key() string { return objectKey(b.Kind, b.Namespace, b.Name) }

// ServiceAccount is a namespaced service account object.
type ServiceAccount struct {
	Name      string            `json:"name"`
	Namespace string            `json:"namespace"`
	Labels    map[string]string `json:"labels,omitempty"`
	// AutomountToken is nil when unset (Kubernetes defaults to true).
	AutomountToken *bool `json:"automountToken,omitempty"`
}

// Key uniquely identifies the service account within a snapshot.
func (s ServiceAccount) Key() string { return objectKey(KindServiceAccount, s.Namespace, s.Name) }

// Workload is anything that runs pods: a Pod or a pod-template controller.
type Workload struct {
	Kind           string `json:"kind"`
	Name           string `json:"name"`
	Namespace      string `json:"namespace"`
	ServiceAccount string `json:"serviceAccount"`
	// AutomountToken is the pod-level override; nil when unset.
	AutomountToken *bool `json:"automountToken,omitempty"`
}

// Key uniquely identifies the workload within a snapshot.
func (w Workload) Key() string { return objectKey(w.Kind, w.Namespace, w.Name) }

// Namespace is a cluster namespace.
type Namespace struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
}

// Snapshot is a complete, normalised picture of one cluster's RBAC state.
type Snapshot struct {
	// Cluster is a human label for the source (context name, path, ...).
	Cluster         string           `json:"cluster,omitempty"`
	Roles           []Role           `json:"roles"`
	Bindings        []Binding        `json:"bindings"`
	ServiceAccounts []ServiceAccount `json:"serviceAccounts"`
	Workloads       []Workload       `json:"workloads"`
	Namespaces      []Namespace      `json:"namespaces"`
	// Warnings are non-fatal problems found during ingestion.
	Warnings []string `json:"warnings,omitempty"`
}

// Sort orders every collection deterministically so output and fingerprints
// are stable regardless of ingestion order.
func (s *Snapshot) Sort() {
	sort.Slice(s.Roles, func(i, j int) bool { return s.Roles[i].Key() < s.Roles[j].Key() })
	sort.Slice(s.Bindings, func(i, j int) bool { return s.Bindings[i].Key() < s.Bindings[j].Key() })
	sort.Slice(s.ServiceAccounts, func(i, j int) bool { return s.ServiceAccounts[i].Key() < s.ServiceAccounts[j].Key() })
	sort.Slice(s.Workloads, func(i, j int) bool { return s.Workloads[i].Key() < s.Workloads[j].Key() })
	sort.Slice(s.Namespaces, func(i, j int) bool { return s.Namespaces[i].Name < s.Namespaces[j].Name })
}

func objectKey(kind, namespace, name string) string {
	if namespace == "" {
		return kind + "/" + name
	}
	return kind + "/" + namespace + "/" + name
}
