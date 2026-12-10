package ingest

import (
	"context"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

func obj(apiVersion, kind, ns, name string, fields map[string]any) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{"apiVersion": apiVersion, "kind": kind}}
	for k, v := range fields {
		u.Object[k] = v
	}
	u.SetName(name)
	if ns != "" {
		u.SetNamespace(ns)
	}
	u.SetManagedFields(nil)
	return u
}

func fakeCluster(objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	lists := map[schema.GroupVersionResource]string{}
	for _, r := range LiveResources {
		lists[r.GVR] = r.Kind + "List"
	}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), lists, objs...)
}

func liveFixture() []runtime.Object {
	return []runtime.Object{
		obj("rbac.authorization.k8s.io/v1", "ClusterRole", "", "secret-reader", map[string]any{
			"rules": []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"get"}}},
		}),
		obj("rbac.authorization.k8s.io/v1", "RoleBinding", "dev", "read", map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "secret-reader"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "app", "namespace": "dev"}},
		}),
		obj("v1", "ServiceAccount", "dev", "app", nil),
		obj("apps/v1", "Deployment", "dev", "web", map[string]any{
			"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"serviceAccountName": "app"}}},
		}),
	}
}

func TestAddLive(t *testing.T) {
	b := NewBuilder(Options{})
	if err := b.AddLive(context.Background(), fakeCluster(liveFixture()...), "kind-test"); err != nil {
		t.Fatal(err)
	}
	s := b.Snapshot()
	if len(s.Roles) != 1 || len(s.Bindings) != 1 || len(s.ServiceAccounts) != 1 || len(s.Workloads) != 1 {
		t.Fatalf("snapshot = %+v", s)
	}
	if s.Roles[0].Source != nil {
		t.Error("live objects have no file source")
	}
	if w := s.Workloads[0]; w.Key() != "Deployment/dev/web" || w.ServiceAccount != "app" {
		t.Errorf("workload = %+v", w)
	}
	if len(s.Warnings) != 0 {
		t.Errorf("warnings = %v", s.Warnings)
	}
}

// A list whose continue token expires is read again from the start, and
// nothing from the abandoned attempt is kept.
func TestAddLiveRestartsExpiredList(t *testing.T) {
	c := fakeCluster(liveFixture()...)
	calls := 0
	c.PrependReactor("list", "rolebindings", func(k8stesting.Action) (bool, runtime.Object, error) {
		calls++
		if calls == 1 {
			return true, nil, apierrors.NewResourceExpired("continue token expired")
		}
		return false, nil, nil
	})
	b := NewBuilder(Options{})
	if err := b.AddLive(context.Background(), c, "c"); err != nil {
		t.Fatal(err)
	}
	if s := b.Snapshot(); calls != 2 || len(s.Bindings) != 1 {
		t.Errorf("calls = %d, bindings = %d", calls, len(s.Bindings))
	}

	// One that keeps expiring gives up.
	c = fakeCluster(liveFixture()...)
	c.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewResourceExpired("continue token expired")
	})
	if err := NewBuilder(Options{}).AddLive(context.Background(), c, "c"); err == nil {
		t.Error("want an error once restarts run out")
	}
}

func TestAddLiveForbidden(t *testing.T) {
	// Forbidden pods: a warning, and the rest is still read.
	c := fakeCluster(liveFixture()...)
	c.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", nil)
	})
	c.PrependReactor("list", "cronjobs", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "batch", Resource: "cronjobs"}, "")
	})
	b := NewBuilder(Options{})
	if err := b.AddLive(context.Background(), c, "c"); err != nil {
		t.Fatal(err)
	}
	warnings := strings.Join(b.Snapshot().Warnings, "\n")
	if !strings.Contains(warnings, "not allowed to list pods") || !strings.Contains(warnings, "cronjobs.batch are not served") {
		t.Errorf("warnings = %s", warnings)
	}

	// Forbidden RBAC: an error, since the analysis would be wrong.
	c = fakeCluster(liveFixture()...)
	c.PrependReactor("list", "rolebindings", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "rbac.authorization.k8s.io", Resource: "rolebindings"}, "", nil)
	})
	if err := NewBuilder(Options{}).AddLive(context.Background(), c, "c"); err == nil || !strings.Contains(err.Error(), "needs read access") {
		t.Errorf("err = %v", err)
	}
}

func TestRESTConfigErrors(t *testing.T) {
	if _, _, err := RESTConfig(LiveOptions{InCluster: true, Context: "x"}); err == nil {
		t.Error("--in-cluster with --context should fail")
	}
	if _, _, err := RESTConfig(LiveOptions{Kubeconfig: t.TempDir() + "/missing"}); err == nil {
		t.Error("missing kubeconfig should fail")
	}
}

func TestRESTConfigContext(t *testing.T) {
	file := writeTemp(t, "kubeconfig", `apiVersion: v1
kind: Config
current-context: one
clusters:
- {name: c1, cluster: {server: "https://one.example:6443"}}
- {name: c2, cluster: {server: "https://two.example:6443"}}
users: [{name: u, user: {token: t}}]
contexts:
- {name: one, context: {cluster: c1, user: u}}
- {name: two, context: {cluster: c2, user: u}}
`)
	cfg, name, err := RESTConfig(LiveOptions{Kubeconfig: file})
	if err != nil || name != "one" || cfg.Host != "https://one.example:6443" {
		t.Errorf("current context: %v %q %v", cfg, name, err)
	}
	cfg, name, err = RESTConfig(LiveOptions{Kubeconfig: file, Context: "two"})
	if err != nil || name != "two" || cfg.Host != "https://two.example:6443" {
		t.Errorf("--context two: %v %q %v", cfg, name, err)
	}
}
