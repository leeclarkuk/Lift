package watch

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/leeclarkuk/Lift/internal/ingest"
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
	return u
}

func fakeCluster(objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	lists := map[schema.GroupVersionResource]string{}
	for _, r := range ingest.LiveResources {
		lists[r.GVR] = r.Kind + "List"
	}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), lists, objs...)
}

var (
	rbGVR  = schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "rolebindings"}
	podGVR = schema.GroupVersionResource{Version: "v1", Resource: "pods"}
)

func binding(name, user string) *unstructured.Unstructured {
	return obj("rbac.authorization.k8s.io/v1", "RoleBinding", "dev", name, map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "admin"},
		"subjects": []any{map[string]any{"kind": "User", "name": user, "apiGroup": "rbac.authorization.k8s.io"}},
	})
}

func pod(phase string) *unstructured.Unstructured {
	return obj("v1", "Pod", "dev", "web", map[string]any{
		"spec":   map[string]any{"serviceAccountName": "app", "containers": []any{map[string]any{"name": "c", "image": "x"}}},
		"status": map[string]any{"phase": phase},
	})
}

func started(t *testing.T, c *dynamicfake.FakeDynamicClient) *Watcher {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	w := New(c, "test", nil)
	if err := w.Start(ctx); err != nil {
		t.Fatal(err)
	}
	return w
}

func waitChange(t *testing.T, w *Watcher) {
	t.Helper()
	select {
	case <-w.Changes():
	case <-time.After(5 * time.Second):
		t.Fatal("no change reported")
	}
}

func noChange(t *testing.T, w *Watcher) {
	t.Helper()
	select {
	case <-w.Changes():
		t.Fatal("a change was reported")
	case <-time.After(300 * time.Millisecond):
	}
}

func TestWatcherFollowsChanges(t *testing.T) {
	c := fakeCluster(binding("old", "alice"), pod("Pending"))
	var events atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := New(c, "test", nil)
	w.OnEvent = func(string) { events.Add(1) }
	if err := w.Start(ctx); err != nil {
		t.Fatal(err)
	}
	// The initial list is no change.
	noChange(t, w)
	snap, err := w.Snapshot(ingest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Bindings) != 1 || len(snap.Workloads) != 1 || snap.Cluster != "test" {
		t.Fatalf("snapshot = %+v", snap)
	}
	if snap.Workloads[0].ServiceAccount != "app" {
		t.Errorf("workload = %+v", snap.Workloads[0])
	}

	if _, err := c.Resource(rbGVR).Namespace("dev").Create(ctx, binding("new", "bob"), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitChange(t, w)
	deadline := time.Now().Add(5 * time.Second)
	for {
		snap, _ = w.Snapshot(ingest.Options{})
		if len(snap.Bindings) == 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(snap.Bindings) != 2 {
		t.Errorf("the new binding is not in the snapshot: %d bindings", len(snap.Bindings))
	}

	// A pod's status changing is nothing Lift reads.
	p := pod("Running")
	p.SetResourceVersion("2")
	if _, err := c.Resource(podGVR).Namespace("dev").Update(ctx, p, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	noChange(t, w)

	// Deleting is a change.
	if err := c.Resource(rbGVR).Namespace("dev").Delete(ctx, "old", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	waitChange(t, w)
	if events.Load() < 2 || w.LastEvent().IsZero() {
		t.Errorf("events = %d, last event %v", events.Load(), w.LastEvent())
	}
}

func TestWatcherSkipsForbiddenKinds(t *testing.T) {
	c := fakeCluster(binding("b", "alice"))
	c.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(podGVR.GroupResource(), "", nil)
	})
	w := started(t, c)
	snap, err := w.Snapshot(ingest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(snap.Warnings, "\n"), "not allowed to list pods") {
		t.Errorf("warnings = %v", snap.Warnings)
	}

	c = fakeCluster()
	c.PrependReactor("list", "rolebindings", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(rbGVR.GroupResource(), "", nil)
	})
	if err := New(c, "test", nil).Start(context.Background()); err == nil || !strings.Contains(err.Error(), "rolebindings") {
		t.Errorf("forbidden RBAC kinds should stop the watch: %v", err)
	}
}

func TestWatcherReportsFailingWatches(t *testing.T) {
	w := started(t, fakeCluster(binding("b", "alice"), pod("Running")))
	clock := time.Now()
	w.mu.Lock()
	w.now = func() time.Time { return clock }
	w.mu.Unlock()
	tick := func(d time.Duration) {
		w.mu.Lock()
		clock = clock.Add(d)
		w.mu.Unlock()
	}

	// A short run of errors is normal.
	w.watchFailed("pods")
	tick(30 * time.Second)
	w.watchFailed("pods")
	if snap, err := w.Snapshot(ingest.Options{}); err != nil || len(snap.Warnings) != 0 {
		t.Fatalf("after 30s: %v %v", snap.Warnings, err)
	}
	// Failing for a minute or more: pods may be out of date.
	tick(40 * time.Second)
	w.watchFailed("pods")
	snap, err := w.Snapshot(ingest.Options{})
	if err != nil || !strings.Contains(strings.Join(snap.Warnings, "\n"), "cannot follow pods for 1m10s") {
		t.Fatalf("a failing pod watch should warn: %v %v", snap.Warnings, err)
	}
	// Quiet since: recovered.
	tick(3 * time.Minute)
	if snap, err := w.Snapshot(ingest.Options{}); err != nil || len(snap.Warnings) != 0 {
		t.Errorf("after recovering: %v %v", snap.Warnings, err)
	}

	// The RBAC kinds are required: their snapshot fails.
	w.watchFailed("rolebindings")
	tick(time.Minute)
	w.watchFailed("rolebindings")
	if _, err := w.Snapshot(ingest.Options{}); err == nil || !strings.Contains(err.Error(), "rolebindings") {
		t.Errorf("a failing rolebinding watch should fail the snapshot: %v", err)
	}
}

func TestDebounce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	changes := make(chan struct{}, 1)
	calls := make(chan time.Time, 10)
	go Debounce(ctx, changes, 100*time.Millisecond, 400*time.Millisecond, func() { calls <- time.Now() })

	// A burst is analysed once, after it settles.
	start := time.Now()
	for range 5 {
		changes <- struct{}{}
		time.Sleep(30 * time.Millisecond)
	}
	select {
	case at := <-calls:
		if at.Sub(start) < 150*time.Millisecond {
			t.Errorf("called %v after the burst began, before it settled", at.Sub(start))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("not called")
	}
	select {
	case <-calls:
		t.Fatal("called twice for one burst")
	case <-time.After(250 * time.Millisecond):
	}

	// Changes that never stop are analysed by the maximum delay.
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			case changes <- struct{}{}:
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	start = time.Now()
	select {
	case at := <-calls:
		if d := at.Sub(start); d > 900*time.Millisecond {
			t.Errorf("first call %v into endless changes", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("endless changes were never analysed")
	}
	close(stop)
}
