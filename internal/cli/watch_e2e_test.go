//go:build e2e

package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/leeclarkuk/Lift/internal/ingest"
	"github.com/leeclarkuk/Lift/internal/notify"
)

// TestWatchE2E runs lift serve --watch against the cluster of the
// kubeconfig context $LIFT_E2E_CONTEXT (e.g. kind-lift) in the kubeconfig
// $LIFT_E2E_KUBECONFIG (TestMain hides $KUBECONFIG), grants a user
// cluster-admin, and expects one webhook event announcing it and the
// metrics to count it; then takes it away and expects it resolved.
//
//	LIFT_E2E_KUBECONFIG=~/.kube/config LIFT_E2E_CONTEXT=kind-lift go test -tags e2e -run E2E ./internal/cli/
func TestWatchE2E(t *testing.T) {
	kctx, kubeconfig := os.Getenv("LIFT_E2E_CONTEXT"), os.Getenv("LIFT_E2E_KUBECONFIG")
	if kctx == "" || kubeconfig == "" {
		t.Skip("set LIFT_E2E_KUBECONFIG and LIFT_E2E_CONTEXT to run")
	}
	cfg, _, err := ingest.RESTConfig(ingest.LiveOptions{Kubeconfig: kubeconfig, Context: kctx})
	if err != nil {
		t.Fatal(err)
	}
	kube, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	const user = "lift-e2e-watch"
	crbs := kube.RbacV1().ClusterRoleBindings()
	_ = crbs.Delete(context.Background(), user, metav1.DeleteOptions{})
	t.Cleanup(func() { _ = crbs.Delete(context.Background(), user, metav1.DeleteOptions{}) })

	events := make(chan notify.WebhookPayload, 20)
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var p notify.WebhookPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		events <- p
	}))
	defer hook.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	root := NewRootCommand("lift", io.Discard, os.Stderr)
	root.SetArgs([]string{"serve", "--kubeconfig", kubeconfig, "--context", kctx, "--watch", "--debounce", "1s", "--max-delay", "5s",
		"--listen", "127.0.0.1:18396", "--metrics-listen", "127.0.0.1:18395", "--webhook-url", hook.URL,
		"--notify-min-severity", "critical"})
	done := make(chan error, 1)
	go func() { done <- root.ExecuteContext(ctx) }()
	waitFor(t, 60*time.Second, "the dashboard", func() bool {
		resp, err := http.Get("http://127.0.0.1:18396/readyz")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == 200
	})

	_, err = crbs.Create(ctx, &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: user},
		RoleRef:    rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "cluster-admin"},
		Subjects:   []rbacv1.Subject{{APIGroup: "rbac.authorization.k8s.io", Kind: "User", Name: user}},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ev := nextEvent(t, events)
	if len(ev.New) == 0 || len(ev.Resolved) != 0 {
		t.Fatalf("event = %+v", ev)
	}
	for _, b := range ev.New {
		if b.Target != "User/"+user {
			t.Errorf("only %s is new; got %+v", user, b)
		}
	}
	metric := func() string {
		resp, err := http.Get("http://127.0.0.1:18395/metrics")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	if m := metric(); !strings.Contains(m, `lift_finding_changes_total{change="new",severity="critical"}`) ||
		!strings.Contains(m, `lift_watch_events_total{resource="clusterrolebindings"}`) {
		t.Errorf("metrics do not count the change:\n%s", m)
	}

	if err := crbs.Delete(ctx, user, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	ev = nextEvent(t, events)
	if len(ev.Resolved) == 0 || len(ev.New) != 0 || ev.Resolved[0].Target != "User/"+user {
		t.Errorf("after deleting the binding: %+v", ev)
	}
	select {
	case ev := <-events:
		t.Errorf("one event per change; also got %+v", ev)
	case <-time.After(3 * time.Second):
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("serve: %v", err)
	}
}

func nextEvent(t *testing.T, events <-chan notify.WebhookPayload) notify.WebhookPayload {
	t.Helper()
	select {
	case ev := <-events:
		return ev
	case <-time.After(60 * time.Second):
		t.Fatal("no webhook event")
	}
	return notify.WebhookPayload{}
}

func waitFor(t *testing.T, d time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("waited %v for %s", d, what)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
