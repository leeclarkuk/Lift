package ingest

import (
	"encoding/json"
	"reflect"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Slimming never changes what Lift reads from an object.
func TestSlimKeepsWhatLiftReads(t *testing.T) {
	no := false
	objs := liveFixture()
	objs = append(objs,
		obj("v1", "Pod", "dev", "web-abc", map[string]any{
			"metadata": map[string]any{
				"name": "web-abc", "namespace": "dev", "labels": map[string]any{"app": "web"},
				"annotations":     map[string]any{"big": "x"},
				"ownerReferences": []any{map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-1", "controller": true, "uid": "u"}},
			},
			"spec": map[string]any{"serviceAccountName": "app", "automountServiceAccountToken": no,
				"containers": []any{map[string]any{"name": "c", "image": "nginx", "env": []any{map[string]any{"name": "A", "value": "1"}}}}},
			"status": map[string]any{"phase": "Running"},
		}),
		obj("batch/v1", "CronJob", "dev", "nightly", map[string]any{
			"spec": map[string]any{"schedule": "@daily", "jobTemplate": map[string]any{"spec": map[string]any{"template": map[string]any{
				"spec": map[string]any{"serviceAccount": "legacy", "containers": []any{map[string]any{"name": "c"}}}}}}},
		}),
		obj("v1", "ServiceAccount", "dev", "legacy", map[string]any{"automountServiceAccountToken": false,
			"secrets": []any{map[string]any{"name": "s"}}}),
		obj("apps/v1", "Deployment", "dev", "broken", map[string]any{"spec": map[string]any{"template": "not an object"}}),
	)
	full, slim := NewBuilder(Options{}), NewBuilder(Options{})
	for _, o := range objs {
		u := o.(*unstructured.Unstructured)
		if err := full.AddObject(u.DeepCopy().Object, "x"); err != nil {
			t.Fatal(err)
		}
		s := Slim(u.DeepCopy())
		if _, ok := s.Object["status"]; ok {
			t.Errorf("%s kept its status", u.GetName())
		}
		if err := slim.AddObject(s.Object, "x"); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := json.Marshal(full.Snapshot())
	b, _ := json.Marshal(slim.Snapshot())
	if !reflect.DeepEqual(a, b) {
		t.Errorf("snapshots differ:\nfull %s\nslim %s", a, b)
	}
}
