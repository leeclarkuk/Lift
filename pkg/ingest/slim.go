package ingest

import (
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// keptMetadata are the metadata fields Lift reads, plus resourceVersion,
// which caches need to follow changes.
var keptMetadata = []string{"name", "namespace", "labels", "ownerReferences", "resourceVersion", "uid"}

// keptPodSpec are the pod spec fields Lift reads.
var keptPodSpec = []string{"serviceAccountName", "serviceAccount", "automountServiceAccountToken"}

// Slim returns obj cut down to what Lift reads from it, for keeping many
// objects in memory, as a watch does. Workloads keep only their name,
// owners and the service account fields of their pod spec (or, if the pod
// spec is not where it should be, their whole spec, so that the builder can
// warn of it); every other kind keeps all but its metadata, of which it
// keeps only what workloads do.
func Slim(obj *unstructured.Unstructured) *unstructured.Unstructured {
	meta, _ := obj.Object["metadata"].(map[string]any)
	slimMeta := map[string]any{}
	for _, k := range keptMetadata {
		if v, ok := meta[k]; ok {
			slimMeta[k] = v
		}
	}
	path, workload := podSpecPaths[obj.GetKind()]
	if !workload {
		out := map[string]any{}
		for k, v := range obj.Object {
			out[k] = v
		}
		out["metadata"] = slimMeta
		return &unstructured.Unstructured{Object: out}
	}
	out := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": obj.Object["apiVersion"], "kind": obj.Object["kind"], "metadata": slimMeta,
	}}
	spec, found, err := unstructured.NestedFieldNoCopy(obj.Object, path...)
	if err != nil {
		// Malformed on the way: keep it, so the builder warns as it would.
		out.Object[path[0]] = obj.Object[path[0]]
		return out
	}
	if !found {
		return out
	}
	m, ok := spec.(map[string]any)
	if !ok {
		// Malformed: keep it, so the builder warns as it would.
		_ = unstructured.SetNestedField(out.Object, spec, path...)
		return out
	}
	slimSpec := map[string]any{}
	for _, k := range keptPodSpec {
		if v, ok := m[k]; ok {
			slimSpec[k] = v
		}
	}
	_ = unstructured.SetNestedField(out.Object, slimSpec, path...)
	return out
}
