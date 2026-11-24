package ingest

import (
	"context"
	"errors"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/leeclarkuk/Lift/internal/model"
)

// LiveOptions select a cluster to read.
type LiveOptions struct {
	// Kubeconfig is a kubeconfig file; empty uses $KUBECONFIG or
	// ~/.kube/config, as kubectl does.
	Kubeconfig string
	// Context is the kubeconfig context; empty uses the current one.
	Context string
	// InCluster uses the pod's service account instead of a kubeconfig.
	InCluster bool
}

// RESTConfig resolves the options to a client configuration and a label
// for the cluster (the context name, or "in-cluster").
func RESTConfig(o LiveOptions) (*rest.Config, string, error) {
	if o.InCluster {
		if o.Kubeconfig != "" || o.Context != "" {
			return nil, "", errors.New("--in-cluster cannot be combined with --kubeconfig or --context")
		}
		cfg, err := rest.InClusterConfig()
		if err != nil {
			return nil, "", fmt.Errorf("in-cluster config: %w", err)
		}
		return cfg, "in-cluster", nil
	}
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if o.Kubeconfig != "" {
		rules.ExplicitPath = o.Kubeconfig
	}
	loader := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{CurrentContext: o.Context})
	cfg, err := loader.ClientConfig()
	if err != nil {
		return nil, "", fmt.Errorf("kubeconfig: %w", err)
	}
	name := o.Context
	if name == "" {
		raw, err := loader.RawConfig()
		if err == nil {
			name = raw.CurrentContext
		}
	}
	return cfg, name, nil
}

// LiveResource is a kind Lift reads from a cluster. RBAC kinds are
// required: without them the analysis would be silently incomplete.
type LiveResource struct {
	GVR      schema.GroupVersionResource
	Kind     string
	Required bool
}

var rbacGV = schema.GroupVersion{Group: "rbac.authorization.k8s.io", Version: "v1"}

// LiveResources are read in this order.
var LiveResources = []LiveResource{
	{rbacGV.WithResource("clusterroles"), "ClusterRole", true},
	{rbacGV.WithResource("roles"), "Role", true},
	{rbacGV.WithResource("clusterrolebindings"), "ClusterRoleBinding", true},
	{rbacGV.WithResource("rolebindings"), "RoleBinding", true},
	{schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}, "Namespace", false},
	{schema.GroupVersionResource{Version: "v1", Resource: "serviceaccounts"}, "ServiceAccount", false},
	{schema.GroupVersionResource{Version: "v1", Resource: "pods"}, "Pod", false},
	{schema.GroupVersionResource{Version: "v1", Resource: "replicationcontrollers"}, "ReplicationController", false},
	{schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}, "Deployment", false},
	{schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "statefulsets"}, "StatefulSet", false},
	{schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "daemonsets"}, "DaemonSet", false},
	{schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "replicasets"}, "ReplicaSet", false},
	{schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}, "Job", false},
	{schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "cronjobs"}, "CronJob", false},
}

// pageSize bounds each list request, so large clusters are read in pages.
const pageSize = 500

// AddLive reads every LiveResource from the cluster, across all namespaces.
// A required (RBAC) kind that cannot be listed is an error; other kinds
// that are forbidden or not served produce a warning, and the analysis
// continues without them.
func (b *Builder) AddLive(ctx context.Context, client dynamic.Interface, cluster string) error {
	for _, r := range LiveResources {
		err := b.addLiveResource(ctx, client, r, cluster)
		if err == nil {
			continue
		}
		warning, err := r.ListError(cluster, err)
		if err != nil {
			return err
		}
		b.Warn(warning)
	}
	return nil
}

// ListError classifies an error listing r: a kind that is forbidden or not
// served gives a warning, and the analysis goes on without it, unless it
// is a required (RBAC) kind; anything else is an error.
func (r LiveResource) ListError(cluster string, err error) (warning string, _ error) {
	forbidden, missing := apierrors.IsForbidden(err), apierrors.IsNotFound(err)
	switch {
	case r.Required && forbidden:
		return "", fmt.Errorf("%s: cannot list %s: %w (Lift needs read access to all RBAC objects)", cluster, r.GVR.Resource, err)
	case r.Required:
		return "", fmt.Errorf("%s: listing %s: %w", cluster, r.GVR.Resource, err)
	case forbidden:
		return fmt.Sprintf("%s: not allowed to list %s; results ignore them", cluster, r.GVR.Resource), nil
	case missing:
		return fmt.Sprintf("%s: %s are not served by this cluster; skipped", cluster, r.GVR.GroupResource()), nil
	default:
		return "", fmt.Errorf("%s: listing %s: %w", cluster, r.GVR.Resource, err)
	}
}

// listRestarts bounds how often a list whose continue token expired is
// started again.
const listRestarts = 3

func (b *Builder) addLiveResource(ctx context.Context, client dynamic.Interface, r LiveResource, cluster string) error {
	items, err := listAll(ctx, client, r.GVR)
	for try := 1; apierrors.IsResourceExpired(err) && try < listRestarts; try++ {
		// The pages read so far may be from an older version; start again.
		items, err = listAll(ctx, client, r.GVR)
	}
	if err != nil {
		return err
	}
	for i := range items {
		obj := &items[i]
		r.Complete(obj)
		unstructured.RemoveNestedField(obj.Object, "metadata", "managedFields")
		if err := b.AddObject(obj.Object, cluster); err != nil {
			return err
		}
	}
	return nil
}

// Complete sets obj's kind and API version when missing, as they are on
// list items.
func (r LiveResource) Complete(obj *unstructured.Unstructured) {
	if obj.GetKind() == "" {
		obj.SetKind(r.Kind)
	}
	if obj.GetAPIVersion() == "" {
		obj.SetAPIVersion(r.GVR.GroupVersion().String())
	}
}

// listAll reads every page of a list. Nothing is returned on an error, so
// a partly read kind is never mistaken for a complete one.
func listAll(ctx context.Context, client dynamic.Interface, gvr schema.GroupVersionResource) ([]unstructured.Unstructured, error) {
	var items []unstructured.Unstructured
	opts := metav1.ListOptions{Limit: pageSize}
	for {
		list, err := client.Resource(gvr).List(ctx, opts)
		if err != nil {
			return nil, err
		}
		items = append(items, list.Items...)
		if opts.Continue = list.GetContinue(); opts.Continue == "" {
			return items, nil
		}
	}
}

// LoadLive reads a snapshot from the cluster the options select.
func LoadLive(ctx context.Context, live LiveOptions, opts Options) (*model.Snapshot, error) {
	cfg, name, err := RESTConfig(live)
	if err != nil {
		return nil, err
	}
	cfg.UserAgent = "lift"
	client, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	if opts.Cluster == "" {
		opts.Cluster = name
	}
	b := NewBuilder(opts)
	if err := b.AddLive(ctx, client, opts.Cluster); err != nil {
		return nil, err
	}
	return b.Snapshot(), nil
}
