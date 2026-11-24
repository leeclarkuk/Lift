// Package watch keeps a live copy of a cluster's RBAC objects and
// workloads, with informers, and says when it changes, so that Lift can
// analyse it again without listing everything each time.
package watch

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"

	"github.com/leeclarkuk/Lift/internal/ingest"
	"github.com/leeclarkuk/Lift/internal/model"
)

// Watcher follows a cluster. Create one with New, then Start it.
type Watcher struct {
	client  dynamic.Interface
	cluster string
	log     *slog.Logger
	// OnEvent, when set before Start, is called for each change, with the
	// resource it was to (e.g. "rolebindings").
	OnEvent func(resource string)
	// OnWatchError, when set before Start, is called when a watch drops
	// with an error; the informer then retries by itself.
	OnWatchError func(resource string, err error)

	informers []watched
	warnings  []string
	changed   chan struct{}

	mu        sync.Mutex
	lastEvent time.Time
	// failing holds, by resource, the watches that have been failing.
	failing map[string]failure
	now     func() time.Time
}

// failure is a run of watch errors for one resource.
type failure struct{ since, last time.Time }

const (
	// staleAfter is how long a watch must keep failing before its cache
	// counts as out of date. Shorter runs of errors, such as a watch that
	// expires and is listed again, are normal.
	staleAfter = time.Minute
	// recoveredAfter is how long without errors counts as recovered: the
	// informer retries at least this often while it fails.
	recoveredAfter = 2 * time.Minute
)

type watched struct {
	r   ingest.LiveResource
	inf cache.SharedIndexInformer
}

// New returns a Watcher of the cluster that client reads; cluster labels
// it in snapshots and warnings.
func New(client dynamic.Interface, cluster string, log *slog.Logger) *Watcher {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Watcher{client: client, cluster: cluster, log: log, changed: make(chan struct{}, 1),
		failing: map[string]failure{}, now: time.Now}
}

// Start checks which kinds Lift may read, starts an informer for each and
// waits until all have their first full list. Kinds that are forbidden or
// not served are left out with a warning, as a one-off scan does; the
// RBAC kinds are required. The informers run until ctx ends.
func (w *Watcher) Start(ctx context.Context) error {
	if w.informers != nil {
		return errors.New("watch: already started")
	}
	for _, r := range ingest.LiveResources {
		// A one-item list tells forbidden and unserved kinds apart before
		// an informer would retry them forever.
		_, err := w.client.Resource(r.GVR).List(ctx, metav1.ListOptions{Limit: 1})
		if err != nil {
			warning, err := r.ListError(w.cluster, err)
			if err != nil {
				return err
			}
			w.warnings = append(w.warnings, warning)
			continue
		}
		inf := dynamicinformer.NewFilteredDynamicInformer(w.client, r.GVR, "", 0, cache.Indexers{}, nil).Informer()
		if err := inf.SetTransform(transform(r)); err != nil {
			return err
		}
		if _, err := inf.AddEventHandler(w.handler(r)); err != nil {
			return err
		}
		res := r.GVR.Resource
		if err := inf.SetWatchErrorHandlerWithContext(func(_ context.Context, _ *cache.Reflector, err error) {
			if ctx.Err() != nil {
				return
			}
			w.log.Warn("watch dropped; retrying", "resource", res, "error", err)
			w.watchFailed(res)
			if w.OnWatchError != nil {
				w.OnWatchError(res, err)
			}
		}); err != nil {
			return err
		}
		w.informers = append(w.informers, watched{r: r, inf: inf})
	}
	synced := make([]cache.InformerSynced, 0, len(w.informers))
	for _, x := range w.informers {
		go x.inf.RunWithContext(ctx)
		synced = append(synced, x.inf.HasSynced)
	}
	if !cache.WaitForCacheSync(ctx.Done(), synced...) {
		if err := ctx.Err(); err != nil {
			return err
		}
		return errors.New("watch: caches did not sync")
	}
	w.log.Info("watching cluster", "cluster", w.cluster, "kinds", len(w.informers))
	return nil
}

// transform slims objects before they are cached, and fills in the kind,
// which list items lack.
func transform(r ingest.LiveResource) cache.TransformFunc {
	return func(obj any) (any, error) {
		u, ok := obj.(*unstructured.Unstructured)
		if !ok {
			return obj, nil // e.g. a DeletedFinalStateUnknown
		}
		r.Complete(u)
		return ingest.Slim(u), nil
	}
}

func (w *Watcher) handler(r ingest.LiveResource) cache.ResourceEventHandler {
	notify := func() {
		w.mu.Lock()
		w.lastEvent = w.now()
		delete(w.failing, r.GVR.Resource) // an event shows the watch works
		w.mu.Unlock()
		if w.OnEvent != nil {
			w.OnEvent(r.GVR.Resource)
		}
		select {
		case w.changed <- struct{}{}:
		default: // a change is already waiting
		}
	}
	return cache.ResourceEventHandlerDetailedFuncs{
		AddFunc: func(_ any, initial bool) {
			if !initial { // the first list is what there is, not a change
				notify()
			}
		},
		UpdateFunc: func(old, cur any) {
			// Most updates, such as a pod's status, change nothing Lift
			// keeps: only the resource version differs.
			if sameIgnoringVersion(old, cur) {
				return
			}
			notify()
		},
		DeleteFunc: func(any) { notify() },
	}
}

func sameIgnoringVersion(a, b any) bool {
	ua, ok1 := a.(*unstructured.Unstructured)
	ub, ok2 := b.(*unstructured.Unstructured)
	if !ok1 || !ok2 {
		return false
	}
	strip := func(u *unstructured.Unstructured) map[string]any {
		out := maps.Clone(u.Object)
		if meta, ok := out["metadata"].(map[string]any); ok {
			meta = maps.Clone(meta)
			delete(meta, "resourceVersion")
			out["metadata"] = meta
		}
		return out
	}
	return equality.Semantic.DeepEqual(strip(ua), strip(ub))
}

// Changes receives a value after the cluster changes. Changes that come
// before the last was received are merged into one.
func (w *Watcher) Changes() <-chan struct{} { return w.changed }

// LastEvent is when the last change was seen; zero if none yet.
func (w *Watcher) LastEvent() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lastEvent
}

func (w *Watcher) watchFailed(resource string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	f, ok := w.failing[resource]
	if !ok || now.Sub(f.last) > recoveredAfter {
		f.since = now
	}
	f.last = now
	w.failing[resource] = f
}

// stale returns how long the watch of resource has been failing, if it has
// for staleAfter or more.
func (w *Watcher) stale(resource string) (time.Duration, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	f, ok := w.failing[resource]
	if !ok {
		return 0, false
	}
	now := w.now()
	if now.Sub(f.last) > recoveredAfter {
		delete(w.failing, resource)
		return 0, false
	}
	d := now.Sub(f.since)
	return d, d >= staleAfter
}

// Snapshot builds a snapshot from the cached objects. A kind whose watch
// has kept failing is out of date: the snapshot warns of it, or, for the
// RBAC kinds, which every finding depends on, fails.
func (w *Watcher) Snapshot(opts ingest.Options) (*model.Snapshot, error) {
	if w.informers == nil {
		return nil, errors.New("watch: not started")
	}
	if opts.Cluster == "" {
		opts.Cluster = w.cluster
	}
	var staleWarnings []string
	for _, x := range w.informers {
		res := x.r.GVR.Resource
		d, ok := w.stale(res)
		if !ok {
			continue
		}
		if x.r.Required {
			return nil, fmt.Errorf("watch: cannot follow %s in %s for %s; the copy Lift has may be out of date",
				res, w.cluster, d.Round(time.Second))
		}
		staleWarnings = append(staleWarnings, fmt.Sprintf("%s: cannot follow %s for %s; they may be out of date",
			w.cluster, res, d.Round(time.Second)))
	}
	b := ingest.NewBuilder(opts)
	for _, x := range w.informers {
		for _, obj := range x.inf.GetStore().List() {
			u, ok := obj.(*unstructured.Unstructured)
			if !ok {
				continue
			}
			// The builder may change what it is given; the cache must not.
			if err := b.AddObject(u.DeepCopy().Object, w.cluster); err != nil {
				return nil, fmt.Errorf("%s: %w", x.r.GVR.Resource, err)
			}
		}
	}
	for _, warning := range append(append([]string(nil), w.warnings...), staleWarnings...) {
		b.Warn(warning)
	}
	return b.Snapshot(), nil
}

// Debounce calls fn after changes arrive, once they have stopped for
// quiet, or at the latest maxWait after the first of them, so a burst of
// changes (a Helm upgrade, a rollout) is analysed once. Changes during fn
// lead to another call. It returns when ctx ends.
func Debounce(ctx context.Context, changes <-chan struct{}, quiet, maxWait time.Duration, fn func()) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-changes:
		}
		deadline := time.NewTimer(maxWait)
		settle := time.NewTimer(quiet)
	wait:
		for {
			select {
			case <-ctx.Done():
				deadline.Stop()
				settle.Stop()
				return
			case <-changes:
				settle.Reset(quiet)
			case <-settle.C:
				break wait
			case <-deadline.C:
				break wait
			}
		}
		deadline.Stop()
		settle.Stop()
		fn()
	}
}
