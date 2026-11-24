package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	authnv1 "k8s.io/api/authentication/v1"
	authzv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	authnclient "k8s.io/client-go/kubernetes/typed/authentication/v1"
	authzclient "k8s.io/client-go/kubernetes/typed/authorization/v1"
	"k8s.io/client-go/rest"
)

// KubeAccess is what a Kubernetes user must be allowed to do to use the
// dashboard: list ClusterRoleBindings, so only people who can already read
// the cluster's RBAC can see Lift's analysis of it.
var KubeAccess = authzv1.ResourceAttributes{Verb: "list", Group: "rbac.authorization.k8s.io", Resource: "clusterrolebindings"}

// kubeReviewer checks Kubernetes bearer tokens, and the users of sessions
// they started.
type kubeReviewer struct {
	tokens authnclient.TokenReviewInterface
	access authzclient.SubjectAccessReviewInterface

	mu    sync.Mutex
	cache map[[32]byte]cachedReview
	now   func() time.Time
}

type cachedReview struct {
	p   *Principal
	err error
	exp time.Time
}

// Definite answers are trusted for these times before they are asked
// again: an accepted one for a minute, a rejected one for less. Answers
// that are not definite, such as an unreachable API server, are not kept.
const (
	reviewTTL        = time.Minute
	rejectedTTL      = 10 * time.Second
	maxCachedReviews = 1000
)

// kubeUser is what a session keeps of a Kubernetes user, to check their
// access again with a SubjectAccessReview while the session lasts.
type kubeUser struct {
	Username string              `json:"u"`
	UID      string              `json:"i,omitempty"`
	Groups   []string            `json:"g,omitempty"`
	Extra    map[string][]string `json:"x,omitempty"`
}

// errIndefinite marks a review that could not be answered, such as when
// the API server is unreachable; it is not cached.
var errIndefinite = errors.New("review not answered")

type indefiniteError struct{ err error }

func (e *indefiniteError) Error() string        { return e.err.Error() }
func (e *indefiniteError) Unwrap() error        { return e.err }
func (e *indefiniteError) Is(target error) bool { return target == errIndefinite }

// NewKubeAuth authenticates users with their Kubernetes tokens, through
// the TokenReview API, and admits those allowed KubeAccess, through the
// SubjectAccessReview API. A session started with a token is checked with
// a SubjectAccessReview again each minute it is used, so losing that
// access ends it; the token itself is not kept, so revoking only the token
// does not. Lift's own identity needs create on tokenreviews and
// subjectaccessreviews.
func NewKubeAuth(cfg *rest.Config, sessions *Sessions) (Authenticator, error) {
	authn, err := authnclient.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	authz, err := authzclient.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return newKubeAuth(authn.TokenReviews(), authz.SubjectAccessReviews(), sessions, time.Now), nil
}

func newKubeAuth(tokens authnclient.TokenReviewInterface, access authzclient.SubjectAccessReviewInterface,
	sessions *Sessions, now func() time.Time,
) *tokenAuth {
	k := &kubeReviewer{tokens: tokens, access: access, cache: map[[32]byte]cachedReview{}, now: now}
	sessions.bindTo("kubernetes", KubeAccess.Verb, KubeAccess.Group, KubeAccess.Resource)
	return &tokenAuth{
		info: AuthInfo{Mode: "kubernetes", TokenLogin: true,
			TokenHint: "a Kubernetes token, e.g. from kubectl create token, allowed to list clusterrolebindings"},
		sessions: sessions,
		validate: k.review,
		recheck:  k.recheck,
	}
}

// review checks a bearer token.
func (k *kubeReviewer) review(ctx context.Context, token string) (*Principal, error) {
	return k.cached(ctx, sha256.Sum256([]byte("token\x00"+token)), func() (*Principal, error) {
		return k.reviewToken(ctx, token)
	})
}

// recheck checks a session's user again.
func (k *kubeReviewer) recheck(ctx context.Context, p *Principal) (*Principal, error) {
	var u kubeUser
	if len(p.attrs) == 0 || json.Unmarshal(p.attrs, &u) != nil || u.Username != p.Name {
		return nil, errors.New("session holds no Kubernetes user")
	}
	return k.cached(ctx, sha256.Sum256(append([]byte("user\x00"), p.attrs...)), func() (*Principal, error) {
		return k.allowed(ctx, u, p.attrs)
	})
}

// cached returns the cached answer for key, or works it out with fn and
// keeps it if it is definite.
func (k *kubeReviewer) cached(ctx context.Context, key [32]byte, fn func() (*Principal, error)) (*Principal, error) {
	k.mu.Lock()
	c, ok := k.cache[key]
	k.mu.Unlock()
	if ok && k.now().Before(c.exp) {
		return c.p, c.err
	}
	p, err := fn()
	if ctx.Err() != nil || errors.Is(err, errIndefinite) {
		return p, err // the request went away, or no answer: keep nothing
	}
	ttl := reviewTTL
	if p == nil {
		ttl = rejectedTTL
	}
	k.mu.Lock()
	if len(k.cache) >= maxCachedReviews {
		for key, c := range k.cache {
			if !k.now().Before(c.exp) {
				delete(k.cache, key)
			}
		}
		if len(k.cache) >= maxCachedReviews {
			k.cache = map[[32]byte]cachedReview{}
		}
	}
	k.cache[key] = cachedReview{p: p, err: err, exp: k.now().Add(ttl)}
	k.mu.Unlock()
	return p, err
}

func (k *kubeReviewer) reviewToken(ctx context.Context, token string) (*Principal, error) {
	tr, err := k.tokens.Create(ctx, &authnv1.TokenReview{Spec: authnv1.TokenReviewSpec{Token: token}}, metav1.CreateOptions{})
	if err != nil {
		return nil, &indefiniteError{fmt.Errorf("token review: %w", err)}
	}
	if !tr.Status.Authenticated {
		return nil, fmt.Errorf("token not authenticated: %s", tr.Status.Error)
	}
	su := tr.Status.User
	u := kubeUser{Username: su.Username, UID: su.UID, Groups: su.Groups}
	if len(su.Extra) > 0 {
		u.Extra = map[string][]string{}
		for k, v := range su.Extra {
			u.Extra[k] = v
		}
	}
	attrs, err := json.Marshal(u)
	if err != nil {
		return nil, err
	}
	return k.allowed(ctx, u, attrs)
}

// allowed asks whether u has KubeAccess.
func (k *kubeReviewer) allowed(ctx context.Context, u kubeUser, attrs json.RawMessage) (*Principal, error) {
	extra := map[string]authzv1.ExtraValue{}
	for k, v := range u.Extra {
		extra[k] = authzv1.ExtraValue(v)
	}
	ra := KubeAccess
	sar, err := k.access.Create(ctx, &authzv1.SubjectAccessReview{Spec: authzv1.SubjectAccessReviewSpec{
		User: u.Username, UID: u.UID, Groups: u.Groups, Extra: extra, ResourceAttributes: &ra,
	}}, metav1.CreateOptions{})
	if err != nil {
		return nil, &indefiniteError{fmt.Errorf("access review: %w", err)}
	}
	if !sar.Status.Allowed {
		return nil, &notAllowedError{fmt.Sprintf("%s is not allowed to %s %s.%s, which Lift requires",
			u.Username, KubeAccess.Verb, KubeAccess.Resource, KubeAccess.Group)}
	}
	return &Principal{Name: u.Username, Method: "kubernetes", attrs: attrs}, nil
}
