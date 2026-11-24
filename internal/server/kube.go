package server

import (
	"context"
	"crypto/sha256"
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

// kubeReviewer checks Kubernetes bearer tokens.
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

// Accepted tokens are trusted for this long before they are reviewed
// again; rejected ones for a shorter time.
const (
	reviewTTL        = time.Minute
	rejectedTTL      = 10 * time.Second
	maxCachedReviews = 1000
)

// NewKubeAuth authenticates users with their Kubernetes tokens, through
// the TokenReview API, and admits those allowed KubeAccess, through the
// SubjectAccessReview API. Lift's own identity needs create on
// tokenreviews and subjectaccessreviews.
func NewKubeAuth(cfg *rest.Config, sessions *Sessions) (Authenticator, error) {
	authn, err := authnclient.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	authz, err := authzclient.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return newKubeAuth(authn.TokenReviews(), authz.SubjectAccessReviews(), sessions), nil
}

func newKubeAuth(tokens authnclient.TokenReviewInterface, access authzclient.SubjectAccessReviewInterface, sessions *Sessions) *tokenAuth {
	k := &kubeReviewer{tokens: tokens, access: access, cache: map[[32]byte]cachedReview{}, now: time.Now}
	return &tokenAuth{
		info: AuthInfo{Mode: "kubernetes", TokenLogin: true,
			TokenHint: "a Kubernetes token, e.g. from kubectl create token, allowed to list clusterrolebindings"},
		sessions: sessions,
		validate: k.review,
	}
}

func (k *kubeReviewer) review(ctx context.Context, token string) (*Principal, error) {
	key := sha256.Sum256([]byte(token))
	k.mu.Lock()
	c, ok := k.cache[key]
	k.mu.Unlock()
	if ok && k.now().Before(c.exp) {
		return c.p, c.err
	}
	p, err := k.reviewUncached(ctx, token)
	if ctx.Err() != nil {
		return p, err // the request went away: say nothing about the token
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

func (k *kubeReviewer) reviewUncached(ctx context.Context, token string) (*Principal, error) {
	tr, err := k.tokens.Create(ctx, &authnv1.TokenReview{Spec: authnv1.TokenReviewSpec{Token: token}}, metav1.CreateOptions{})
	if err != nil {
		return nil, fmt.Errorf("token review: %w", err)
	}
	if !tr.Status.Authenticated {
		return nil, fmt.Errorf("token not authenticated: %s", tr.Status.Error)
	}
	u := tr.Status.User
	extra := map[string]authzv1.ExtraValue{}
	for k, v := range u.Extra {
		extra[k] = authzv1.ExtraValue(v)
	}
	attrs := KubeAccess
	sar, err := k.access.Create(ctx, &authzv1.SubjectAccessReview{Spec: authzv1.SubjectAccessReviewSpec{
		User: u.Username, UID: u.UID, Groups: u.Groups, Extra: extra, ResourceAttributes: &attrs,
	}}, metav1.CreateOptions{})
	if err != nil {
		return nil, fmt.Errorf("access review: %w", err)
	}
	if !sar.Status.Allowed {
		return nil, &notAllowedError{fmt.Sprintf("%s is not allowed to %s %s.%s, which Lift requires",
			u.Username, KubeAccess.Verb, KubeAccess.Resource, KubeAccess.Group)}
	}
	return &Principal{Name: u.Username, Method: "kubernetes"}, nil
}
