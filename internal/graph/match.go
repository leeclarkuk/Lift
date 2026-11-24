package graph

import (
	"strings"

	"github.com/leeclarkuk/Lift/internal/model"
)

// Request is an access question: can someone perform Verb on this resource?
// It mirrors the attributes the Kubernetes RBAC authorizer evaluates.
type Request struct {
	Verb     string `json:"verb"`
	APIGroup string `json:"apiGroup"`
	// Resource may include a subresource, e.g. "pods/exec".
	Resource string `json:"resource,omitempty"`
	// Name restricts the request to one object. Empty means "any object",
	// which rules limited by resourceNames do not satisfy.
	Name string `json:"name,omitempty"`
	// Namespace scopes the request. Empty means cluster-wide: every
	// namespace, or a cluster-scoped resource.
	Namespace string `json:"namespace,omitempty"`
	// NonResourceURL, when set, makes this a non-resource request
	// (e.g. "/metrics"); Resource and APIGroup are then ignored.
	NonResourceURL string `json:"nonResourceURL,omitempty"`
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func verbMatches(rule []string, verb string) bool {
	return contains(rule, "*") || contains(rule, verb)
}

func groupMatches(rule []string, group string) bool {
	return contains(rule, "*") || contains(rule, group)
}

// resourceMatches follows k8s.io/kubernetes/pkg/apis/rbac/v1 ResourceMatches:
// "*" matches everything, "x/y" must match exactly, and "*/y" matches
// subresource y of any resource.
func resourceMatches(rule []string, resource string) bool {
	_, sub, hasSub := strings.Cut(resource, "/")
	for _, r := range rule {
		if r == "*" || r == resource {
			return true
		}
		if hasSub && r == "*/"+sub {
			return true
		}
	}
	return false
}

func nameMatches(rule []string, name string) bool {
	return len(rule) == 0 || contains(rule, name)
}

func urlMatches(rule []string, url string) bool {
	for _, r := range rule {
		if r == "*" || r == url {
			return true
		}
		if strings.HasSuffix(r, "*") && strings.HasPrefix(url, strings.TrimSuffix(r, "*")) {
			return true
		}
	}
	return false
}

// ruleCovers reports whether rule allows req, ignoring scope.
func ruleCovers(rule model.PolicyRule, req Request) bool {
	if !verbMatches(rule.Verbs, req.Verb) {
		return false
	}
	if req.NonResourceURL != "" {
		return urlMatches(rule.NonResourceURLs, req.NonResourceURL)
	}
	return len(rule.Resources) > 0 &&
		groupMatches(rule.APIGroups, req.APIGroup) &&
		resourceMatches(rule.Resources, req.Resource) &&
		nameMatches(rule.ResourceNames, req.Name)
}

// scopeCovers reports whether a grant in grantNS ("" = cluster-wide) applies
// to a request in reqNS ("" = cluster-wide).
func scopeCovers(grantNS, reqNS string) bool {
	return grantNS == "" || grantNS == reqNS
}

// Covers reports whether the grant allows req.
func (g Grant) Covers(req Request) bool {
	if req.NonResourceURL != "" && g.Namespace != "" {
		return false // non-resource URLs are only granted cluster-wide
	}
	return scopeCovers(g.Namespace, req.Namespace) && ruleCovers(g.Rule, req)
}

// RuleAllows reports whether rule allows verb on group/resource for at least
// one object. With anyName false, a rule limited by resourceNames does not
// count (it allows only some objects); with anyName true it does.
func RuleAllows(rule model.PolicyRule, verb, group, resource string, anyName bool) bool {
	if len(rule.Resources) == 0 || !verbMatches(rule.Verbs, verb) ||
		!groupMatches(rule.APIGroups, group) || !resourceMatches(rule.Resources, resource) {
		return false
	}
	return anyName || len(rule.ResourceNames) == 0
}

// RuleAllowsURL reports whether rule allows verb on a non-resource URL.
func RuleAllowsURL(rule model.PolicyRule, verb, url string) bool {
	return verbMatches(rule.Verbs, verb) && urlMatches(rule.NonResourceURLs, url)
}
