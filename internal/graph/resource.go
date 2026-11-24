package graph

import "strings"

// coreGroups maps well-known resources to their API group so users can type
// "deployments" instead of "deployments.apps", as with kubectl.
var coreGroups = map[string]string{
	"deployments": "apps", "replicasets": "apps", "statefulsets": "apps", "daemonsets": "apps", "controllerrevisions": "apps",
	"jobs": "batch", "cronjobs": "batch",
	"roles": "rbac.authorization.k8s.io", "clusterroles": "rbac.authorization.k8s.io",
	"rolebindings": "rbac.authorization.k8s.io", "clusterrolebindings": "rbac.authorization.k8s.io",
	"certificatesigningrequests": "certificates.k8s.io", "signers": "certificates.k8s.io",
	"ingresses": "networking.k8s.io", "networkpolicies": "networking.k8s.io",
	"mutatingwebhookconfigurations":   "admissionregistration.k8s.io",
	"validatingwebhookconfigurations": "admissionregistration.k8s.io",
	"customresourcedefinitions":       "apiextensions.k8s.io",
	"storageclasses":                  "storage.k8s.io", "csidrivers": "storage.k8s.io",
	"tokenreviews": "authentication.k8s.io", "selfsubjectreviews": "authentication.k8s.io",
	"subjectaccessreviews": "authorization.k8s.io", "selfsubjectaccessreviews": "authorization.k8s.io",
	"localsubjectaccessreviews": "authorization.k8s.io", "selfsubjectrulesreviews": "authorization.k8s.io",
	"poddisruptionbudgets": "policy", "horizontalpodautoscalers": "autoscaling",
	"leases": "coordination.k8s.io", "priorityclasses": "scheduling.k8s.io",
	"endpointslices": "discovery.k8s.io", "apiservices": "apiregistration.k8s.io",
	"volumeattachments": "storage.k8s.io", "csinodes": "storage.k8s.io", "csistoragecapacities": "storage.k8s.io",
	"runtimeclasses": "node.k8s.io", "ingressclasses": "networking.k8s.io",
	"validatingadmissionpolicies":       "admissionregistration.k8s.io",
	"validatingadmissionpolicybindings": "admissionregistration.k8s.io",
	"mutatingadmissionpolicies":         "admissionregistration.k8s.io",
	"mutatingadmissionpolicybindings":   "admissionregistration.k8s.io",
	"flowschemas":                       "flowcontrol.apiserver.k8s.io",
	"prioritylevelconfigurations":       "flowcontrol.apiserver.k8s.io",
	"resourceclaims":                    "resource.k8s.io",
	"resourceclaimtemplates":            "resource.k8s.io",
	"deviceclasses":                     "resource.k8s.io",
	"resourceslices":                    "resource.k8s.io",
}

// coreResources are resources of the core ("") API group, plus the virtual
// resources used by impersonation. Anything else typed without a group is
// assumed to be core, with a warning.
var coreResources = map[string]bool{
	"pods": true, "services": true, "secrets": true, "configmaps": true, "nodes": true,
	"namespaces": true, "serviceaccounts": true, "persistentvolumes": true,
	"persistentvolumeclaims": true, "endpoints": true, "events": true, "limitranges": true,
	"resourcequotas": true, "replicationcontrollers": true, "podtemplates": true,
	"bindings": true, "componentstatuses": true,
	"users": true, "groups": true, "uids": true, "userextras": true,
}

// ParseResource accepts "pods", "pods/exec", "deployments.apps",
// "deployments.apps/scale" or "*". groupFlag, when set, overrides the group.
// guessed is true when the group was defaulted to core for a resource Lift
// does not know.
func ParseResource(arg, groupFlag string, groupSet bool) (group, resource string, guessed bool) {
	res, sub, hasSub := strings.Cut(arg, "/")
	res, group, explicit := strings.Cut(res, ".")
	if !explicit && !groupSet {
		var known bool
		group, known = coreGroups[res]
		switch {
		case res == "*":
			group = "*"
		case !known && !coreResources[res]:
			guessed = true
		}
	}
	if groupSet {
		group = groupFlag
	}
	if hasSub {
		res += "/" + sub
	}
	return group, res, guessed
}
