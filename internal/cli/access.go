package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/leeclarkuk/Lift/internal/graph"
	"github.com/leeclarkuk/Lift/internal/model"
)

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

// parseResource accepts "pods", "pods/exec", "deployments.apps",
// "deployments.apps/scale" or "*". groupFlag, when set, overrides the group.
// guessed is true when the group was defaulted to core for a resource Lift
// does not know.
func parseResource(arg, groupFlag string, groupSet bool) (group, resource string, guessed bool) {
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

type requestFlags struct {
	namespace string
	group     string
	name      string
	url       bool
}

func (f *requestFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVarP(&f.namespace, "namespace", "n", "", "namespace to ask about (default: cluster-wide)")
	cmd.Flags().StringVar(&f.group, "group", "", "API group of the resource (default: inferred, core for unknown resources)")
	cmd.Flags().StringVar(&f.name, "name", "", "a specific object name")
	cmd.Flags().BoolVar(&f.url, "url", false, "treat RESOURCE as a non-resource URL such as /metrics")
}

func (f *requestFlags) build(cmd *cobra.Command, verb, resource string) graph.Request {
	if f.url {
		return graph.Request{Verb: verb, NonResourceURL: resource}
	}
	group, res, guessed := parseResource(resource, f.group, cmd.Flags().Changed("group"))
	if guessed {
		base, _, _ := strings.Cut(res, "/")
		fmt.Fprintf(cmd.ErrOrStderr(),
			"warning: unknown resource %q; assuming the core API group (use %s.GROUP or --group)\n", base, base)
	}
	return graph.Request{Verb: verb, APIGroup: group, Resource: res, Name: f.name, Namespace: f.namespace}
}

func describeRequest(r graph.Request) string {
	if r.NonResourceURL != "" {
		return r.Verb + " " + r.NonResourceURL
	}
	res := r.Resource
	if res == "*" && r.APIGroup == "*" {
		res = "all resources"
	} else if r.APIGroup != "" && r.APIGroup != "*" {
		base, sub, hasSub := strings.Cut(res, "/")
		res = base + "." + r.APIGroup
		if hasSub {
			res += "/" + sub
		}
	}
	if r.Name != "" {
		res += "/" + r.Name
	}
	scope := "cluster-wide"
	if r.Namespace != "" {
		scope = "in namespace " + r.Namespace
	}
	return fmt.Sprintf("%s %s %s", r.Verb, res, scope)
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func accessLabel(escalated bool) string {
	if escalated {
		return "escalation"
	}
	return "direct"
}

func newWhoCanCommand() *cobra.Command {
	var src sourceFlags
	var rf requestFlags
	var output string
	var directOnly bool
	cmd := &cobra.Command{
		Use:   "who-can VERB RESOURCE",
		Short: "List every subject that can perform an action, directly or by escalation",
		Example: `  lift who-can get secrets -n prod -f ./manifests
  lift who-can create pods/exec -f rbac.yaml
  lift who-can '*' '*' -f rbac.yaml          # effective cluster admins
  lift who-can get /metrics --url -f rbac.yaml`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			snap, err := src.load()
			if err != nil {
				return err
			}
			req := rf.build(cmd, args[0], args[1])
			answers := graph.Build(snap).WhoCan(req)
			if directOnly {
				filtered := answers[:0]
				for _, a := range answers {
					if !a.Direct {
						continue
					}
					direct := a.Grants[:0]
					for _, gr := range a.Grants {
						if !gr.Path.Escalated() {
							direct = append(direct, gr)
						}
					}
					a.Grants = direct
					filtered = append(filtered, a)
				}
				answers = filtered
			}
			out := cmd.OutOrStdout()
			if output == "json" {
				return writeJSON(out, struct {
					Request graph.Request  `json:"request"`
					Answers []graph.Answer `json:"answers"`
				}{req, answers})
			}
			if output != "table" {
				return fmt.Errorf("unknown --output %q (want table or json)", output)
			}
			if len(answers) == 0 {
				fmt.Fprintf(out, "No subject can %s.\n", describeRequest(req))
				return nil
			}
			fmt.Fprintf(out, "Subjects that can %s:\n\n", describeRequest(req))
			tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "SUBJECT\tACCESS\tSHORTEST PATH")
			for _, a := range answers {
				fmt.Fprintf(tw, "%s\t%s\t%s\n", a.Subject, accessLabel(!a.Direct), a.Grants[0].Path)
			}
			return tw.Flush()
		},
	}
	src.register(cmd)
	rf.register(cmd)
	cmd.Flags().StringVarP(&output, "output", "o", "table", "output format: table, json")
	cmd.Flags().BoolVar(&directOnly, "direct-only", false, "hide subjects that need an escalation technique")
	return cmd
}

func newCanCommand() *cobra.Command {
	var src sourceFlags
	var rf requestFlags
	var output string
	cmd := &cobra.Command{
		Use:   "can SUBJECT VERB RESOURCE",
		Short: "Check whether one subject can perform an action, and explain why",
		Long: "Check whether one subject can perform an action, and explain why.\n\n" +
			"SUBJECT is user/NAME, group/NAME or sa/NAMESPACE/NAME.",
		Example: `  lift can user/alice delete pods -n dev -f ./manifests
  lift can sa/ci/deployer '*' '*' -f ./manifests`,
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			subject, err := graph.ParseSubject(args[0])
			if err != nil {
				return err
			}
			snap, err := src.load()
			if err != nil {
				return err
			}
			req := rf.build(cmd, args[1], args[2])
			grants := graph.Build(snap).Effective(subject).Covering(req)
			out := cmd.OutOrStdout()
			if output == "json" {
				return writeJSON(out, struct {
					Subject model.SubjectRef `json:"subject"`
					Request graph.Request    `json:"request"`
					Allowed bool             `json:"allowed"`
					Grants  []graph.Grant    `json:"grants"`
				}{subject, req, len(grants) > 0, grants})
			}
			if output != "table" {
				return fmt.Errorf("unknown --output %q (want table or json)", output)
			}
			if len(grants) == 0 {
				fmt.Fprintf(out, "no: %s cannot %s\n", subject, describeRequest(req))
				return nil
			}
			fmt.Fprintf(out, "yes: %s can %s\n\n", subject, describeRequest(req))
			for i, gr := range grants {
				fmt.Fprintf(out, "%d. [%s] %s\n", i+1, accessLabel(gr.Path.Escalated()), gr.Path)
				writeVia(out, gr.Path, "   ")
			}
			return nil
		},
	}
	src.register(cmd)
	rf.register(cmd)
	cmd.Flags().StringVarP(&output, "output", "o", "table", "output format: table, json")
	return cmd
}

// writeVia prints, for each escalation step, the permission that enabled it.
func writeVia(w io.Writer, p graph.Path, indent string) {
	for _, s := range p {
		if len(s.Via) > 0 {
			fmt.Fprintf(w, "%s%s is possible because of: %s\n", indent, s.Technique, s.Via)
		}
	}
}

func formatRule(r model.PolicyRule) string {
	if len(r.NonResourceURLs) > 0 {
		return fmt.Sprintf("%s %s", strings.Join(r.Verbs, ","), strings.Join(r.NonResourceURLs, ","))
	}
	groups := make([]string, len(r.APIGroups))
	for i, g := range r.APIGroups {
		if g == "" {
			g = "core"
		}
		groups[i] = g
	}
	s := fmt.Sprintf("%s %s [%s]", strings.Join(r.Verbs, ","), strings.Join(r.Resources, ","), strings.Join(groups, ","))
	if len(r.ResourceNames) > 0 {
		s += " names=" + strings.Join(r.ResourceNames, ",")
	}
	return s
}

func newExplainCommand() *cobra.Command {
	var src sourceFlags
	var output string
	cmd := &cobra.Command{
		Use:   "explain SUBJECT",
		Short: "Show everything a subject can do and every identity it can become",
		Long: "Show everything a subject can do, directly and through escalation, and every\n" +
			"identity it can act as. SUBJECT is user/NAME, group/NAME or sa/NAMESPACE/NAME.",
		Example: `  lift explain sa/ci/deployer -f ./manifests`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			subject, err := graph.ParseSubject(args[0])
			if err != nil {
				return err
			}
			snap, err := src.load()
			if err != nil {
				return err
			}
			g := graph.Build(snap)
			e := g.Effective(subject)
			out := cmd.OutOrStdout()
			if output == "json" {
				return writeJSON(out, e)
			}
			if output != "table" {
				return fmt.Errorf("unknown --output %q (want table or json)", output)
			}
			fmt.Fprintf(out, "%s\n", subject)
			if subject.Kind == model.SubjectServiceAccount {
				for _, w := range g.WorkloadsFor(subject) {
					fmt.Fprintf(out, "  used by %s/%s/%s\n", w.Kind, w.Namespace, w.Name)
				}
			}

			fmt.Fprintf(out, "\nCan act as (%d):\n", len(e.Reaches))
			if len(e.Reaches) == 0 {
				fmt.Fprintln(out, "  (none)")
			}
			for _, r := range e.Reaches {
				fmt.Fprintf(out, "  %s\n    via %s\n", r.Subject, r.Path)
			}

			grants := append([]graph.Grant(nil), e.Grants...)
			sort.SliceStable(grants, func(i, j int) bool {
				if grants[i].Path.Escalated() != grants[j].Path.Escalated() {
					return !grants[i].Path.Escalated()
				}
				return grants[i].Namespace < grants[j].Namespace
			})
			fmt.Fprintf(out, "\nPermissions (%d):\n", len(grants))
			if len(grants) == 0 {
				fmt.Fprintln(out, "  (none)")
				return nil
			}
			tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "  SCOPE\tRULE\tACCESS\tPATH")
			for _, gr := range grants {
				scope := gr.Namespace
				if scope == "" {
					scope = "cluster"
				}
				fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", scope, formatRule(gr.Rule), accessLabel(gr.Path.Escalated()), gr.Path)
			}
			return tw.Flush()
		},
	}
	src.register(cmd)
	cmd.Flags().StringVarP(&output, "output", "o", "table", "output format: table, json")
	return cmd
}
