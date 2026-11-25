// Package krane helps users of appvia/krane move to Lift: it maps Krane's
// risk rules to Lift's and turns a Krane whitelist into Lift suppressions.
package krane

import (
	"fmt"
	"sort"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/leeclarkuk/Lift/internal/findings"
	"github.com/leeclarkuk/Lift/internal/rules"
)

// Mapping is what a Krane rule becomes in Lift.
type Mapping struct {
	Krane string
	// Lift are the Lift rules that report what the Krane rule did; none
	// when Lift has no counterpart.
	Lift []string
	// Note says how they differ, when it matters.
	Note string
}

// Rules maps every rule in Krane's default rule set (config/rules.yaml).
var Rules = []Mapping{
	{"unauthenticated-subject-access", []string{"LIFT-040"}, ""},
	{"subjects-with-privileged-psp-not-scoped-to-ns", nil, "PodSecurityPolicy was removed in Kubernetes 1.25"},
	{"subjects-with-open-cluster-wide-access", []string{"LIFT-001"}, "Lift counts escalation too, not just bindings"},
	{"subjects-with-open-ns-level-access", []string{"LIFT-021"}, ""},
	{"subjects-with-rbac-management", []string{"LIFT-008", "LIFT-009", "LIFT-010"}, ""},
	{"subjects-with-non-existing-roles", []string{"LIFT-042"}, "Lift reports the binding"},
	{"subjects-with-many-roles", nil, "a count, not a risk; lift explain shows a subject's roles"},
	{"namespaces-with-many-subjects", nil, "a count, not a risk"},
	{"example-rule", nil, "Krane's disabled example"},

	{"risky-get-secrets", []string{"LIFT-031", "LIFT-002", "LIFT-003", "LIFT-004"}, ""},
	{"risky-list-secrets", []string{"LIFT-031", "LIFT-002", "LIFT-003", "LIFT-004"}, ""},
	{"risky-any-verb-secrets", []string{"LIFT-031", "LIFT-002", "LIFT-003", "LIFT-004"}, ""},
	{"risky-impersonate-privileged-groups", []string{"LIFT-033", "LIFT-007"}, ""},
	{"risky-any-resource-impersonate", []string{"LIFT-033", "LIFT-007"}, ""},
	{"risky-any-verb-users", []string{"LIFT-030", "LIFT-007"}, ""},
	{"risky-any-verb-groups", []string{"LIFT-030", "LIFT-007"}, ""},

	{"risky-any-verb-pods", []string{"LIFT-030", "LIFT-005", "LIFT-006"}, ""},
	{"risky-any-verb-deployments", []string{"LIFT-030", "LIFT-005"}, ""},
	{"risky-any-verb-daemonsets", []string{"LIFT-030", "LIFT-005"}, ""},
	{"risky-any-verb-statefulsets", []string{"LIFT-030", "LIFT-005"}, ""},
	{"risky-any-verb-replicationcontrollers", []string{"LIFT-030", "LIFT-005"}, ""},
	{"risky-any-verb-replicasets", []string{"LIFT-030", "LIFT-005"}, ""},
	{"risky-any-verb-cronjobs", []string{"LIFT-030", "LIFT-005"}, ""},
	{"risky-any-verb-jobs", []string{"LIFT-030", "LIFT-005"}, ""},
	{"risky-create-deployments", []string{"LIFT-005"}, workloadNote},
	{"risky-update-deployments", []string{"LIFT-005"}, workloadNote},
	{"risky-create-daemonsets", []string{"LIFT-005"}, workloadNote},
	{"risky-update-daemonsets", []string{"LIFT-005"}, workloadNote},
	{"risky-create-statefulsets", []string{"LIFT-005"}, workloadNote},
	{"risky-update-statefulsets", []string{"LIFT-005"}, workloadNote},
	{"risky-create-replicationcontrollers", []string{"LIFT-005"}, workloadNote},
	{"risky-update-replicationcontrollers", []string{"LIFT-005"}, workloadNote},
	{"risky-create-replicasets", []string{"LIFT-005"}, workloadNote},
	{"risky-update-replicasets", []string{"LIFT-005"}, workloadNote},
	{"risky-create-jobs", []string{"LIFT-005"}, workloadNote},
	{"risky-update-jobs", []string{"LIFT-005"}, workloadNote},
	{"risky-create-cronjobs", []string{"LIFT-005"}, workloadNote},
	{"risky-update-cronjobs", []string{"LIFT-005"}, workloadNote},

	{"risky-any-verb-roles", []string{"LIFT-030", "LIFT-008"}, ""},
	{"risky-any-verb-clusterroles", []string{"LIFT-030", "LIFT-008"}, ""},
	{"risky-any-verb-rolebindings", []string{"LIFT-030", "LIFT-010"}, ""},
	{"risky-any-verb-clusterrolebindings", []string{"LIFT-030", "LIFT-009"}, ""},
	{"risky-create-rolebinding-role", []string{"LIFT-034", "LIFT-008", "LIFT-010"}, ""},
	{"risky-create-rolebinding-clusterrole", []string{"LIFT-034", "LIFT-008", "LIFT-010"}, ""},
	{"risky-create-clusterrolebinding", []string{"LIFT-009"}, ""},
	{"risky-add-rolebinding", []string{"LIFT-010"}, ""},

	{"risky-any-resource-delete", []string{"LIFT-030", "LIFT-017"}, ""},
	{"risky-any-resource-deletecollection", []string{"LIFT-030", "LIFT-017"}, ""},
	{"risky-any-resource-create", []string{"LIFT-030", "LIFT-005"}, ""},
	{"risky-any-resource-list", []string{"LIFT-030", "LIFT-002"}, ""},
	{"risky-any-resource-get", []string{"LIFT-030", "LIFT-002"}, ""},

	{"risky-exec-pods", []string{"LIFT-032", "LIFT-006"}, ""},
	{"risky-attach-pods", []string{"LIFT-032", "LIFT-006"}, ""},
}

const workloadNote = "in one namespace, Lift reports what the namespace's service accounts can do instead"

// Lookup returns the mapping of a Krane rule.
func Lookup(id string) (Mapping, bool) {
	for _, m := range Rules {
		if m.Krane == id {
			return m, true
		}
	}
	return Mapping{}, false
}

// whitelist is Krane's config/whitelist.yaml.
type whitelist struct {
	Rules struct {
		Global  attrs                       `json:"global"`
		Common  map[string]attrs            `json:"common"`
		Cluster map[string]map[string]attrs `json:"cluster"`
	} `json:"rules"`
}

// attrs are a scope's whitelist attributes, e.g. whitelist_subject_names.
type attrs map[string][]string

const (
	subjectNames = "whitelist_subject_names"
	roleNames    = "whitelist_role_names"
)

// Convert turns a Krane whitelist into suppressions, for Lift's built-in
// rules: which rules a name applies to depends on what each reports on, as
// built in. Entries for cluster
// are included (Krane names an unnamed cluster "default"); other clusters'
// are skipped with a warning, as are rules and attributes Lift has no use
// for.
func Convert(raw []byte, cluster string) (sups []findings.Suppression, warnings []string, err error) {
	var w whitelist
	if err := yaml.UnmarshalStrict(raw, &w); err != nil {
		return nil, nil, fmt.Errorf("not a Krane whitelist: %w", err)
	}
	builtin, err := rules.Builtin()
	if err != nil {
		return nil, nil, err
	}
	// What each Lift rule reports on: subjects, roles or bindings.
	reports := map[string]string{}
	for _, r := range builtin {
		switch r.Target {
		case rules.TargetRole:
			reports[r.ID] = roleNames
		case rules.TargetBinding:
			reports[r.ID] = "bindings"
		default:
			reports[r.ID] = subjectNames
		}
	}
	seen := map[findings.Suppression]bool{}
	add := func(s findings.Suppression) {
		if !seen[s] {
			seen[s] = true
			sups = append(sups, s)
		}
	}
	scope := func(a attrs, krane, reason string) {
		lift := []string{"*"}
		if krane != "" {
			m, ok := Lookup(krane)
			switch {
			case !ok:
				warnings = append(warnings, fmt.Sprintf("%s: unknown Krane rule %q; skipped", reason, krane))
				return
			case len(m.Lift) == 0:
				warnings = append(warnings, fmt.Sprintf("%s: Lift has no rule like %s (%s); skipped", reason, krane, m.Note))
				return
			}
			lift = m.Lift
		}
		for _, key := range sortedKeys(a) {
			var targets []string
			for _, name := range a[key] {
				name = strings.TrimSpace(name)
				if name == "" {
					continue
				}
				switch key {
				case subjectNames:
					// User/NAME, Group/NAME and ServiceAccount/NS/NAME, but
					// not roles or bindings of that name.
					targets = append(targets, "[GSU]*/"+escape(name))
				case roleNames:
					targets = append(targets, "ClusterRole/"+escape(name), "Role/*/"+escape(name))
				}
			}
			if key != subjectNames && key != roleNames {
				warnings = append(warnings, fmt.Sprintf("%s: attribute %s is only used by custom Krane queries; skipped", reason, key))
				continue
			}
			// A suppression matches what a rule reports on: a role's name
			// cannot silence a finding about a subject.
			var apply []string
			for _, rule := range lift {
				if rule == "*" || reports[rule] == key {
					apply = append(apply, rule)
				}
			}
			if len(apply) == 0 && len(targets) > 0 {
				what := "subjects"
				if key == roleNames {
					what = "roles"
				}
				warnings = append(warnings, fmt.Sprintf("%s: %s reports no findings about %s, so %s cannot be carried over; suppress what it reports instead",
					reason, strings.Join(lift, ", "), what, key))
				continue
			}
			// Krane also hid the subjects bound to a whitelisted role; a
			// suppression of the role does not.
			if key == roleNames && len(targets) > 0 {
				for _, rule := range lift {
					if rule == "*" || reports[rule] == subjectNames {
						warnings = append(warnings, fmt.Sprintf("%s: %s are suppressed as roles only; subjects bound to them are still reported, so suppress those subjects too if Krane hid them",
							reason, strings.Join(a[key], ", ")))
						break
					}
				}
			}
			for _, rule := range apply {
				for _, t := range targets {
					add(findings.Suppression{Rule: rule, Target: t, Reason: reason})
				}
			}
		}
	}
	scope(w.Rules.Global, "", "Krane whitelist (global)")
	for _, id := range sortedKeys(w.Rules.Common) {
		scope(w.Rules.Common[id], id, "Krane whitelist ("+id+")")
	}
	for _, name := range sortedKeys(w.Rules.Cluster) {
		if name != cluster {
			warnings = append(warnings, fmt.Sprintf("entries for cluster %q skipped (convert with --cluster %s)", name, name))
			continue
		}
		for _, id := range sortedKeys(w.Rules.Cluster[name]) {
			scope(w.Rules.Cluster[name][id], id, "Krane whitelist ("+id+", cluster "+name+")")
		}
	}
	return sups, warnings, nil
}

// escape quotes glob characters in a name.
func escape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(`*?[\`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
