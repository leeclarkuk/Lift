# Migrating from Krane

[appvia/krane](https://github.com/appvia/krane) and Lift both look for risky
Kubernetes RBAC. This guide maps one to the other: how to run Lift where you
ran Krane, which Lift rules report what Krane's did, and how to bring your
whitelist across.

## What changes

| | Krane | Lift |
|---|---|---|
| Runs as | Ruby, with a RedisGraph / FalkorDB server | one Go binary; nothing else to run |
| Reads | a live cluster, or a directory of exactly five named files | a live cluster, or any manifests, Helm charts and kustomizations |
| Looks at | roles and the bindings to them | what each subject can **effectively** do, including escalation |
| Rules | Cypher queries plus Ruby snippets | YAML plus CEL, with inline tests |
| Exceptions | a whitelist of names, per rule and cluster | suppressions with globs, a required reason and an optional expiry |
| CI | fails on any danger | `--fail-on SEVERITY`, `--baseline` to fail on new findings only, SARIF, JUnit, Markdown |
| Dashboard | open to anyone who reaches it | Kubernetes, token or OIDC sign-in; localhost-only without |
| In the cluster | a loop that scans every so often | informers that analyse each change, Prometheus metrics, Slack and webhook alerts on new and resolved findings |

The biggest difference is what a finding is about. Krane mostly reports
**roles** ("Risky Roles/ClusterRoles allowing …"), whoever holds them. Lift
reports **subjects**, with the path that gives them the access:

```
User/dev-user  escalation  ⇒[create-workload in ci] ServiceAccount/ci/deployer → ClusterRoleBinding/deployer-admin → ClusterRole/cluster-admin
```

A user who can create pods in a namespace can run one as any service account
there. Krane reports the role that allows creating pods. Lift reports the
user, and what the user can become. Lift also has role rules (`LIFT-030` to
`LIFT-035`) for roles that are risky whoever holds them.

## Running Lift instead

| Krane | Lift |
|---|---|
| `krane report` (current kube context) | `lift scan` |
| `krane report -k CONTEXT` | `lift scan --context CONTEXT` |
| `krane report --incluster` | `lift scan --in-cluster` |
| `krane report -c NAME` | `lift scan --cluster NAME` (the name in reports) |
| `krane report -d DIR` (files named `psp`, `roles`, `clusterroles`, `rolebindings`, `clusterrolebindings`) | `lift scan -f DIR` (any manifests, any names) |
| `krane report --ci` (non-zero exit on any danger) | `lift scan --fail-on high` (exit 2) |
| `KRANE_REPORT_OUTPUT` `:json` / `:yaml` | `lift scan -o json`, or `sarif`, `junit`, `markdown` |
| `krane dashboard` | `lift serve` |
| in the cluster, a report every `KRANE_REPORT_INTERVAL` seconds | `lift serve --watch`, or the Helm chart |

Krane's severities `danger`, `warning` and `info` map roughly to Lift's
`critical` and `high`, then `medium` and `low`, then `info`. Lift's
equivalent of failing on Krane's dangers is `--fail-on high`.

Where Krane ran in the cluster on a timer, install Lift's chart instead. It
analyses on every change, and alerts only on what's new:

```sh
helm install lift oci://ghcr.io/leeclarkuk/charts/lift -n lift --create-namespace \
  --set clusterName=prod --set persistence.enabled=true
```

## Rules

`lift krane rules` prints this table.

| Krane rule | Lift rules | Notes |
|---|---|---|
| `unauthenticated-subject-access` | LIFT-040 | |
| `subjects-with-open-cluster-wide-access` | LIFT-001 | counts escalation too, not only bindings |
| `subjects-with-open-ns-level-access` | LIFT-021 | |
| `subjects-with-rbac-management` | LIFT-008, LIFT-009, LIFT-010 | |
| `subjects-with-non-existing-roles` | LIFT-042 | Lift reports the binding |
| `subjects-with-privileged-psp-not-scoped-to-ns` | none | PodSecurityPolicy was removed in Kubernetes 1.25 |
| `subjects-with-many-roles` | none | a count, not a risk. `lift explain` shows a subject's roles |
| `namespaces-with-many-subjects` | none | a count, not a risk |
| `example-rule` | none | Krane's disabled example |
| `risky-get-secrets`, `risky-list-secrets`, `risky-any-verb-secrets` | LIFT-031, LIFT-002, LIFT-003, LIFT-004 | the role, and who can read secrets cluster-wide, in a namespace, or in kube-system |
| `risky-impersonate-privileged-groups`, `risky-any-resource-impersonate` | LIFT-033, LIFT-007 | |
| `risky-any-verb-users`, `risky-any-verb-groups` | LIFT-030, LIFT-007 | |
| `risky-any-verb-pods` | LIFT-030, LIFT-005, LIFT-006 | |
| `risky-any-verb-deployments`, `risky-any-verb-daemonsets`, `risky-any-verb-statefulsets`, `risky-any-verb-replicationcontrollers`, `risky-any-verb-replicasets`, `risky-any-verb-cronjobs`, `risky-any-verb-jobs` | LIFT-030, LIFT-005 | |
| `risky-create-deployments`, `risky-update-deployments`, `risky-create-daemonsets`, `risky-update-daemonsets`, `risky-create-statefulsets`, `risky-update-statefulsets`, `risky-create-replicationcontrollers`, `risky-update-replicationcontrollers`, `risky-create-replicasets`, `risky-update-replicasets`, `risky-create-jobs`, `risky-update-jobs`, `risky-create-cronjobs`, `risky-update-cronjobs` | LIFT-005 | in every namespace. In one namespace, Lift reports what the namespace's service accounts can do instead, through whichever rules their access meets |
| `risky-any-verb-roles`, `risky-any-verb-clusterroles` | LIFT-030, LIFT-008 | |
| `risky-any-verb-rolebindings` | LIFT-030, LIFT-010 | |
| `risky-any-verb-clusterrolebindings` | LIFT-030, LIFT-009 | |
| `risky-create-rolebinding-role`, `risky-create-rolebinding-clusterrole` | LIFT-034, LIFT-008, LIFT-010 | |
| `risky-create-clusterrolebinding` | LIFT-009 | |
| `risky-add-rolebinding` | LIFT-010 | |
| `risky-any-resource-delete`, `risky-any-resource-deletecollection` | LIFT-030, LIFT-017 | |
| `risky-any-resource-create` | LIFT-030, LIFT-005 | |
| `risky-any-resource-list`, `risky-any-resource-get` | LIFT-030, LIFT-002 | |
| `risky-exec-pods`, `risky-attach-pods` | LIFT-032, LIFT-006 | |

Lift also checks what Krane didn't: service-account token requests
(LIFT-011), `nodes/proxy` (LIFT-012), approving CSRs (LIFT-013), admission
webhooks (LIFT-014), persistent volumes (LIFT-015), nodes (LIFT-016), CRDs
(LIFT-018), workloads that run as cluster admins (LIFT-019), default
service accounts with bindings (LIFT-020), roles granted to every
authenticated user (LIFT-041), bindings to `system:masters` (LIFT-043) and
unused roles (LIFT-035). Run `lift rules list` for the full set.

### Custom rules

Krane's custom rules are Cypher queries, so they can't be converted
automatically. Most become a few lines of YAML in Lift. A Krane `risky-role`
rule:

```yaml
- id: risky-patch-configmaps
  group_title: Risky Roles/ClusterRoles allowing configmap changes
  severity: :warning
  info: ...
  template: risky-role
  match_rules:
  - apiGroups: ['']
    resources: ['configmaps']
    verbs: ['patch']
```

becomes a role rule, and usually also a subject rule that says who holds
the access:

```yaml
rules:
  - id: ORG-001
    title: Role can change ConfigMaps
    severity: medium
    target: role
    match:
      - {verbs: [patch], resources: [configmaps]}
  - id: ORG-002
    title: Subject can change ConfigMaps
    severity: medium
    match:
      - {verbs: [patch], resources: [configmaps]}
    when: "!can('*', '*', scope)"     # leave admins to LIFT-001 and LIFT-021
```

Krane's `match_rules` is a list in which any entry matches. A `match` list in
Lift works the same way, but Lift checks what a grant **allows**. So
`verbs: [patch]` also catches a role with `verbs: ["*"]`, which Krane needed
separate `risky-any-verb-*` rules for. See [Writing rules](writing-rules.md)
for CEL conditions, `params` (Krane's `custom_params` and `threshold`) and
inline tests.

## The whitelist

```sh
lift krane whitelist config/whitelist.yaml --cluster prod > krane-suppressions.yaml
```

The command prints a config holding `suppressions:`, and on stderr every
entry it couldn't carry over and why. With no `.lift.yaml` yet, rename the
file to `.lift.yaml`. Otherwise copy its entries under the `suppressions:`
already there: appending the whole file would give `.lift.yaml` two
`suppressions:` keys, which Lift refuses. The conversion assumes Lift's
built-in rules. If you have replaced one with a rule of your own that
reports on something else, check its suppressions by hand. Krane's scopes
become:

| Krane | Lift suppression |
|---|---|
| `global:` | `rule: "*"`, for every rule |
| `common: RULE:` | the Lift rules that RULE maps to |
| `cluster: NAME: RULE:` | the same, for `--cluster NAME` only. Lift has one config per cluster, so convert once per cluster. Krane calls an unnamed cluster `default`, which is also the flag's default |
| `whitelist_subject_names: [NAME]` | `target: "[GSU]*/NAME"`, which matches a `User`, `Group` or `ServiceAccount` (in any namespace) of that name, and no roles or bindings |
| `whitelist_role_names: [NAME]` | `target: ClusterRole/NAME` and `Role/*/NAME` |

For example, this whitelist:

```yaml
rules:
  global:
    whitelist_role_names: [acp:prometheus:operator]
  common:
    subjects-with-open-cluster-wide-access:
      whitelist_subject_names: [system:masters]
```

converts to:

```yaml
suppressions:
- reason: Krane whitelist (global)
  rule: '*'
  target: ClusterRole/acp:prometheus:operator
- reason: Krane whitelist (global)
  rule: '*'
  target: Role/*/acp:prometheus:operator
- reason: Krane whitelist (subjects-with-open-cluster-wide-access)
  rule: LIFT-001
  target: '[GSU]*/system:masters'
```

Some things don't carry over, and the command says so:

- **A role name doesn't silence findings about subjects.** In Krane,
  whitelisting a role hid the subjects bound to it. A Lift suppression
  matches what a finding is about, so a whitelisted role becomes a
  suppression of that role only, with a warning. Suppress those subjects
  too (`target: User/alice`, or a glob like
  `ServiceAccount/monitoring/*`). Lift may also no longer report them: it
  skips Kubernetes' own system subjects, and roles that EKS, GKE, AKS and
  OpenShift manage, by default.
- **Rules with no Lift counterpart** (PodSecurityPolicy, and the two counting
  rules) are skipped.
- **Other attribute names** feed custom Krane queries only, so they're
  skipped.

After converting, edit `reason` to say *why* each finding is accepted, and
add `expires:` to what should be looked at again. Then scan:

```sh
lift scan --context prod --config .lift.yaml
```

Lift warns about suppressions that match no finding. With names from
Krane, that is often a subject that no longer exists, or one that Lift
already skips. Delete those suppressions.
