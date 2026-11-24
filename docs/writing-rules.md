# Writing rules

Lift's checks are rules: YAML that says what access to look for, with an
optional [CEL](https://cel.dev) condition for anything a list of verbs and
resources can't say. The 31 built-in rules are written this way too. They
live in [`internal/rules/builtin/`](../internal/rules/builtin/) and make good
examples.

- [A first rule](#a-first-rule)
- [Where rules live](#where-rules-live)
- [Fields](#fields)
- [Targets](#targets)
- [`match`](#match)
- [`scope`](#scope)
- [`when`: CEL conditions](#when-cel-conditions)
- [Tests](#tests)
- [Changing built-in rules](#changing-built-in-rules)
- [Tips](#tips)

## A first rule

Suppose that in your clusters only the platform team should be able to
read secrets in `prod`:

```yaml
# policy/secrets.yaml
rules:
  - id: ORG-001
    title: Subject can read secrets in production
    severity: high
    category: secrets
    description: Secrets in prod hold customer credentials.
    remediation: Read them through the platform team's tooling instead.
    match:
      - verbs: [get, list, watch]
        resources: [secrets]
    scope: namespace
    when: scope in params.namespaces && !subject.id.startsWith('Group/platform')
    params:
      namespaces: [prod]
    tests:
      - name: a developer bound in prod
        manifests: |
          apiVersion: rbac.authorization.k8s.io/v1
          kind: Role
          metadata: {name: reader, namespace: prod}
          rules: [{apiGroups: [""], resources: [secrets], verbs: [get]}]
          ---
          apiVersion: rbac.authorization.k8s.io/v1
          kind: RoleBinding
          metadata: {name: dev, namespace: prod}
          roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: reader}
          subjects:
            - {kind: User, name: alice}
            - {kind: Group, name: platform-oncall}
        expect: ["User/alice@prod"]
```

```sh
lift rules test policy/          # runs the inline test
lift scan --rules policy/ -f deploy/
```

The rule looks at every subject's *effective* access, so it also reports
someone who can only reach the secrets by escalating. For example, a user who
can create pods in `prod` can run one as a service account that reads them.
The finding shows the path.

## Where rules live

A rule file holds a `rules:` list, in YAML or JSON. Unknown fields are
errors, so a typo can't silently change what a rule does.

Rule files load in this order:

1. the built-in rules;
2. files and directories listed under `rules:` in `.lift.yaml` (relative to
   that file);
3. `--rules PATH` on the command line (repeatable; a directory loads every
   `.yaml`, `.yml` and `.json` file in it).

A rule whose `id` matches a rule loaded earlier replaces it (see
[Changing built-in rules](#changing-built-in-rules)).

```sh
lift rules list --rules policy/     # what a scan would run, after overrides
lift rules lint policy/             # parse, validate and compile; no tests
lift rules test policy/             # run inline tests; exit 1 if any fails
lift rules test                     # test the built-in and configured rules
```

## Fields

| Field | | |
|---|---|---|
| `id` | required | Starts with a letter: letters, digits, `.`, `_`, `-`. Lift's own are `LIFT-NNN`, so pick another prefix. |
| `title` | required | One line, shown in every output. Phrase it as the risk: "Subject can …". |
| `severity` | required | `critical`, `high`, `medium`, `low` or `info`. `--fail-on` compares against it. |
| `category` | | A free-form label for grouping, such as `secrets`, `privilege` or `workloads`. |
| `description` | | Why it matters. |
| `remediation` | | What to do about it. |
| `target` | | What the rule looks at: `effective` (the default), `direct`, `role` or `binding`. See [Targets](#targets). |
| `match` | | The access to look for. See [`match`](#match). |
| `scope` | | For `effective` and `direct` rules: `any` (the default), `cluster` or `namespace`. See [`scope`](#scope). |
| `when` | | A CEL condition that must also hold. See [`when`](#when-cel-conditions). |
| `params` | | Values that `when` reads as `params.NAME`. Users can change them in `.lift.yaml` without editing the rule. |
| `includeSystem` | | Also look at Kubernetes system subjects, bootstrap roles and bindings, and roles managed by EKS, GKE, AKS or OpenShift. These are skipped by default. |
| `disabled` | | `true` turns the rule off. |
| `tests` | | Inline fixtures. See [Tests](#tests). |

`effective`, `direct` and `role` rules need `match`, `when` or both.
`binding` rules use `when` only.

## Targets

The target decides what one evaluation sees, and so what a finding is
about.

| `target` | Evaluates | A finding is about | Test expectation |
|---|---|---|---|
| `effective` | each subject's access, including what it gains by escalation | the subject, in a namespace or cluster-wide | `User/alice`, `ServiceAccount/ci/deployer@ci` |
| `direct` | the same, but plain RBAC grants only | the subject | as above |
| `role` | each rule of each Role and ClusterRole (aggregated rules included) | the role | `ClusterRole/ops`, `Role/dev/exec@dev` |
| `binding` | each RoleBinding and ClusterRoleBinding | the binding | `ClusterRoleBinding/admins`, `RoleBinding/dev/x@dev` |

Use `effective` for "who can do X". It is what Lift adds over reading the
bindings, and it catches access gained through impersonation, token
requests, creating workloads, exec, node proxy, reading secrets,
bind/escalate and CSR approval. Use `direct` when only plain bindings should
count. Use `role` to flag dangerous roles whether or not anyone holds them,
and `binding` for facts about the binding itself, such as who it names or
whether its role exists.

Subjects are users, groups and service accounts, including the implicit
groups (`system:authenticated`, `system:serviceaccounts`,
`system:serviceaccounts:NS`, and `system:unauthenticated` for the anonymous
user).

## `match`

`match` is a list. A grant matches when it allows **any** verb of **any**
entry, on any of that entry's API groups × resources.

```yaml
match:
  - verbs: [create]
    resources: [pods, replicationcontrollers]          # apiGroups defaults to [""]
  - verbs: [create, update, patch]
    apiGroups: [apps]
    resources: [deployments, statefulsets, daemonsets, replicasets]
  - verbs: [get]
    nonResourceURLs: ["/metrics"]                     # instead of resources
```

- Lift asks whether the grant **allows** what you name, the way the API
  server would. A role with `verbs: ["*"]` on `resources: ["*"]` matches
  `verbs: [create]` on `pods`. To look for the wildcard itself, match
  `["*"]`: only `*` allows `*`.
- Subresources are written as in RBAC: `pods/exec`, `serviceaccounts/token`.
- By default, grants limited by `resourceNames` don't count, because a role
  that may only read the secret `tls` is not a role that reads secrets. Set
  `anyName: true` to count them too, as the impersonation and bind rules do.
  For those verbs, one named object can be enough.
- Each entry needs `verbs` and exactly one of `resources` or
  `nonResourceURLs`. Non-resource URLs only count when they are granted
  cluster-wide, as Kubernetes allows.

## `scope`

An `effective` or `direct` rule gathers a subject's matching grants by where
they apply:

- **`any`** (the default): one finding cluster-wide if the subject holds the
  access cluster-wide. Otherwise, one finding per namespace where it holds
  the access.
- **`cluster`**: only cluster-wide access.
- **`namespace`**: only access in namespaces, and none at all if the subject
  holds it cluster-wide. Use it next to a `cluster` rule, so that a subject is
  reported once.

In `when`, `scope` is the namespace being considered, or `""` for
cluster-wide.

## `when`: CEL conditions

`when` is a CEL expression that must be true for a finding. It is evaluated
once per candidate: per subject and scope, per role rule, or per binding. If
the rule also has `match`, only candidates that match are evaluated.
Variables that don't apply to a rule's target are empty.

### Subject rules (`effective`, `direct`)

| Variable | Type | |
|---|---|---|
| `subject.kind` | string | `User`, `Group` or `ServiceAccount` |
| `subject.name`, `subject.namespace` | string | `namespace` is set for service accounts only |
| `subject.id` | string | `User/alice`, `ServiceAccount/ci/deployer` |
| `subject.isSystem` | bool | a Kubernetes system identity (seen with `includeSystem`) |
| `subject.bindings` | list of string | bindings naming the subject, e.g. `RoleBinding/dev/devs` |
| `scope` | string | the namespace, or `""` for cluster-wide |
| `grants` | list | the matching grants in this scope (every grant if there is no `match`) |
| `grants[i].namespace` | string | where it applies; `""` is cluster-wide |
| `grants[i].rule` | map | `verbs`, `apiGroups`, `resources`, `resourceNames`, `nonResourceURLs` |
| `grants[i].escalated` | bool | gained by escalation rather than bound directly |
| `grants[i].techniques` | list of string | escalation techniques on its path, in order |
| `grants[i].path` | string | the path, as findings print it |
| `escalated` | bool | every matching grant needs escalation |
| `reaches` | list | identities the subject can act as |
| `reaches[i].subject` | string | e.g. `ServiceAccount/kube-system/admin` |
| `reaches[i].technique` | string | the last step: `impersonate`, `token-request`, `create-workload`, `exec-into-pod`, `node-proxy`, `read-secrets`, `csr-approve`, `bind-escalate` |
| `reaches[i].hops` | int | escalation steps needed |
| `reaches[i].path` | string | how |
| `workloads` | list of string | workloads that run as the subject, e.g. `Deployment/ci/runner` |
| `params` | map | the rule's `params`, as `.lift.yaml` sets them |

Functions:

- `can(verb, resource)`: whether the subject can do it cluster-wide, by any
  means. `can(verb, resource, namespace)` asks about one namespace.
  Resources are written as on the command line: `secrets`, `pods/exec`,
  `deployments.apps`. Since `scope` is `""` for cluster-wide findings,
  `can('*', '*', scope)` asks "is it an admin where this finding applies?".
- `canReach(id)`: whether the subject can act as that identity, e.g.
  `canReach('ServiceAccount/kube-system/clusterrole-aggregation-controller')`.

### Role rules (`role`)

| Variable | |
|---|---|
| `role.kind`, `role.name`, `role.namespace`, `role.key` | `key` is `ClusterRole/NAME` or `Role/NS/NAME` |
| `role.labels` | map of string |
| `role.isDefault`, `role.isVendor` | a Kubernetes bootstrap role, or one managed by a cloud provider or OpenShift |
| `role.bindings` | int: bindings that use it |
| `role.aggregatedInto` | list of string: ClusterRoles that aggregate it |
| `role.aggregates` | bool: it has an aggregation rule |
| `rule` | the role's rule being looked at: `verbs`, `apiGroups`, `resources`, `resourceNames`, `nonResourceURLs` |

One role gives at most one finding, however many of its rules match.

### Binding rules (`binding`)

| Variable | |
|---|---|
| `binding.kind`, `binding.name`, `binding.namespace`, `binding.key` | |
| `binding.labels`, `binding.isDefault`, `binding.isVendor` | |
| `binding.roleRef.kind`, `binding.roleRef.name`, `binding.roleRef.key` | |
| `binding.roleExists` | bool |
| `binding.subjects` | list of maps: `kind`, `name`, `namespace`, `id` |

### CEL in practice

```cel
// Not a namespace admin already (that is LIFT-021's job).
!can('*', '*', scope)

// Only when the access needs no escalation.
grants.exists(g, !g.escalated)

// Only in some namespaces, set by params.
scope in params.namespaces

// Service accounts that something actually runs as.
subject.kind == 'ServiceAccount' && size(workloads) > 0

// Can become a kube-system service account within two steps.
reaches.exists(r, r.subject.startsWith('ServiceAccount/kube-system/') && r.hops <= 2)

// A binding that grants a role to everyone.
binding.subjects.exists(s, s.id in ['Group/system:authenticated', 'Group/system:unauthenticated'])

// A role that may read any secret, unless it is a named allowed one.
!(role.name in params.allowedRoles)
```

CEL's own functions work too: `exists`, `all`, `filter`, `map`, `size`,
`startsWith`, `endsWith`, `contains`, `matches` (RE2), `in`. An expression
that fails, for example by reading a param that isn't set, stops the scan
with an error that names the rule. Run `lift rules test` to find these
before a scan does. Numbers in params compare with Lift's integers, so
`r.hops <= params.maxHops` works with `maxHops: 2`.

## Tests

Each rule can carry tests: manifests, and the findings the rule must report
from them, no more and no fewer.

```yaml
tests:
  - name: bound in a namespace         # optional
    manifests: |
      ...any Kubernetes YAML, multi-document...
    expect: ["User/alice@prod", "ServiceAccount/ci/deployer"]
```

- An expectation is `TARGET`, or `TARGET@NAMESPACE` for a finding in a
  namespace. `expect: []` checks that the rule reports nothing, which is
  worth a test of its own for what the rule should leave alone.
- A test runs only its own rule over only its own manifests. Unlike a scan
  of files, it doesn't assume Kubernetes' `cluster-admin`, `admin`, `edit`
  and `view` roles, so define every role the bindings use.
- `lift rules test` prints each test, and on a failure what was expected
  and what was found. It exits 1 if any test fails. Run it in CI next to
  the scan.

## Changing built-in rules

You usually don't need to edit a rule to tune it. `.lift.yaml` can:

```yaml
disable: [LIFT-035]                       # turn rules off
severity: {LIFT-010: high}                # change a severity
params:
  LIFT-041: {allowedRoles: [system:basic-user, docs-reader]}   # replaces that param
suppressions:                             # accept specific findings
  - rule: LIFT-001
    target: ServiceAccount/flux-system/*
    reason: Flux manages the cluster
```

To change a rule's logic, define a rule with its id in your own file. It
replaces the built-in one wholesale, so copy the original from
`internal/rules/builtin/` and edit it. An entry with only an id and
`disabled: true` turns that rule off:

```yaml
rules:
  - {id: LIFT-006, disabled: true}
```

## Tips

- **Report each risk once.** A cluster admin can do everything, so it
  would match every rule. The built-in subject rules add
  `!can('*', '*', scope)` and leave admins to LIFT-001 and LIFT-021. Do the
  same in yours.
- **Match the capability, not the spelling.** `verbs: [get]` on `secrets`
  also finds `*` on `*`. Matching `["*"]` finds only roles written with
  wildcards.
- **Prefer `effective`.** A user who can create pods in a namespace can
  become any service account in it. `direct` misses that.
- **Put the exceptions in `params`**, not in the expression, so users can
  change them in `.lift.yaml`.
- **Test the negative.** Most bugs in rules are findings that shouldn't be
  there.
