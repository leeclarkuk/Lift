# Lift

Kubernetes RBAC and effective-access analyser: a single Go binary that finds
risky permissions and answers "who can *effectively* do X?" — including
impersonation, escalate/bind, and pod-creation → service-account escalation.

> Status: early development (phase 5 of 8: live clusters, Helm, Kustomize and the kubectl plugin).

## Build

```sh
make build        # → bin/lift and bin/kubectl-lift
make test
```

## Input

Every command (`scan`, `who-can`, `can`, `explain`, `snapshot`) reads the
same inputs.

```sh
lift scan                                   # the cluster in the current kubeconfig context
lift scan --context prod --kubeconfig ~/.kube/prod
lift scan --in-cluster                      # from a pod, with its service account

lift scan -f ./manifests                    # files, directories, or - for stdin
lift scan --helm ./charts/app --helm-values prod.yaml --helm-namespace apps
lift scan -k ./overlays/prod                # a kustomization
lift scan -f ./base --helm ./charts/app     # any mix of files, charts and overlays

lift snapshot --context prod -o json        # what Lift understood from the input
```

- **Live clusters.** With no `-f`, `--helm` or `--kustomize`, Lift reads the
  cluster. It needs `list` on Roles, ClusterRoles, RoleBindings and
  ClusterRoleBindings. It also lists Namespaces, ServiceAccounts, Pods and
  workload controllers to link service accounts to what runs as them. If one
  of those is forbidden, Lift warns and carries on without it. Live flags
  (`--kubeconfig`, `--context`, `--in-cluster`) can't be mixed with file
  inputs.
- **Manifests.** Any Kubernetes manifests: multi-document YAML, JSON, or
  `List` objects (e.g. `kubectl get -o yaml` output). Lift reads Roles,
  ClusterRoles (including aggregation rules), bindings, ServiceAccounts,
  Namespaces and workloads (Pods, Deployments, StatefulSets, DaemonSets, Jobs,
  CronJobs, …).
- **Helm and Kustomize.** Lift runs `helm template` and `kustomize build` (or
  `kubectl kustomize` when `kustomize` isn't installed), so those tools must be
  on `PATH`. Shelling out keeps Lift small and renders exactly as your own
  tooling does. Findings point at the chart template or kustomize source file
  that produced each object. A chart's objects without a namespace go in
  `--helm-namespace`, as `helm install` would put them; `-f` and `-k` input
  uses `--default-namespace`.
- **Built-in roles.** Manifests often bind `cluster-admin`, `admin`, `edit` or
  `view` without defining them, because every cluster has them. For file
  input, Lift assumes Kubernetes' standard definitions of those four and warns
  that it did. A live cluster's own definitions are always used.

## kubectl plugin

`kubectl-lift` is the same tool as a kubectl plugin:

```sh
kubectl krew install lift          # once it is in krew-index; or put bin/kubectl-lift on PATH
kubectl lift who-can get secrets -n prod
kubectl lift explain sa/ci/deployer
kubectl lift scan --fail-on high
```

## Who can *really* do it?

```sh
lift who-can '*' '*' -f ./manifests            # effective cluster admins
lift who-can get secrets -n prod -f ./manifests
lift can user/alice delete pods -n dev -f ./manifests
lift explain sa/ci/deployer -f ./manifests     # everything it can do and become
```

Answers include access gained by escalation, not just direct bindings, and
every answer carries the path that explains it:

```
User/dev-user  escalation  ⇒[create-workload in ci] ServiceAccount/ci/deployer → ClusterRoleBinding/deployer-admin → ClusterRole/cluster-admin
```

Techniques Lift follows (transitively, with cycle protection):

| Technique | Needs | Gains |
|-----------|-------|-------|
| `impersonate` | `impersonate` users / groups / serviceaccounts | that identity (any group → `system:masters`) |
| `token-request` | `create serviceaccounts/token` | that service account |
| `create-workload` | create pods, or create/update a pod controller | any service account in the namespace |
| `exec-into-pod` | `create` (or, before Kubernetes 1.31, `get`) on `pods/exec` or `pods/attach`, or patch `pods/ephemeralcontainers` | SAs of running pods with mounted tokens |
| `node-proxy` | `get`/`create nodes/proxy` | SAs of every running pod |
| `read-secrets` | `get`/`list`/`watch secrets` | SAs in the namespace (legacy token secrets) |
| `bind-escalate` | write bindings + `bind` any role (or `escalate` + write a role) | full access in that scope |
| `bind-escalate` | write bindings + `bind` on named roles | exactly those roles' rules |
| `csr-approve` | create + approve `kube-apiserver-client` CSRs (signer name or `kubernetes.io/*`) | `system:masters` |

Also modelled: ClusterRole aggregation (transitive), implicit groups
(`system:authenticated`, `system:serviceaccounts[:ns]`, anonymous →
`system:unauthenticated`), RoleBinding vs ClusterRoleBinding scope,
`resourceNames`, `*/subresource` wildcards, and non-resource URLs.

## Scan for risky access

```sh
lift scan -f ./manifests                          # table, worst first
lift scan -f ./manifests -o json
lift scan -f ./manifests --fail-on high           # CI gate: exit 2 on high or critical
lift scan -f ./manifests --write-baseline lift-baseline.json
lift scan -f ./manifests --baseline lift-baseline.json --fail-on medium   # fail only on new findings
```

A scan runs Lift's 31 built-in rules (see `lift rules list`) over subjects'
effective access, over roles, and over bindings. Subject findings carry the
access path that causes them, and the workloads that run as the subject.

Kubernetes system subjects, bootstrap roles and bindings, and roles managed
by EKS, GKE, AKS or OpenShift are skipped unless a rule sets
`includeSystem: true`.

With `--baseline`, findings recorded in the baseline are reported but don't
fail the scan; the summary also counts new and resolved findings. Findings
are matched by a fingerprint of rule, target and namespace.

### Output formats

`-o` picks what is printed; `--report FORMAT=PATH` (repeatable) also writes
other formats to files in the same run.

| Format | For |
|--------|-----|
| `table` | terminals (default) |
| `json` | scripts; the full report |
| `sarif` | GitHub code scanning and other SARIF tools. Each finding points at the manifest line of the role or binding behind it, so alerts show on the pull request's diff |
| `junit` | CI test reports: a suite per rule, a case per finding. Failing findings are failures; suppressed, baselined and below-threshold ones are skipped |
| `markdown` (`md`) | pull-request comments and job summaries |

```sh
lift scan -f ./manifests --fail-on high --report sarif=lift.sarif --report junit=lift-junit.xml
```

Findings record where their objects are defined (`locations` in JSON):
the role or binding itself, or, for a subject, the bindings on the access
paths shown, including the binding that enables an escalation.

## CI

### GitHub Action

```yaml
jobs:
  rbac:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # only for upload-sarif
    steps:
      - uses: actions/checkout@v5
      - uses: leeclarkuk/Lift@main     # pin a release tag or commit
        with:
          path: deploy/                # one path per line
          fail-on: high
          baseline: lift-baseline.json # optional
          upload-sarif: "true"         # optional: code-scanning alerts
```

The action builds Lift from source with `actions/setup-go`, writes a
Markdown report to the job summary, saves SARIF to `lift.sarif`, and fails
the job when `lift scan` exits 2. Inputs: `path`, `fail-on`, `baseline`,
`config`, `args` (extra flags, one per line), `sarif-file`, `upload-sarif`,
`job-summary`, `go-version`. Output: `exit-code`.

### pre-commit

```yaml
repos:
  - repo: https://github.com/leeclarkuk/Lift
    rev: main                          # pin a release tag or commit
    hooks:
      - id: lift-scan
        args: [-f, deploy/, --fail-on, high]
```

The hook runs when YAML or JSON files change and scans the whole directory,
not only the changed files: a binding and the role it grants are often in
different files.

### Configuration: `.lift.yaml`

Read from the working directory, or from `--config FILE`. Unknown fields
and unknown rule ids are errors.

```yaml
rules: [./policy]              # extra rule files or directories (relative to this file)
disable: [LIFT-035]
severity: {LIFT-010: high}
params:
  LIFT-041: {allowedRoles: [system:basic-user, docs-reader]}   # replaces that param's default
suppressions:
  - rule: LIFT-001              # glob patterns: rule, target, namespace
    target: ServiceAccount/flux-system/*
    reason: Flux manages the cluster      # required
    expires: 2027-03-31                   # optional; valid through that day
```

Expired suppressions stop applying and are reported as warnings, as are
suppressions that match no finding. `--disable ID` and `--rules PATH` work on
the command line too.

### Writing rules

Rules are YAML, with optional [CEL](https://cel.dev) conditions:

```yaml
rules:
  - id: ORG-001
    title: Subject can read secrets in production
    severity: high
    category: secrets
    target: effective          # effective | direct | role | binding
    scope: namespace           # any (default) | cluster | namespace
    match:                     # any of these grants
      - verbs: [get, list, watch]
        resources: [secrets]   # apiGroups defaults to [""]
    when: scope in params.namespaces && !can('*', '*', scope)
    params: {namespaces: [prod]}
    tests:
      - name: prod reader
        manifests: |
          apiVersion: rbac.authorization.k8s.io/v1
          kind: RoleBinding
          ...
        expect: ["User/alice@prod"]     # TARGET or TARGET@NAMESPACE
```

A rule with the id of a built-in rule replaces it; `{id: LIFT-006, disabled: true}`
turns one off.

| Target | Evaluates | CEL variables |
|--------|-----------|---------------|
| `effective` | each subject's access, including escalation | `subject`, `scope`, `grants`, `escalated`, `reaches`, `workloads`, `params`; `can(verb, resource[, ns])`, `canReach(subject)` |
| `direct` | the same, plain RBAC grants only | as above |
| `role` | each rule in each Role / ClusterRole | `role`, `rule`, `params` |
| `binding` | each RoleBinding / ClusterRoleBinding (`when` only) | `binding`, `params` |

```sh
lift rules list [--rules ./policy]     # rules a scan would use
lift rules test ./policy               # run inline tests; exit 1 on failure
lift rules test                        # test built-in and configured rules
lift rules lint ./policy               # parse, validate and compile
```

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | success |
| 1 | usage or runtime error |
| 2 | `lift scan`: unsuppressed findings at or above `--fail-on` (only new ones when `--baseline` is given) |
