# Lift

Kubernetes RBAC and effective-access analyser: a single Go binary that finds
risky permissions and answers "who can *effectively* do X?" — including
impersonation, escalate/bind, and pod-creation → service-account escalation.

> Status: early development (phase 2 of 8: effective-access engine).

## Build

```sh
make build        # → bin/lift
make test
```

## Usage (so far)

```sh
# Inspect what Lift understood from your manifests
lift snapshot -f ./manifests            # files, directories, or - for stdin
kubectl get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml | lift snapshot -f - -o json
```

Input can be any Kubernetes manifests: multi-document YAML, JSON, or `List`
objects (e.g. `kubectl get -o yaml` output). Lift reads Roles, ClusterRoles
(including aggregation rules), bindings, ServiceAccounts, Namespaces and
workloads (Pods, Deployments, StatefulSets, DaemonSets, Jobs, CronJobs, …).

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

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | success |
| 1 | usage or runtime error |
| 2 | findings at or above `--fail-on` (from `lift scan`, coming in phase 3) |
