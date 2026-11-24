# Lift

Kubernetes RBAC and effective-access analyser: a single Go binary that finds
risky permissions and answers "who can *effectively* do X?" — including
impersonation, escalate/bind, and pod-creation → service-account escalation.

> Status: early development (phase 1 of 8 — ingestion foundations).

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

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | success |
| 1 | usage or runtime error |
| 2 | findings at or above `--fail-on` (from `lift scan`, coming in phase 3) |
