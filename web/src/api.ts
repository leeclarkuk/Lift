// Types and calls for Lift's JSON API (internal/server).

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export const severities: Severity[] = ["critical", "high", "medium", "low", "info"];
export const severityRank: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

export interface SubjectRef {
  kind: "User" | "Group" | "ServiceAccount";
  name: string;
  namespace?: string;
}

export interface PolicyRule {
  apiGroups?: string[];
  resources?: string[];
  resourceNames?: string[];
  verbs: string[];
  nonResourceURLs?: string[];
}

export interface Step {
  kind: "member-of" | "binding" | "role" | "aggregated-from" | "built-in" | "derived" | "act-as";
  ref: string;
  technique?: string;
  namespace?: string;
  via?: Step[];
}

export interface Grant {
  rule: PolicyRule;
  namespace?: string;
  path: Step[];
}

export interface Reach {
  subject: SubjectRef;
  path: Step[];
}

export interface Location {
  object: string;
  file: string;
  line?: number;
}

export interface Suppression {
  rule?: string;
  target?: string;
  namespace?: string;
  reason: string;
  expires?: string;
}

export interface Finding {
  ruleID: string;
  title: string;
  severity: Severity;
  category?: string;
  description?: string;
  remediation?: string;
  target: string;
  namespace?: string;
  escalated?: boolean;
  paths?: string[];
  workloads?: string[];
  locations?: Location[];
  fingerprint: string;
  suppressed?: Suppression;
}

export interface Summary {
  total: number;
  bySeverity: Partial<Record<Severity, number>>;
  suppressed: number;
}

export interface Overview {
  cluster: string;
  version: string;
  analysedAt: string;
  tookMs: number;
  summary: Summary;
  counts: Record<string, number>;
  topRules: { id: string; title: string; severity: Severity; count: number }[];
  topTargets: { target: string; severity: Severity; count: number }[];
  warnings: string[];
  lastError?: { message: string; at: string };
  follow: Follow;
}

// How the analysis keeps up with its input, besides reloads.
export interface Follow {
  watch: boolean;
  lastChange?: string;
  interval?: number; // seconds
}

export interface HistoryEntry {
  at: string;
  total: number;
  bySeverity: Record<string, number>;
  suppressed: number;
  new: number;
  resolved: number;
}

export interface SubjectSummary {
  subject: SubjectRef;
  key: string;
  system: boolean;
  bindings: number;
  workloads: number;
  findings: number;
  severity?: Severity;
}

export interface BindingRef {
  key: string;
  role: string;
  namespace?: string;
  source?: { file: string; line?: number };
  subjects?: SubjectRef[];
}

export interface Workload {
  kind: string;
  name: string;
  namespace: string;
  serviceAccount: string;
}

export interface SubjectDetail {
  subject: SubjectRef;
  key: string;
  known: boolean;
  system: boolean;
  bindings: BindingRef[];
  workloads: Workload[];
  grants: Grant[];
  reaches: Reach[];
  findings: Finding[];
}

export interface RoleSummary {
  key: string;
  kind: string;
  name: string;
  namespace?: string;
  rules: number;
  bindings: number;
  aggregates: boolean;
  aggregated: boolean;
  default: boolean;
  vendor: boolean;
  findings: number;
  severity?: Severity;
}

export interface RoleDetail {
  key: string;
  role: {
    kind: string;
    name: string;
    namespace?: string;
    labels?: Record<string, string>;
    rules?: PolicyRule[];
    aggregationSelectors?: unknown[];
    source?: { file: string; line?: number };
  };
  effectiveRules: PolicyRule[];
  default: boolean;
  vendor: boolean;
  aggregated: boolean;
  bindings: BindingRef[];
  findings: Finding[];
}

export interface AccessRequest {
  verb: string;
  apiGroup?: string;
  resource?: string;
  name?: string;
  namespace?: string;
  nonResourceURL?: string;
}

export interface Answer {
  subject: SubjectRef;
  direct: boolean;
  system: boolean;
  grants: Grant[];
  totalGrants: number;
}

export interface WhoCan {
  request: AccessRequest;
  answers: Answer[];
  warnings: string[];
}

export interface GraphData {
  subject: SubjectRef;
  nodes: { id: string; kind: string; root?: boolean }[];
  edges: { source: string; target: string; kind: Step["kind"]; label?: string; escalated?: boolean }[];
  truncated: boolean;
  all: boolean;
  escalatedGrantsHidden: number;
}

export interface Rule {
  id: string;
  title: string;
  severity: Severity;
  category?: string;
  description?: string;
  remediation?: string;
  target?: string;
  scope?: string;
  when?: string;
  match?: { verbs: string[]; apiGroups?: string[]; resources?: string[]; nonResourceURLs?: string[] }[];
  includeSystem?: boolean;
  findings: number;
}

export interface AuthInfo {
  mode: "none" | "token" | "oidc" | "kubernetes";
  loginURL?: string;
  tokenLogin?: boolean;
  tokenHint?: string;
}

export interface Me {
  user: { name: string; method: string };
  auth: AuthInfo;
}

/** Thrown for 401 responses; carries how to sign in. */
export class SignInRequired extends Error {
  constructor(public auth: AuthInfo) {
    super("sign in required");
  }
}

export class APIError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

// Sent on every request; the server requires it on those that change state.
const headers = { "X-Lift-Request": "1" };

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const resp = await fetch(path, {
    method,
    headers: body === undefined ? headers : { ...headers, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
  });
  const text = await resp.text();
  let data: unknown = undefined;
  try {
    data = text ? JSON.parse(text) : undefined;
  } catch {
    // not JSON
  }
  if (resp.status === 401 && data && typeof data === "object" && "auth" in data) {
    throw new SignInRequired((data as { auth: AuthInfo }).auth);
  }
  if (!resp.ok) {
    const msg = data && typeof data === "object" && "error" in data ? String((data as { error: unknown }).error) : resp.statusText;
    throw new APIError(resp.status, msg);
  }
  return data as T;
}

export function query(params: Record<string, string | boolean | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== "" && v !== false) q.set(k, String(v));
  }
  const s = q.toString();
  return s ? "?" + s : "";
}

export const api = {
  me: () => call<Me>("GET", "/api/v1/me"),
  overview: () => call<Overview>("GET", "/api/v1/overview"),
  findings: (p: { severity?: string; rule?: string; target?: string; q?: string; suppressed?: string }) =>
    call<{ total: number; findings: Finding[] }>("GET", "/api/v1/findings" + query({ ...p, limit: "5000" })),
  subjects: (p: { kind?: string; q?: string; system?: boolean }) => call<SubjectSummary[]>("GET", "/api/v1/subjects" + query(p)),
  subject: (key: string) => call<SubjectDetail>("GET", "/api/v1/subject" + query({ subject: key })),
  roles: (p: { q?: string; system?: boolean }) => call<RoleSummary[]>("GET", "/api/v1/roles" + query(p)),
  role: (key: string) => call<RoleDetail>("GET", "/api/v1/role" + query({ role: key })),
  whoCan: (p: { verb: string; resource: string; namespace?: string; name?: string; url?: boolean; direct?: boolean }) =>
    call<WhoCan>("GET", "/api/v1/who-can" + query(p)),
  // all=false is sent as such: leaving it out lets the server decide.
  graph: (key: string, all?: boolean) =>
    call<GraphData>("GET", "/api/v1/graph" + query({ subject: key, all: all === undefined ? undefined : String(all) })),
  rules: () => call<Rule[]>("GET", "/api/v1/rules"),
  history: () => call<HistoryEntry[]>("GET", "/api/v1/history"),
  refresh: () => call<{ analysedAt: string }>("POST", "/api/v1/refresh"),
  signIn: (token: string) => call<{ name: string }>("POST", "/auth/token", { token }),
  signOut: () => call<void>("POST", "/auth/logout"),
};
