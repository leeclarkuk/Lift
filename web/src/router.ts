import { useEffect, useState } from "react";

// Routing uses the URL fragment, so the server only ever serves one page:
//   #/findings?severity=high   #/subject/User%2Falice   #/role/ClusterRole%2Fedit

export interface Route {
  page: string;
  arg?: string;
  params: URLSearchParams;
  // The fragment as navigated to; pages are keyed by it, so following a
  // link remounts them while filter edits (setParams) do not.
  raw: string;
}

export function parseHash(hash: string): Route {
  const raw = hash.replace(/^#\/?/, "");
  const [path, q = ""] = raw.split("?", 2);
  const [page, ...rest] = path.split("/");
  const arg = rest.length ? decodeURIComponent(rest.join("/")) : undefined;
  return { page: page || "overview", arg, params: new URLSearchParams(q), raw: hash };
}

export function href(page: string, arg?: string, params?: Record<string, string | undefined>): string {
  let h = "#/" + page;
  if (arg !== undefined) h += "/" + encodeURIComponent(arg);
  if (params) {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) if (v) q.set(k, v);
    const s = q.toString();
    if (s) h += "?" + s;
  }
  return h;
}

export function useRoute(): Route {
  const [route, setRoute] = useState(() => parseHash(window.location.hash));
  useEffect(() => {
    const on = () => setRoute(parseHash(window.location.hash));
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return route;
}

/** Replaces the current route's query without adding a history entry. */
export function setParams(route: Route, params: Record<string, string | undefined>) {
  const h = href(route.page, route.arg, params);
  if (h !== window.location.hash) history.replaceState(null, "", h);
}

/** Links to a subject's or role's page, or nothing for other references. */
export function refHref(ref: string): string | undefined {
  const kind = ref.split("/", 1)[0];
  if (kind === "User" || kind === "Group" || kind === "ServiceAccount") return href("subject", ref);
  if (kind === "ClusterRole" || kind === "Role") return href("role", ref);
  return undefined;
}
