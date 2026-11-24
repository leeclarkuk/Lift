import { useCallback, useContext, useEffect, useState, type FormEvent } from "react";
import { api, APIError, SignInRequired, type AuthInfo, type Me, type Overview as OverviewData } from "./api";
import { DataVersion, OnSignInRequired } from "./hooks";
import { href, useRoute } from "./router";
import { Overview } from "./pages/Overview";
import { Findings } from "./pages/Findings";
import { Subjects } from "./pages/Subjects";
import { Subject } from "./pages/Subject";
import { Role, Roles } from "./pages/Roles";
import { WhoCan } from "./pages/WhoCan";
import { Rules } from "./pages/Rules";

const nav: [string, string][] = [
  ["overview", "Overview"],
  ["findings", "Findings"],
  ["who-can", "Who can"],
  ["subjects", "Subjects"],
  ["roles", "Roles"],
  ["rules", "Rules"],
];

// How often the dashboard looks for a newer analysis while Lift follows
// the cluster.
const pollMs = 15_000;

type Session ={ state: "loading" } | { state: "in"; me: Me } | { state: "out"; auth: AuthInfo } | { state: "error"; message: string };

export function App() {
  const [session, setSession] = useState<Session>({ state: "loading" });
  const check = useCallback(() => {
    api.me().then(
      (me) => setSession({ state: "in", me }),
      (e: unknown) => {
        if (e instanceof SignInRequired) setSession({ state: "out", auth: e.auth });
        else setSession({ state: "error", message: e instanceof Error ? e.message : String(e) });
      },
    );
  }, []);
  useEffect(check, [check]);
  const onSignInRequired = useCallback((e: SignInRequired) => setSession({ state: "out", auth: e.auth }), []);

  switch (session.state) {
    case "loading":
      return <div className="loading">Loading…</div>;
    case "error":
      return <div className="error center">Lift is not reachable: {session.message}</div>;
    case "out":
      return <SignIn auth={session.auth} onSignedIn={check} />;
  }
  return (
    <OnSignInRequired.Provider value={onSignInRequired}>
      <Shell me={session.me} onSignedOut={check} />
    </OnSignInRequired.Provider>
  );
}

function Shell({ me, onSignedOut }: { me: Me; onSignedOut: () => void }) {
  const route = useRoute();
  const [version, setVersion] = useState(0);
  const [status, setStatus] = useState<OverviewData | null>(null);
  const [reloading, setReloading] = useState(false);
  const [reloadError, setReloadError] = useState<string | null>(null);
  const signIn = useContext(OnSignInRequired);
  useEffect(() => {
    api.overview().then(setStatus, (e: unknown) => {
      setStatus(null);
      if (e instanceof SignInRequired) signIn(e);
    });
  }, [version, signIn]);

  // While Lift follows the cluster, analyses happen without a reload here:
  // look for a newer one now and then, and refetch every page when there is.
  const following = status !== null && (status.follow.watch || (status.follow.interval ?? 0) > 0);
  const analysedAt = status?.analysedAt;
  useEffect(() => {
    if (!following) return;
    const t = setInterval(() => {
      if (document.hidden) return;
      api.overview().then(
        (o) => {
          if (o.analysedAt !== analysedAt) setVersion((v) => v + 1);
        },
        (e: unknown) => {
          if (e instanceof SignInRequired) signIn(e);
        },
      );
    }, pollMs);
    return () => clearInterval(t);
  }, [following, analysedAt, signIn]);

  const reload = async () => {
    setReloading(true);
    setReloadError(null);
    try {
      await api.refresh();
      setVersion((v) => v + 1);
    } catch (e) {
      if (e instanceof SignInRequired) signIn(e);
      else setReloadError(e instanceof APIError ? e.message : String(e));
    } finally {
      setReloading(false);
    }
  };
  const signOut = async () => {
    await api.signOut().catch(() => undefined);
    onSignedOut();
  };

  let page;
  switch (route.page) {
    case "findings":
      page = <Findings route={route} />;
      break;
    case "subjects":
      page = <Subjects route={route} />;
      break;
    case "subject":
      page = route.arg ? <Subject subject={route.arg} /> : null;
      break;
    case "roles":
      page = <Roles route={route} />;
      break;
    case "role":
      page = route.arg ? <Role role={route.arg} /> : null;
      break;
    case "who-can":
      page = <WhoCan route={route} />;
      break;
    case "rules":
      page = <Rules />;
      break;
    case "overview":
      page = <Overview />;
      break;
  }
  const current = route.page === "subject" ? "subjects" : route.page === "role" ? "roles" : route.page;

  return (
    <DataVersion.Provider value={version}>
      <header className="top">
        <a className="brand" href={href("overview")}>
          Lift
        </a>
        <nav>
          {nav.map(([p, label]) => (
            <a key={p} href={href(p)} className={current === p ? "active" : ""} aria-current={current === p ? "page" : undefined}>
              {label}
            </a>
          ))}
        </nav>
        <div className="status">
          {status && (
            <span title={`Analysed in ${status.tookMs} ms by Lift ${status.version}`}>
              <strong>{status.cluster}</strong> · {new Date(status.analysedAt).toLocaleTimeString()}
            </span>
          )}
          <button onClick={reload} disabled={reloading} title="Read the input and the rules again">
            {reloading ? "Reloading…" : "Reload"}
          </button>
          {me.auth.mode !== "none" && (
            <>
              <span className="muted">{me.user.name}</span>
              <button className="link" onClick={signOut}>
                Sign out
              </button>
            </>
          )}
        </div>
      </header>
      {reloadError && <div className="error banner">{reloadError}</div>}
      <main key={route.raw}>{page ?? <div className="empty">No such page. <a href={href("overview")}>Overview</a></div>}</main>
    </DataVersion.Provider>
  );
}

function SignIn({ auth, onSignedIn }: { auth: AuthInfo; onSignedIn: () => void }) {
  const [token, setToken] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.signIn(token.trim());
      setToken("");
      onSignedIn();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="signin">
      <h1>Lift</h1>
      <p className="muted">Kubernetes RBAC and effective-access analysis</p>
      {auth.loginURL && (
        <a className="button" href={auth.loginURL}>
          Sign in
        </a>
      )}
      {auth.tokenLogin && (
        <form onSubmit={submit}>
          <label>
            Sign in with {auth.tokenHint ?? "a token"}
            <input type="password" autoComplete="current-password" required value={token} onChange={(e) => setToken(e.target.value)} />
          </label>
          <button type="submit" disabled={busy}>
            {busy ? "Signing in…" : "Sign in"}
          </button>
          {error && <div className="error">{error}</div>}
        </form>
      )}
    </div>
  );
}
