import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { SignInRequired } from "./api";

// Version bumps when the analysis is reloaded, so every page refetches.
export const DataVersion = createContext(0);
// Called when a request finds the session gone.
export const OnSignInRequired = createContext<(e: SignInRequired) => void>(() => {});

export interface Load<T> {
  data?: T;
  error?: string;
  loading: boolean;
}

/** Fetches with fn whenever deps or the data version change. */
export function useLoad<T>(fn: () => Promise<T>, deps: unknown[]): Load<T> {
  const version = useContext(DataVersion);
  const signIn = useContext(OnSignInRequired);
  const [state, setState] = useState<Load<T>>({ loading: true });
  const run = useCallback(fn, deps);
  useEffect(() => {
    let live = true;
    setState((s) => ({ data: s.data, loading: true }));
    run().then(
      (data) => live && setState({ data, loading: false }),
      (e: unknown) => {
        if (!live) return;
        if (e instanceof SignInRequired) signIn(e);
        setState({ error: e instanceof Error ? e.message : String(e), loading: false });
      },
    );
    return () => {
      live = false;
    };
  }, [run, version, signIn]);
  return state;
}

/** Debounces a value, for search boxes. */
export function useDebounced<T>(value: T, ms = 250): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}
