import { useCallback, useEffect, useState } from "react";

interface AsyncResult<T> {
  key: string;
  data: T | null;
  error: string | null;
}

/**
 * Load data for the current `deps` and keep it in sync.
 *
 * - Stale responses are discarded: when deps change or the component
 *   unmounts, the previous request is aborted and its result ignored, so a
 *   slow earlier request can never overwrite newer data.
 * - `loading` is derived (no state is set synchronously in the effect).
 * - Errors become a readable message instead of an unhandled rejection.
 *
 * `deps` must be primitives (ids, flags); `reload()` forces a refetch.
 */
export function useAsyncData<T>(
  load: (signal: AbortSignal) => Promise<T>,
  deps: ReadonlyArray<string | number | boolean | null | undefined>,
  fallbackError = "Unable to load data.",
) {
  const [reloadToken, setReloadToken] = useState(0);
  const key = JSON.stringify([...deps, reloadToken]);

  const [result, setResult] = useState<AsyncResult<T>>({
    key: "",
    data: null,
    error: null,
  });

  useEffect(() => {
    const controller = new AbortController();

    load(controller.signal).then(
      (data) => {
        if (!controller.signal.aborted) {
          setResult({ key, data, error: null });
        }
      },
      (error: unknown) => {
        if (!controller.signal.aborted) {
          setResult({
            key,
            data: null,
            error: error instanceof Error ? error.message : fallbackError,
          });
        }
      },
    );

    return () => controller.abort();
    // `load` is recreated every render; `key` captures everything it uses.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  const reload = useCallback(() => setReloadToken((token) => token + 1), []);
  const current = result.key === key;

  return {
    // Keep showing the previous data while a refresh is in flight.
    data: result.data,
    error: current ? result.error : null,
    loading: !current,
    reload,
  };
}
