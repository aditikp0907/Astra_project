import { useCallback, useEffect, useState } from "react";

import { parseHash, toHash } from "../lib/routes";
import type { Page, Route } from "../lib/routes";

/**
 * The current page lives in the URL hash, so the browser's back button,
 * a page reload and a copied link all land on the same view.
 */
export function useRoute() {
  const [route, setRoute] = useState<Route>(() => parseHash(window.location.hash));

  useEffect(() => {
    const onChange = () => setRoute(parseHash(window.location.hash));
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);

  const go = useCallback(
    (page: Page, options: { findingId?: string | null; view?: string | null } = {}) => {
      const hash = toHash({ page, findingId: options.findingId, view: options.view });
      if (hash !== window.location.hash) {
        window.location.hash = hash;
      }
      // Each new page starts at the top.
      document.querySelector("main")?.scrollTo({ top: 0 });
    },
    [],
  );

  return { route, go };
}
